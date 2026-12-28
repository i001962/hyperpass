import { DurableObject } from "cloudflare:workers";
import { Hypersnap, GrpcError } from "./hypersnap.js";
import { fromHex } from "./proto.js";
import { rateDecision } from "./ratelimit.js";
import { validPairingPub } from "./pairing-key.js";
import { custodySigOk } from "./custody-sig.js";
import { DEVICE_SCOPES, appKeyRecordError,
  authorizeAppKeyWrite } from "./app-key-write.js";
import { validateHandoffRequest, validateHandoffResult,
  verifyHandoffInitiation }
  from "./app-key-handoff.js";
import { createRelayInvite, claimRelayInvite, inviteSummary,
  invitePrompt } from "./agent-invite-relay.js";
import { verifyIpnsRecord, pushToRouting, decodeRecordBase64 }
  from "./ipns-record.js";
import { relayIpnsPush, relayIpnsKeys } from "./ipns-host.js";

const MAX_BODY = 262144;
// Device signer scopes. Bundle write accepts any live signer holding
// these; requiring verify scope 12 broke framed/partitioned sessions
// whose fresh device signer never carries it.

function json(status, value) {
  return new Response(JSON.stringify(value), {
    status,
    headers: {
      "content-type": "application/json",
      "cache-control": "no-store",
      "access-control-allow-origin": "*",
      "access-control-allow-headers": "Content-Type",
      "access-control-allow-methods": "GET, PUT, POST, OPTIONS",
    },
  });
}

async function readJson(request, maxBody = MAX_BODY) {
  const length = Number(request.headers.get("content-length") || 0);
  if (length > maxBody) throw new Error("body too large");
  const text = await request.text();
  if (text.length > maxBody) throw new Error("body too large");
  return JSON.parse(text);
}

async function sha256Hex(text) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function verifyEd25519(publicKeyHex, message, signatureHex) {
  try {
    const key = await crypto.subtle.importKey(
      "raw", fromHex(publicKeyHex), { name: "Ed25519" }, false, ["verify"],
    );
    return await crypto.subtle.verify(
      { name: "Ed25519" }, key, fromHex(signatureHex), new TextEncoder().encode(message),
    );
  } catch {
    return false;
  }
}

// One Durable Object per credential ID. Single-threaded object +
// transactional storage gives the bundle write the compare-and-swap
// semantics bundles.json only approximated with a process lock.
export class BundleStore extends DurableObject {
  async get() {
    return (await this.ctx.storage.get("bundle")) || null;
  }

  async put(rec) {
    const old = await this.get();
    if (old) {
      if (old.signerPub !== rec.signerPub) return { status: 403, error: "signer mismatch" };
      if (Number(rec.updatedAt || 0) < Number(old.updatedAt || 0)) {
        return { status: 409, error: "stale bundle version" };
      }
    }
    await this.ctx.storage.put("bundle", rec);
    return { status: 200, stored: rec.credentialId };
  }

  // IPNS records reuse this class under "ipns:<name>" and the
  // "ipns:index" singleton listing names for daily re-routing.
  async ipnsGet() {
    return (await this.ctx.storage.get("ipns")) || null;
  }
  async ipnsPut(rec) {
    const old = await this.ipnsGet();
    if (old && rec.sequence <= old.sequence)
      return { status: 409, error: "sequence must increase", sequence: old.sequence };
    await this.ctx.storage.put("ipns", rec);
    return { status: 200, sequence: rec.sequence };
  }
  async ipnsIndexAdd(name) {
    const names = (await this.ctx.storage.get("names")) || [];
    if (!names.includes(name)) {
      names.push(name);
      await this.ctx.storage.put("names", names);
    }
    return names.length;
  }
  async directoryGet() {
    return (await this.ctx.storage.get("directory")) || null;
  }
  async directoryPut(rec) {
    const old = await this.directoryGet();
    if (old && old.writePub !== rec.writePub)
      return { status: 403, error: "directory write not authorized" };
    if (old && Number(rec.version) <= Number(old.version))
      return { status: 409, error: "stale directory version" };
    await this.ctx.storage.put("directory", rec);
    return { status: 200, stored: rec.version };
  }
  // App-key (Pako) envelope ciphertext, same object as the bundle
  // for this credential ID. Relay stores ciphertext + routing
  // metadata only; item labels/payloads stay inside the envelope.
  async appKeyGet() {
    return (await this.ctx.storage.get("appkey")) || null;
  }
  async appKeyPut(rec, writeSha) {
    const old = await this.appKeyGet();
    if (old) {
      if (String(old.custody).toLowerCase() !==
          String(rec.custody).toLowerCase() ||
          String(old.fid) !== String(rec.fid))
        return { status: 403, error: "custody mismatch" };
      // Strictly increasing updatedAt; the only replay allowed is
      // the identical record (same write hash), which is a no-op.
      if (Number(rec.updatedAt || 0) <= Number(old.updatedAt || 0)) {
        const oldSha = await this.ctx.storage.get("appkeySha");
        if (!writeSha || writeSha !== oldSha)
          return { status: 409, error: "stale app-key bundle version" };
        return { status: 200, stored: rec.credentialId };
      }
    }
    await this.ctx.storage.put("appkey", rec);
    if (writeSha) await this.ctx.storage.put("appkeySha", writeSha);
    return { status: 200, stored: rec.credentialId };
  }
  async ipnsIndexList() {
    return (await this.ctx.storage.get("names")) || [];
  }

}

// Pairing-signer records and rate-limit buckets reuse this class.
// The old custody-seal mailbox is deleted: no endpoint accepts or
// stores custody, entropy, signer seeds, or sealed account payloads.
// A device pass is only a public signer key plus ephemeral ECDH
// public keys for the 6-digit SAS; custody signs KEY_ADD on the
// approving device and never leaves it.
export class PairingRoom extends DurableObject {
  async pairingCreate(rec) {
    await this.ctx.storage.put("pairing", rec);
    await this.ctx.storage.setAlarm(rec.expires);
    return { ok: true };
  }
  async pairingGet() {
    const rec = await this.ctx.storage.get("pairing");
    if (!rec) return null;
    if (rec.expires < Date.now() && rec.status === "pending") rec.status = "expired";
    return rec;
  }
  async pairingClaim(senderPub) {
    const rec = await this.pairingGet();
    if (!rec || rec.status !== "pending" || rec.kind !== "device")
      return { status: rec ? rec.status : "expired" };
    if (rec.senderPub && rec.senderPub !== senderPub)
      return { status: "claimed" };
    rec.senderPub = senderPub;
    await this.ctx.storage.put("pairing", rec);
    return { status: "pending", claimed: true };
  }
  async pairingDecide(status, fid, decision = {}) {
    const rec = await this.pairingGet();
    if (!rec || rec.status !== "pending") return rec;
    rec.status = status;
    if (fid) rec.fid = String(fid);
    if (rec.kind === "device") {
      rec.custody = decision.custody || null;
      rec.scopes = decision.scopes || rec.scopes;
      rec.durationDays = decision.durationDays || rec.durationDays;
    }
    await this.ctx.storage.put("pairing", rec);
    return rec;
  }
  async pairingStatus(receiptHash) {
    const rec = await this.pairingGet();
    if (!rec) return { status: "expired" };
    if (rec.kind !== "device" || !receiptHash ||
        rec.receiptHash !== receiptHash) return { status: "denied" };
    const out = { status: rec.status, kind: rec.kind,
      senderPub: rec.senderPub || null, scopes: rec.scopes,
      durationDays: rec.durationDays, expires: rec.expires,
      ...(rec.status === "approved" ? { fid: rec.fid,
        custody: rec.custody } : {}) };
    // Decision is single-read by the receiver holding the receipt.
    if (["approved", "denied", "fresh-signer"].includes(rec.status))
      await this.ctx.storage.deleteAll();
    return out;
  }
  // App-key release handoff mailbox: request + sealed result
  // only. Receipt hash gates polling; terminal result is
  // single-read, then the record is deleted.
  async handoffCreate(rec) {
    await this.ctx.storage.put("handoff", rec);
    await this.ctx.storage.setAlarm(rec.expires);
    return { ok: true };
  }
  async handoffGet() {
    const rec = await this.ctx.storage.get("handoff");
    if (!rec) return null;
    if (rec.expires < Date.now() && rec.status === "pending")
      rec.status = "expired";
    return rec;
  }
  async handoffResult(status, result) {
    const rec = await this.handoffGet();
    if (!rec || rec.status !== "pending")
      return { status: rec ? rec.status : "expired" };
    rec.status = status;
    rec.result = result || null;
    await this.ctx.storage.put("handoff", rec);
    return { status };
  }
  async handoffStatus(receiptHash) {
    const rec = await this.handoffGet();
    if (!rec) return { status: "expired" };
    if (!receiptHash || rec.receiptHash !== receiptHash)
      return { status: "denied" };
    const out = { status: rec.status, expires: rec.expires,
      ...(["done", "removed", "removal-queued", "renewed"]
        .includes(rec.status) ? { result: rec.result } : {}) };
    if (["done", "cancelled", "expired", "removed",
        "removal-queued", "renewed"].includes(rec.status))
      await this.ctx.storage.deleteAll();
    return out;
  }
  // Human -> agent invite mailbox: exact invite terms +
  // opaque context only. Claim/creator secrets are stored as
  // hashes; claiming registers the existing handoff mailbox.
  async inviteCreate(rec) {
    await this.ctx.storage.put("invite", rec);
    await this.ctx.storage.setAlarm(rec.expires);
    return { ok: true };
  }
  async inviteGet() {
    const rec = await this.ctx.storage.get("invite");
    if (!rec) return null;
    if (rec.expires < Date.now() && rec.status === "waiting")
      rec.status = "expired";
    return rec;
  }
  async inviteClaim(claimed) {
    const rec = await this.inviteGet();
    if (!rec || rec.status !== "waiting")
      return { status: rec ? rec.status : "expired" };
    rec.status = "claimed";
    rec.claimed = claimed;
    await this.ctx.storage.put("invite", rec);
    // Keep the record through approval so creator status can
    // name the pending/approved state; alarm at grant expiry.
    await this.ctx.storage.setAlarm(Math.max(rec.expires,
      claimed.expires || 0));
    return { status: "claimed" };
  }
  async inviteCancel() {
    const rec = await this.inviteGet();
    if (!rec) return { status: "expired" };
    if (rec.status === "waiting") {
      rec.status = "cancelled";
      await this.ctx.storage.put("invite", rec);
    }
    return { status: rec.status };
  }
  async alarm() {
    await this.ctx.storage.deleteAll();
  }

  // Rate-limit buckets reuse this class under "ratelimit:" names, one
  // object per bucket. Peek both buckets before recording either, so a
  // refusal by one does not burn quota in the other. The small race
  // between peek and record is acceptable for abuse control.
  async ratePeek({ limit, windowMs }) {
    const now = Date.now();
    const decision = rateDecision(await this.ctx.storage.get("hits"), limit, now, windowMs);
    await this.ctx.storage.put("hits", decision.hits);
    return { ok: decision.ok, retryAfterMs: decision.retryAfterMs };
  }
  async rateRecord({ windowMs }) {
    const now = Date.now();
    const hits = rateDecision(await this.ctx.storage.get("hits"), Infinity, now, windowMs).hits;
    hits.push(now);
    await this.ctx.storage.put("hits", hits);
    await this.ctx.storage.setAlarm(now + windowMs);
    return { ok: true };
  }
}

async function bundleWrite(request, env, cid, hypersnap) {
  const { recJson, sig, custodySig } = await readJson(request);
  const rec = JSON.parse(recJson);
  if (rec.credentialId !== cid || !(rec.prfSealed || rec.recoverySealed)) {
    return json(403, { error: "bundle write not authorized" });
  }
  const statement = `hyperpass-bundle-v1 cid=${cid} sha256=${await sha256Hex(recJson)}`;
  const oldBundle = await env.BUNDLES.getByName(cid).get();
  let ok = !!(oldBundle && oldBundle.signerPub &&
    await verifyEd25519(oldBundle.signerPub, statement, sig));
  if (!ok && rec.fid) {
    const signers = await hypersnap.signers(rec.fid);
    for (const signer of signers) {
      if (DEVICE_SCOPES.every((scope) => signer.scopes.includes(scope)) &&
          await verifyEd25519(signer.key, statement, sig)) {
        ok = true;
        break;
      }
    }
  }
  if (!ok && custodySig)
    ok = await custodySigOk(rec.custody, statement, custodySig);
  if (!ok) return json(403, { error: "bundle write not authorized" });
  const stub = env.BUNDLES.getByName(cid);
  const result = await stub.put(rec);
  return json(result.status, result.error ? { error: result.error } : { stored: result.stored });
}

// App-key envelope write. Native clients unlock only this
// envelope (passkey PRF) and sign with a scoped Ed25519 device
// signer authorized by custody via KEY_ADD; they never decrypt
// the account bundle and never hold custody. Browser Hyperpass
// may also sign with its device signer or custody. Authorization
// anchoring lives in app-key-write.js; a self-asserted signerPub
// on a first write is not proof.
async function appKeyBundleWrite(request, env, cid, hypersnap) {
  const { recJson, sig, custodySig } = await readJson(request, 2097152);
  const rec = JSON.parse(recJson);
  const recordError = appKeyRecordError(rec, cid);
  if (recordError) return json(403, { error: recordError });
  const recSha = await sha256Hex(recJson);
  const statement =
    `hyperpass-app-key-bundle-v1 cid=${cid} sha256=${recSha}`;
  const stub = env.BUNDLES.getByName(cid);
  const old = await stub.appKeyGet();
  const ok = await authorizeAppKeyWrite(
    { rec, old, statement, sig, custodySig }, {
      verifyEd25519, custodySigOk,
      signers: fid => hypersnap.signers(fid),
      fidForCustody: async custody => {
        try {
          const r = await hypersnap.nativeAccount(
            String(custody).replace(/^0x/i, ""));
          if (r && r.fid && r.fid !== "0") return r.fid;
        } catch { /* legacy FID: no native record, try below */ }
        try {
          const nodeBase = env.HYPERSNAP_NODE ||
            "https://hypersnap.castrater.xyz";
          const resp = await fetch(nodeBase +
            "/v2/farcaster/user/custody-address?custody_address=" +
            encodeURIComponent(custody));
          if (!resp.ok) return null;
          const u = (await resp.json()).user;
          return u && Number(u.fid) > 0 &&
            String(u.custody_address || "").toLowerCase() ===
              String(custody).toLowerCase() ? String(u.fid) : null;
        } catch { return null; }
      },
      now: () => Date.now(),
    });
  if (!ok) return json(403, { error: "app-key bundle write not authorized" });
  const result = await stub.appKeyPut(rec, recSha);
  return json(result.status, result.error ? { error: result.error }
    : { stored: result.stored });
}

async function directoryWrite(request, env, id) {
  const body = await readJson(request);
  const { version, sealed, writePub, sig } = body;
  if (!Number.isSafeInteger(version) || version < 1 ||
      !sealed || typeof sealed.iv !== "string" ||
      typeof sealed.ct !== "string" || sealed.ct.length > 65536 ||
      !/^[0-9a-f]{64}$/.test(String(writePub || "")) ||
      !/^[0-9a-f]{128}$/.test(String(sig || "")))
    return json(400, { error: "bad directory" });
  const signed = { version, sealed, writePub };
  const statement = `hyperpass-directory-v1 id=${id} version=${version} sha256=${await sha256Hex(JSON.stringify(signed))}`;
  if (!(await verifyEd25519(writePub, statement, sig)))
    return json(403, { error: "directory write not authorized" });
  const result = await env.BUNDLES.getByName("directory:" + id)
    .directoryPut(signed);
  return json(result.status, result.error ? { error: result.error } :
    { stored: result.stored });
}

async function xVerify(request, hypersnap) {
  const { fid, url } = await readJson(request);
  if (!/^https:\/\/(x|twitter)\.com\/[A-Za-z0-9_]+\/status\/\d+/.test(String(url))) {
    return json(400, { error: "paste the post URL, like https://x.com/you/status/123" });
  }
  const response = await fetch(
    `https://publish.twitter.com/oembed?url=${encodeURIComponent(url)}`,
  );
  if (!response.ok) return json(502, { error: "could not read that post" });
  const post = await response.json();
  const handle = String(post.author_url || "").replace(/\/$/, "").split("/").pop();
  const match = String(post.html || "").match(/\b([0-9a-fA-F]{128})\b/);
  if (!handle || !match) return json(400, { error: "no proof signature found in that post" });
  const statement = `hypersnap-x-link-v1 fid=${fid} handle=${handle.toLowerCase()}`;
  const signers = await hypersnap.signers(fid);
  for (const signer of signers) {
    if (await verifyEd25519(signer.key, statement, match[1])) {
      return json(200, { verified: true, fid: String(fid), handle, postUrl: url });
    }
  }
  return json(400, { error: `signature in that post does not match FID ${fid} and @${handle}` });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const hypersnap = new Hypersnap(env);
    try {
      if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: {
        "access-control-allow-origin": "*",
        "access-control-allow-headers": "Content-Type",
        "access-control-allow-methods": "GET, PUT, POST, OPTIONS",
        "access-control-max-age": "86400",
      } });
      if (url.pathname === "/.well-known/apple-app-site-association" &&
          request.method === "GET") {
        // Native passkeys: RP hyperpass.castrater.xyz. Apps list is
        // "TEAMID.bundleId" entries from the APPLE_APP_IDS var
        // (comma-separated); empty until a native app registers its
        // Team ID + bundle ID. Entitlement in the app:
        // webcredentials:hyperpass.castrater.xyz
        const apps = String(env.APPLE_APP_IDS || "").split(",")
          .map(x => x.trim()).filter(x => /^[A-Z0-9]{10}\.[A-Za-z0-9.-]+$/.test(x));
        return new Response(JSON.stringify({ webcredentials: { apps } }), {
          headers: { "content-type": "application/json",
            "cache-control": "public, max-age=3600" } });
      }
      if (url.pathname === "/api/native/v1/config" &&
          request.method === "GET") {
        // Headless native contract discovery. No UI, no popup: the
        // native app owns its sheet; Hyperpass serves ciphertext
        // and constants only. PRF output never leaves the device.
        return json(200, { v: 1, rpId: "hyperpass.castrater.xyz",
          origin: "https://hyperpass.castrater.xyz",
          prfSalt: "aHlwZXJzbmFwLWF1dGgtcHJmLXYx",
          prfSaltUtf8: "hypersnap-auth-prf-v1",
          userVerification: "required",
          minOS: { iOS: "18.0", macOS: "15.0" },
          challenge: "/api/native/v1/challenge",
          bundle: "/api/bundle/<credentialId>",
          directory: "/api/directory/<directoryId>",
          appKeyBundle: "/api/app-key-bundle/<credentialId>",
          nativeContract: {
            handoff: {
              kinds: ["release", "setup", "delegate", "anchor",
        "anchor-renew"],
              sourceLabel: "optional device/source label on " +
                "delegate/anchor requests; returned in meta " +
                "and grant, display only",
              actingFor: "optional scoped-request roles " +
                "{mode:self|agent,author:{fid,name}," +
                "sponsor:{fid,name},operator:{label}}; " +
                "agent distinguishes author from sponsor/" +
                "operator, resolved roles returned in meta " +
                "and grant with verified flags",
              setup: "kind=setup, mode=release|delegate|anchor|anchor-renew; " +
                "account " +
                "(create ID profile-first or unlock), item " +
                "create+seal, approve, one sheet; no payload " +
                "through the relay",
              delegate: "kind=delegate, or setup mode=delegate, " +
                "with scopes + until; sealed scoped signer, " +
                "never the full item",
              anchor: "kind=anchor, or setup mode=anchor, with " +
                "scopes + until + targetPub/targetName + " +
                "sequence; sealed main item signs one pointer " +
                "record to the caller-held delegate key, grant " +
                "document sealed back, no seed",
              resultMeta: "result.meta {v,fid,profile,app,item," +
                "label,actingFor,setup{mode,createdAccount,createdItem," +
                "existingItem},itemId,signerId,signerDid,scopes," +
                "until,proof} beside ciphertext; existing-grant " +
                "Remove/Renew finishes removed|removal-queued|" +
                "renewed with result.meta status/effectiveUntil/" +
                "pointerUntil/accessBlocked/anchor, no ciphertext",
              agentInvite: "POST /api/agent-invite {terms,context} " +
                "-> claimUrl/code/prompt; agent POST " +
                "/api/agent-invite/<id>/claim {claim,requestId," +
                "publicKey,targetPub?,targetName?,sequence?} " +
                "registers exact request automatically; creator " +
                "POST /api/agent-invite/<id>/status {receipt}",
              release: "/api/app-key-handoff/request",
              approve: "/auth#app-key-handoff=<id>",
              poll: "/api/app-key-handoff/<id>/status",
              recipientKey: "ephemeral P-256, raw uncompressed " +
                "65-byte public key, base64url",
              seal: "ECDH + HKDF-SHA256 salt=requestId " +
                "info=hyperpass-release-app-key-v1, AES-256-GCM " +
                "nonce prepended, AAD=requestId",
              maxExpiryMinutes: 10, setupMaxExpiryMinutes: 30,
              pollAuth: "receipt secret returned at request; " +
                "terminal result single-read then deleted",
              custodyInNativeApp: false,
              teamIdOrAasaRequired: false,
            },
            envelopeOnly: true,
            custodyInNativeApp: false,
            accountBundle: "do not fetch or decrypt",
            writeProof: {
              alg: "Ed25519",
              swift: "Curve25519.Signing",
              authorization: "custody KEY_ADD via pairing approval",
              pairing: "/api/pairing-signer/request",
              scopes: DEVICE_SCOPES,
              scopeNames: ["cast.publish", "cast.remove",
                "reaction.like", "reaction.remove", "link.follow",
                "link.unfollow", "profile.update"],
              maxDurationDays: 30,
              statement: "hyperpass-app-key-bundle-v1 " +
                "cid=<credentialId> sha256=<hex sha256(recJson)>",
              sig: "hex Ed25519 signature over statement UTF-8",
              replay: "statement binds record hash; updatedAt " +
                "must strictly increase; identical replay is a no-op",
              revocation: "KEY_REMOVE or signer expiry; relay " +
                "checks live signer on every write",
            },
            forbiddenRelayItems: ["hyperpass/custody-seed",
              "hyperpass/encrypted-backup-record"],
            firstSeal: "browser Hyperpass creates the envelope; " +
              "native first write needs a live device signer",
          },
          errors: ["cancelled", "expired", "prf_unavailable",
            "no_bundle", "no_app_key_bundle", "decrypt_failed",
            "wrong_account", "network"] });
      }
      if (url.pathname === "/api/native/v1/challenge" &&
          request.method === "POST") {
        // Freshness challenge for the authenticator ceremony. The
        // server does not verify the assertion and never sees PRF
        // output: proof of unlock is local AES-GCM decryption of
        // the bundle plus custody match. Challenge is single-use
        // by client discipline; expiry is advisory (5 minutes).
        const bytes = crypto.getRandomValues(new Uint8Array(32));
        let bin = ""; for (const b of bytes) bin += String.fromCharCode(b);
        return json(200, {
          challenge: btoa(bin).replace(/\+/g, "-").replace(/\//g, "_")
            .replace(/=+$/, ""),
          expires: Date.now() + 300000 });
      }
      if (url.pathname.startsWith("/api/app-key-bundle/")) {
        const cid = decodeURIComponent(
          url.pathname.slice("/api/app-key-bundle/".length));
        if (!/^[A-Za-z0-9_-]{8,512}$/.test(cid))
          return json(400, { error: "bad credential id" });
        if (request.method === "GET") {
          const rec = await env.BUNDLES.getByName(cid).appKeyGet();
          return rec ? json(200, rec)
            : json(404, { error: "no app-key bundle" });
        }
        if (request.method === "PUT")
          return appKeyBundleWrite(request, env, cid, hypersnap);
      }
      if (url.pathname === "/api/pfp" && request.method === "GET") {
        // Generic profile-picture proxy: sandboxed embeds cannot load
        // arbitrary image hosts (CSP, CORS). Resolve pfp URL from node
        // user data, fetch with size cap, serve with CORS + cache.
        const fid = url.searchParams.get("fid") || "";
        if (!/^\d{1,19}$/.test(fid)) return json(400, { error: "bad fid" });
        const nodeBase = env.HYPERSNAP_NODE || "https://hypersnap.castrater.xyz";
        const ud = await fetch(nodeBase + "/v1/userDataByFid?fid=" + fid);
        if (!ud.ok) return json(502, { error: "node read failed" });
        const messages = (await ud.json()).messages || [];
        let pfp = null;
        for (const m of messages) {
          const b = m.data && m.data.userDataBody;
          if (b && b.type === "USER_DATA_TYPE_PFP") pfp = b.value;
        }
        if (!pfp) return json(404, { error: "no pfp" });
        let target;
        try { target = new URL(pfp); } catch { return json(502, { error: "bad pfp url" }); }
        if (target.protocol !== "https:" ||
            /^(localhost|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(target.hostname))
          return json(502, { error: "pfp url not allowed" });
        const img = await fetch(target, { redirect: "follow" });
        const type = img.headers.get("content-type") || "";
        if (!img.ok || !type.startsWith("image/"))
          return json(502, { error: "pfp fetch failed" });
        const buf = await img.arrayBuffer();
        if (buf.byteLength > 2097152) return json(502, { error: "pfp too large" });
        return new Response(buf, { headers: {
          "content-type": type,
          "cache-control": "public, max-age=86400",
          "access-control-allow-origin": "*",
          "x-content-type-options": "nosniff",
        } });
      }
      if (url.pathname === "/api/registration-info") {
        return json(200, await hypersnap.registrationInfo());
      }
      if (url.pathname === "/api/native-account") {
        return json(200, await hypersnap.nativeAccount(url.searchParams.get("custody")));
      }
      if (url.pathname === "/api/signers") {
        return json(200, { signers: await hypersnap.signers(url.searchParams.get("fid")) });
      }
      if (url.pathname.startsWith("/api/directory/")) {
        const id = decodeURIComponent(url.pathname.slice("/api/directory/".length));
        if (!/^[A-Za-z0-9_-]{16,64}$/.test(id))
          return json(400, { error: "bad directory id" });
        if (request.method === "GET") {
          const dir = await env.BUNDLES.getByName("directory:" + id)
            .directoryGet();
          return dir ? json(200, dir) : json(404, { error: "no directory" });
        }
        if (request.method === "PUT") return directoryWrite(request, env, id);
      }
      if (url.pathname.startsWith("/api/bundle/")) {
        const cid = decodeURIComponent(url.pathname.slice("/api/bundle/".length));
        if (request.method === "GET") {
          const bundle = await env.BUNDLES.getByName(cid).get();
          return bundle ? json(200, bundle) : json(404, { error: "no bundle" });
        }
        if (request.method === "PUT") return bundleWrite(request, env, cid, hypersnap);
      }
      if (url.pathname === "/api/agent-invite" &&
          request.method === "POST") {
        const body = await readJson(request);
        const made = await createRelayInvite(body);
        if (made.error) return json(400, { error: made.error });
        const ip = request.headers.get("cf-connecting-ip") ||
          String(request.headers.get("x-forwarded-for") || "")
            .split(",")[0].trim() || "unknown";
        const bucket = env.PAIRS.getByName(
          "ratelimit:invite:" + await sha256Hex(ip));
        const peek = await bucket.ratePeek(
          { limit: 10, windowMs: 300000 });
        if (!peek.ok) return json(429, { error: "rate limited",
          retryAfterSeconds: Math.ceil(peek.retryAfterMs / 1000) });
        await bucket.rateRecord({ windowMs: 300000 });
        const randHex = n =>
          [...crypto.getRandomValues(new Uint8Array(n))]
            .map(b => b.toString(16).padStart(2, "0")).join("");
        const id = randHex(24), claim = randHex(24),
          receipt = randHex(24);
        const rec = { status: "waiting", invite: made.invite,
          context: made.context, expires: made.expires,
          createdAt: Date.now(),
          claimHash: await sha256Hex(claim),
          receiptHash: await sha256Hex(receipt), claimed: null };
        await env.PAIRS.getByName("agent-invite:" + id)
          .inviteCreate(rec);
        const summary = inviteSummary(made.invite, made.context);
        const claimUrl = url.origin + "/auth#agent-invite=" +
          id + "." + claim;
        const code = id + "." + claim;
        return json(200, { id, receipt, status: "waiting",
          expires: made.expires, claimUrl, code, summary,
          prompt: invitePrompt({ claimUrl, code, summary,
            expires: made.expires }),
          statusPoll: "/api/agent-invite/" + id + "/status" });
      }
      if (url.pathname.startsWith("/api/agent-invite/")) {
        const rest = decodeURIComponent(
          url.pathname.slice("/api/agent-invite/".length));
        const [id, action] = rest.split("/");
        if (!/^[0-9a-f]{48}$/.test(id))
          return json(404, { error: "not found" });
        const stub = env.PAIRS.getByName("agent-invite:" + id);
        const rec = await stub.inviteGet();
        if (!rec) return json(200, { status: "expired" });
        const body = request.method === "POST"
          ? await readJson(request) : {};
        const claimOk = body.claim &&
          await sha256Hex(String(body.claim)) === rec.claimHash;
        const receiptOk = body.receipt &&
          await sha256Hex(String(body.receipt)) ===
            rec.receiptHash;
        const summary = inviteSummary(rec.invite, rec.context);
        if (action === "preview" && request.method === "POST") {
          if (!claimOk && !receiptOk)
            return json(403, { error: "invite code not recognized" });
          return json(200, { status: rec.status,
            expires: rec.expires, summary,
            ...(rec.claimed ? { approveUrl: rec.claimed.approveUrl,
              requestDigest: rec.claimed.requestDigest,
              approvalExpires: rec.claimed.expires } : {}) });
        }
        if (action === "claim" && request.method === "POST") {
          if (!claimOk)
            return json(403, { error: "invite code not recognized" });
          const claimed = await claimRelayInvite(rec, body);
          if (claimed.error)
            return json(claimed.status || 400,
              { error: claimed.error });
          const { req, error } =
            validateHandoffRequest(claimed.request);
          if (error) return json(400, { error });
          const exact = await verifyHandoffInitiation(req);
          if (exact.error) return json(400, { error: exact.error });
          const randHex = n =>
            [...crypto.getRandomValues(new Uint8Array(n))]
              .map(b => b.toString(16).padStart(2, "0")).join("");
          const handoffId = randHex(24), receipt = randHex(24);
          const approveUrl = url.origin +
            "/auth#app-key-handoff=" + handoffId;
          const claimRec = { handoffId, approveUrl,
            requestDigest: req.initiation.requestDigest,
            expires: req.expires, claimedAt: Date.now() };
          // Claim first (single winner), then register handoff.
          const won = await stub.inviteClaim(claimRec);
          if (won.status !== "claimed")
            return json(409, { error: "invite already " +
              won.status, status: won.status });
          await env.PAIRS.getByName("handoff:" + handoffId)
            .handoffCreate({ status: "pending", ...req,
              receiptHash: await sha256Hex(receipt) });
          return json(200, { status: "claimed", summary,
            approveUrl, receipt,
            poll: "/api/app-key-handoff/" + handoffId + "/status",
            requestDigest: claimRec.requestDigest,
            expires: req.expires });
        }
        if (action === "status" && request.method === "POST") {
          if (!receiptOk)
            return json(403, { error: "invite receipt not recognized" });
          let approval = null;
          if (rec.claimed) {
            const h = await env.PAIRS.getByName(
              "handoff:" + rec.claimed.handoffId).handoffGet();
            approval = !h ? "complete"
              : h.status === "pending" ? "pending-approval"
              : h.status === "done" ? "approved" : h.status;
          }
          return json(200, { status: rec.status,
            approval, expires: rec.expires, summary,
            ...(rec.claimed ? {
              approveUrl: rec.claimed.approveUrl,
              requestDigest: rec.claimed.requestDigest,
              approvalExpires: rec.claimed.expires } : {}) });
        }
        if (action === "cancel" && request.method === "POST") {
          if (!receiptOk)
            return json(403, { error: "invite receipt not recognized" });
          const out = await stub.inviteCancel();
          return json(out.status === "claimed" ? 409 : 200, out);
        }
        return json(404, { error: "not found" });
      }
      if (url.pathname === "/api/app-key-handoff/request" &&
          request.method === "POST") {
        const body = await readJson(request);
        const { req, error } = validateHandoffRequest(body);
        if (error) return json(400, { error });
        const exact = await verifyHandoffInitiation(req);
        if (exact.error) return json(400, { error: exact.error });
        const ip = request.headers.get("cf-connecting-ip") ||
          String(request.headers.get("x-forwarded-for") || "")
            .split(",")[0].trim() || "unknown";
        const buckets = [
          { stub: env.PAIRS.getByName(
              "ratelimit:ip:" + await sha256Hex(ip)), limit: 10 },
          { stub: env.PAIRS.getByName("ratelimit:handoff:" +
              await sha256Hex(req.requestId)), limit: 3 },
        ];
        for (const bucket of buckets) {
          const peek = await bucket.stub.ratePeek(
            { limit: bucket.limit, windowMs: 300000 });
          if (!peek.ok) return json(429, { error: "rate limited",
            retryAfterSeconds: Math.ceil(peek.retryAfterMs / 1000) });
        }
        for (const bucket of buckets)
          await bucket.stub.rateRecord({ windowMs: 300000 });
        const randHex = n =>
          [...crypto.getRandomValues(new Uint8Array(n))]
            .map(b => b.toString(16).padStart(2, "0")).join("");
        const id = randHex(24), receipt = randHex(24);
        const rec = { status: "pending", ...req,
          receiptHash: await sha256Hex(receipt) };
        await env.PAIRS.getByName("handoff:" + id).handoffCreate(rec);
        return json(200, { id, receipt, kind: req.kind,
          mode: req.mode || null, expires: req.expires,
          approveUrl: url.origin + "/auth#app-key-handoff=" + id,
          poll: "/api/app-key-handoff/" + id + "/status" });
      }
      if (url.pathname.startsWith("/api/app-key-handoff/")) {
        const rest = decodeURIComponent(
          url.pathname.slice("/api/app-key-handoff/".length));
        const [id, action] = rest.split("/");
        if (!/^[0-9a-f]{48}$/.test(id))
          return json(404, { error: "not found" });
        const stub = env.PAIRS.getByName("handoff:" + id);
        if (!action && request.method === "GET") {
          // Approve surface reads the request. The id is a
          // 192-bit capability in the URL fragment; receipt and
          // result never leave through this route.
          const rec = await stub.handoffGet();
          if (!rec) return json(200, { status: "expired" });
          return json(200, { status: rec.status, kind: rec.kind,
            mode: rec.mode || null, scopes: rec.scopes || null,
            until: rec.until || null,
            targetPub: rec.targetPub || null,
            targetName: rec.targetName || null,
            sequence: rec.sequence || null,
            displayName: rec.displayName || "",
            app: rec.app, item: rec.item, label: rec.label,
            sourceLabel: rec.sourceLabel || "",
            actingFor: rec.actingFor || null,
            initiation: rec.initiation || null,
            context: rec.context || null,
            purpose: rec.purpose, requestId: rec.requestId,
            publicKey: rec.publicKey, expires: rec.expires });
        }
        if (action === "result" && request.method === "POST") {
          // Meta is bound to the registered request: app/item,
          // setup mode, delegate scopes/until must match.
          const rec = await stub.handoffGet();
          const { status, result, error } =
            validateHandoffResult(await readJson(request), rec);
          if (error) return json(400, { error });
          const out = await stub.handoffResult(status, result);
          return json(out.status === status ? 200 : 409, out);
        }
        if (action === "status" && request.method === "POST") {
          const body = await readJson(request);
          const receipt = String(body.receipt || "");
          const out = await stub.handoffStatus(
            receipt ? await sha256Hex(receipt) : "");
          return json(out.status === "denied" ? 403 : 200, out);
        }
        return json(404, { error: "not found" });
      }
      if (url.pathname === "/api/pairing-signer/request" && request.method === "POST") {
        const body = await readJson(request);
        const allowed = ["cast.publish", "cast.remove", "reaction.like",
          "reaction.remove", "link.follow", "link.unfollow", "profile.update"];
        const scopes = Array.isArray(body.scopes) ? body.scopes : [];
        const kind = body.kind === "device" ? "device" : "app";
        const durationDays = [1, 7, 30].includes(body.durationDays)
          ? body.durationDays : 7;
        if (!/^[0-9a-fA-F]{64}$/.test(String(body.pubkey || "")) ||
            !scopes.length || scopes.some(x => !allowed.includes(x)) ||
            (kind === "device" && !(await validPairingPub(body.pairingPub))))
          return json(400, { error: "bad pubkey, scope, or pairing key" });
        // Unauthenticated endpoint, so cap request creation: 10 per
        // 5 minutes per IP, 3 per 5 minutes per signer pubkey. Raw
        // IPs are never stored, only their hash names the bucket.
        const ip = request.headers.get("cf-connecting-ip") ||
          String(request.headers.get("x-forwarded-for") || "").split(",")[0].trim() ||
          "unknown";
        const buckets = [
          { stub: env.PAIRS.getByName("ratelimit:ip:" + await sha256Hex(ip)), limit: 10 },
          { stub: env.PAIRS.getByName("ratelimit:pubkey:" + String(body.pubkey).toLowerCase()), limit: 3 },
        ];
        for (const bucket of buckets) {
          const peek = await bucket.stub.ratePeek({ limit: bucket.limit, windowMs: 300000 });
          if (!peek.ok) return json(429, { error: "rate limited",
            retryAfterSeconds: Math.ceil(peek.retryAfterMs / 1000) });
        }
        for (const bucket of buckets) await bucket.stub.rateRecord({ windowMs: 300000 });
        const randHex = n => [...crypto.getRandomValues(new Uint8Array(n))]
          .map(b => b.toString(16).padStart(2, "0")).join("");
        const id = randHex(24);
        const receipt = kind === "device" ? randHex(24) : null;
        const rec = { status: "pending", kind,
          pubkey: String(body.pubkey).toLowerCase(),
          pairingPub: kind === "device" ? String(body.pairingPub) : null,
          senderPub: null, receiptHash: receipt ? await sha256Hex(receipt) : null,
          app: String(body.app || (kind === "device" ? "Hyperpass device" : "an app"))
            .replace(/[<>"']/g, "").slice(0, 64),
          context: String(body.context || "").slice(0, 200),
          postId: String(body.postId || "").slice(0, 100), scopes, durationDays,
          expires: Date.now() + 300000 };
        await env.PAIRS.getByName("pairing:" + id).pairingCreate(rec);
        return json(200, { id, receipt, expires: rec.expires,
          approveUrl: url.origin + "/auth#pairing-approve=" + id });
      }
      if (url.pathname.startsWith("/api/pairing-signer/")) {
        const rest = decodeURIComponent(url.pathname.slice("/api/pairing-signer/".length));
        const [id, action] = rest.split("/");
        if (!/^[0-9a-f]{48}$/.test(id)) return json(404, { error: "not found" });
        const stub = env.PAIRS.getByName("pairing:" + id);
        if (action === "claim" && request.method === "POST") {
          const body = await readJson(request);
          if (!(await validPairingPub(body.senderPub)))
            return json(400, { error: "bad sender key" });
          const claimed = await stub.pairingClaim(String(body.senderPub));
          return json(claimed.status === "claimed" ? 409 : 200, claimed);
        }
        if (action === "status" && request.method === "POST") {
          const body = await readJson(request);
          const receipt = String(body.receipt || "");
          const out = await stub.pairingStatus(
            receipt ? await sha256Hex(receipt) : "");
          return json(out.status === "denied" && !out.kind ? 403 : 200, out);
        }
        if (action) return json(404, { error: "not found" });
        if (request.method === "GET") {
          const rec = await stub.pairingGet();
          if (!rec) return json(200, { status: "expired" });
          if (rec.status === "approved" && rec.fid) {
            const typeMap = { "cast.publish": 1, "cast.remove": 2,
              "reaction.like": 3, "reaction.remove": 4,
              "link.follow": 5, "link.unfollow": 6, "profile.update": 11 };
            const live = await hypersnap.signers(rec.fid);
            const ok = live.some(x => x.key === rec.pubkey &&
              rec.scopes.every(sc => (x.scopes || []).includes(typeMap[sc])) &&
              (!x.expiresAt || x.expiresAt * 1000 > Date.now()));
            if (!ok) return json(200, { status: "pending", kind: rec.kind,
              app: rec.app, context: rec.context, postId: rec.postId,
              scopes: rec.scopes, pubkey: rec.pubkey,
              pairingPub: rec.pairingPub, durationDays: rec.durationDays });
          }
          return json(200, { status: rec.status, kind: rec.kind, app: rec.app,
            context: rec.context, postId: rec.postId, scopes: rec.scopes,
            pubkey: rec.pubkey, pairingPub: rec.pairingPub,
            durationDays: rec.durationDays,
            ...(rec.status === "approved" || rec.status === "fresh-signer"
              ? { fid: rec.fid } : {}) });
        }
        if (request.method === "POST") {
          const body = await readJson(request);
          const status = ["approved", "fresh-signer"].includes(body.status)
            ? body.status : "denied";
          const allowed = ["cast.publish", "cast.remove", "reaction.like",
            "reaction.remove", "link.follow", "link.unfollow", "profile.update"];
          const decision = {
            custody: /^0x[0-9a-fA-F]{40}$/.test(String(body.custody || ""))
              ? String(body.custody) : null,
            scopes: Array.isArray(body.scopes) &&
              body.scopes.length && body.scopes.every(x => allowed.includes(x))
              ? body.scopes : null,
            durationDays: [1, 7, 30].includes(body.durationDays)
              ? body.durationDays : null,
          };
          const rec = await stub.pairingDecide(status, body.fid, decision);
          return json(200, { status: rec ? rec.status : "expired" });
        }
      }
      if (url.pathname === "/api/x-verify" && request.method === "POST") {
        return xVerify(request, hypersnap);
      }
      if (url.pathname.startsWith("/api/ipns-record/") && request.method === "GET") {
        const name = decodeURIComponent(url.pathname.slice("/api/ipns-record/".length));
        const rec = await env.BUNDLES.getByName("ipns:" + name).ipnsGet();
        // Unknown name is an expected state, not an error.
        return rec
          ? json(200, { name, published: true, value: rec.value, sequence: rec.sequence, validity: rec.validity })
          : json(200, { name, published: false, sequence: 0 });
      }
      if (url.pathname === "/api/ipns-record" && request.method === "POST") {
        const { name, record } = await readJson(request);
        if (typeof name !== "string" || typeof record !== "string" || record.length > 8192)
          return json(400, { error: "name and record required" });
        const decoded = decodeRecordBase64(record);
        if (!decoded)
          return json(400, { error: "record must be base64" });
        const envelope = decoded.bytes;
        const verified = await verifyIpnsRecord(name, envelope);
        if (verified.error) return json(400, { error: verified.error });
        const stored = await env.BUNDLES.getByName("ipns:" + name).ipnsPut({
          value: verified.value, sequence: verified.sequence,
          validity: verified.validity,
          record: decoded.normalized,
        });
        if (stored.status !== 200) return json(stored.status, stored);
        await env.BUNDLES.getByName("ipns:index").ipnsIndexAdd(name);
        const routed = await pushToRouting(name, envelope, env).catch(() => false);
        return json(200, { name, value: verified.value,
          sequence: verified.sequence, routed });
      }
      if (url.pathname === "/api/ipns-host/push" && request.method === "POST") {
        const pushed = await relayIpnsPush(request, env);
        return json(pushed.status, pushed.body);
      }
      if (url.pathname.startsWith("/api/ipns-host/keys/") && request.method === "GET") {
        const name = decodeURIComponent(url.pathname.slice("/api/ipns-host/keys/".length));
        const host = await relayIpnsKeys(name, env);
        return json(host.status, host.body);
      }
      if (url.pathname === "/api/submit" && request.method === "POST") {
        const { message } = await readJson(request);
        return json(200, await hypersnap.submit(fromHex(message)));
      }
      return json(404, { error: "not found" });
    } catch (error) {
      if (error instanceof GrpcError) {
        const status = error.status === 5 ? 404 : 502;
        return json(status, { error: error.message });
      }
      return json(502, { error: String(error?.message || error) });
    }
  },

  // IPNS records expire out of routing; re-push stored records daily
  // while they are still valid. Only the signed record is held, so
  // this cannot move anyone's pointer, only keep it alive.
  async scheduled(event, env) {
    const names = await env.BUNDLES.getByName("ipns:index").ipnsIndexList();
    for (const name of names) {
      const rec = await env.BUNDLES.getByName("ipns:" + name).ipnsGet();
      if (!rec || Date.parse(rec.validity) < Date.now() + 86400e3) continue;
      const envelope = Uint8Array.from(atob(rec.record), (c) => c.charCodeAt(0));
      await pushToRouting(name, envelope, env).catch(() => false);
    }
  },
};
