import { DurableObject } from "cloudflare:workers";
import { Hypersnap, GrpcError } from "./hypersnap.js";
import { fromHex } from "./proto.js";
import { rateDecision } from "./ratelimit.js";
import { verifySiteRecord, pushToRouting } from "./site-record.js";
import { relaySitePush, relayHostKeys } from "./site-push.js";
import { verifyCert, authorizeIntent, verifyRevoke,
  emptyDelegationState, applyRegister, applyRevoke,
  applyPublishIntent } from "./site-delegation.js";
import { SITE_HELLO_CID, SITE_HELLO_HTML, SITE_HELLO_CID_LEGACY,
  SITE_HELLO_HTML_LEGACY } from "./site-hello.js";

const MAX_BODY = 262144;
// Device signer scopes. Bundle write accepts any live signer holding
// these; requiring verify scope 12 broke framed/partitioned sessions
// whose fresh device signer never carries it.
const DEVICE_SCOPES = [1, 2, 3, 4, 5, 6, 11];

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

async function readJson(request) {
  const length = Number(request.headers.get("content-length") || 0);
  if (length > MAX_BODY) throw new Error("body too large");
  const text = await request.text();
  if (text.length > MAX_BODY) throw new Error("body too large");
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

  // Site records reuse this class under "site:<ipns name>" and the
  // "site:index" singleton listing names for daily republishing.
  async siteGet() {
    return (await this.ctx.storage.get("site")) || null;
  }
  async sitePut(rec) {
    const old = await this.siteGet();
    if (old && rec.sequence <= old.sequence)
      return { status: 409, error: "sequence must increase", sequence: old.sequence };
    await this.ctx.storage.put("site", rec);
    return { status: 200, sequence: rec.sequence };
  }
  async siteIndexAdd(name) {
    const names = (await this.ctx.storage.get("names")) || [];
    if (!names.includes(name)) {
      names.push(name);
      await this.ctx.storage.put("names", names);
    }
    return names.length;
  }
  async siteIndexList() {
    return (await this.ctx.storage.get("names")) || [];
  }

  // Site-publish delegations reuse this class under
  // "site-delegation:<ipns name>": one object per site address, so
  // registration, revocation, and the monotonic sequence guard for
  // a site are serialized in one place. Only certs, signatures, and
  // the reserved sequence are stored, never key material.
  async siteDelegationState() {
    return (await this.ctx.storage.get("siteDelegation")) ||
      emptyDelegationState();
  }
  async siteDelegationRegister(cert, sig) {
    const state = await this.siteDelegationState();
    const result = applyRegister(state, cert, sig);
    if (result.status === 200)
      await this.ctx.storage.put("siteDelegation", state);
    return result;
  }
  async siteDelegationRevoke(certId) {
    const state = await this.siteDelegationState();
    const result = applyRevoke(state, certId);
    await this.ctx.storage.put("siteDelegation", state);
    return result;
  }
  async sitePublishIntent(cert, sig, intent) {
    const state = await this.siteDelegationState();
    const result = applyPublishIntent(state, cert, sig, intent);
    if (result.status === 200)
      await this.ctx.storage.put("siteDelegation", state);
    return result;
  }
}

// One Durable Object per pairing ID. Holds only public keys and the
// sealed payload, expires by alarm, sealed payload is single-read.
export class PairingRoom extends DurableObject {
  async request({ role, pub }) {
    const pair = (await this.ctx.storage.get("pair")) || {};
    pair.exp = Date.now() + 300000;
    if (role === "desktop") pair.desktopPub = pub;
    else {
      pair.requested = true;
      pair.pub = pub;
    }
    await this.ctx.storage.put("pair", pair);
    await this.ctx.storage.setAlarm(pair.exp);
    return { ok: true };
  }

  async seal({ sealed, pub }) {
    const pair = (await this.ctx.storage.get("pair")) || {};
    pair.exp = Date.now() + 300000;
    pair.sealed = sealed;
    pair.sealPub = pub;
    await this.ctx.storage.put("pair", pair);
    await this.ctx.storage.setAlarm(pair.exp);
    return { ok: true };
  }

  async poll() {
    const pair = await this.ctx.storage.get("pair");
    if (!pair || pair.exp < Date.now()) {
      await this.ctx.storage.deleteAll();
      return null;
    }
    if (pair.sealed) {
      const result = { sealed: pair.sealed, pub: pair.sealPub };
      await this.ctx.storage.deleteAll();
      return result;
    }
    return {
      requested: Boolean(pair.requested),
      pub: pair.pub,
      desktopPub: pair.desktopPub,
    };
  }

  async alarm() {
    await this.ctx.storage.deleteAll();
  }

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
  async pairingDecide(status, fid) {
    const rec = await this.pairingGet();
    if (!rec || rec.status !== "pending") return rec;
    rec.status = status;
    if (fid) rec.fid = String(fid);
    await this.ctx.storage.put("pairing", rec);
    return rec;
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
  const { recJson, sig } = await readJson(request);
  const rec = JSON.parse(recJson);
  if (rec.credentialId !== cid || !(rec.prfSealed || rec.recoverySealed)) {
    return json(403, { error: "bundle write not authorized" });
  }
  const statement = `hyperpass-bundle-v1 cid=${cid} sha256=${await sha256Hex(recJson)}`;
  let ok = await verifyEd25519(rec.signerPub, statement, sig);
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
  if (!ok) return json(403, { error: "bundle write not authorized" });
  const stub = env.BUNDLES.getByName(cid);
  const result = await stub.put(rec);
  return json(result.status, result.error ? { error: result.error } : { stored: result.stored });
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
      if (url.pathname.startsWith("/api/bundle/")) {
        const cid = decodeURIComponent(url.pathname.slice("/api/bundle/".length));
        if (request.method === "GET") {
          const bundle = await env.BUNDLES.getByName(cid).get();
          return bundle ? json(200, bundle) : json(404, { error: "no bundle" });
        }
        if (request.method === "PUT") return bundleWrite(request, env, cid, hypersnap);
      }
      if (url.pathname === "/api/pair-request" && request.method === "POST") {
        const body = await readJson(request);
        return json(200, await env.PAIRS.getByName(String(body.id).slice(0, 128)).request(body));
      }
      if (url.pathname === "/api/pair-seal" && request.method === "POST") {
        const body = await readJson(request);
        return json(200, await env.PAIRS.getByName(String(body.id).slice(0, 128)).seal(body));
      }
      if (url.pathname.startsWith("/api/pair/") && request.method === "GET") {
        const pid = decodeURIComponent(url.pathname.slice("/api/pair/".length));
        const pair = await env.PAIRS.getByName(pid).poll();
        return pair ? json(200, pair) : json(404, { error: "pairing expired" });
      }
      if (url.pathname === "/api/pairing-signer/request" && request.method === "POST") {
        const body = await readJson(request);
        const allowed = ["cast.publish", "reaction.like", "reaction.remove", "link.follow", "link.unfollow"];
        const scopes = Array.isArray(body.scopes) ? body.scopes : [];
        if (!/^[0-9a-fA-F]{64}$/.test(String(body.pubkey || "")) ||
            !scopes.length || scopes.some(x => !allowed.includes(x)))
          return json(400, { error: "bad pubkey or scope" });
        // Unauthenticated endpoint, so cap request creation: 10 per
        // 5 minutes per IP, 3 per 5 minutes per signer pubkey. The
        // pubkey cap doubles as the pending-request cap, since
        // requests expire in 5 minutes. Raw IPs are never stored,
        // only their hash names the bucket.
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
        const id = [...crypto.getRandomValues(new Uint8Array(24))]
          .map(b => b.toString(16).padStart(2, "0")).join("");
        const rec = { status: "pending", pubkey: String(body.pubkey).toLowerCase(),
          app: String(body.app || "an app").replace(/[<>"']/g, "").slice(0, 64),
          context: String(body.context || body.site || "").slice(0, 200),
          postId: String(body.postId || "").slice(0, 100), scopes,
          expires: Date.now() + 300000 };
        await env.PAIRS.getByName("pairing:" + id).pairingCreate(rec);
        return json(200, { id, expires: rec.expires,
          approveUrl: url.origin + "/auth#pairing-approve=" + id });
      }
      if (url.pathname.startsWith("/api/pairing-signer/")) {
        const id = decodeURIComponent(url.pathname.slice("/api/pairing-signer/".length));
        if (!/^[0-9a-f]{48}$/.test(id)) return json(404, { error: "not found" });
        const stub = env.PAIRS.getByName("pairing:" + id);
        if (request.method === "GET") {
          const rec = await stub.pairingGet();
          if (!rec) return json(200, { status: "expired" });
          if (rec.status === "approved" && rec.fid) {
            const typeMap = { "cast.publish": 1, "reaction.like": 3, "reaction.remove": 4, "link.follow": 5, "link.unfollow": 6 };
            const live = await hypersnap.signers(rec.fid);
            const ok = live.some(x => x.key === rec.pubkey &&
              rec.scopes.every(sc => (x.scopes || []).includes(typeMap[sc])) &&
              (!x.expiresAt || x.expiresAt * 1000 > Date.now()));
            if (!ok) return json(200, { status: "pending", app: rec.app,
              context: rec.context, postId: rec.postId, scopes: rec.scopes, pubkey: rec.pubkey });
          }
          return json(200, { status: rec.status, app: rec.app, context: rec.context,
            postId: rec.postId, scopes: rec.scopes, pubkey: rec.pubkey,
            ...(rec.status === "approved" || rec.status === "fresh-signer"
              ? { fid: rec.fid } : {}) });
        }
        if (request.method === "POST") {
          const body = await readJson(request);
          // fresh-signer: approver's account switched and this
          // signer key is claimed by another account; the app must
          // mint a fresh signer and request again.
          const status = ["approved", "fresh-signer"].includes(body.status)
            ? body.status : "denied";
          const rec = await stub.pairingDecide(status, body.fid);
          return json(200, { status: rec ? rec.status : "expired" });
        }
      }
      if (url.pathname === "/api/x-verify" && request.method === "POST") {
        return xVerify(request, hypersnap);
      }
      if (url.pathname.startsWith("/site/") && request.method === "GET") {
        // Resolver for site names. The hello CID has no public IPFS
        // provider yet, so serve its page directly; real sites go to
        // a public IPNS gateway.
        const name = decodeURIComponent(url.pathname.slice("/site/".length));
        const rec = await env.BUNDLES.getByName("site:" + name).siteGet();
        if (!rec) return new Response("This site address is not published yet.",
          { status: 404, headers: { "content-type": "text/plain" } });
        if (rec.value === "/ipfs/" + SITE_HELLO_CID ||
            rec.value === "/ipfs/" + SITE_HELLO_CID_LEGACY)
          return new Response(
            rec.value === "/ipfs/" + SITE_HELLO_CID
              ? SITE_HELLO_HTML : SITE_HELLO_HTML_LEGACY, { headers: {
            "content-type": "text/html; charset=utf-8",
            "cache-control": "no-cache",
          } });
        return Response.redirect("https://" + name + ".ipns.dweb.link/", 302);
      }
      if (url.pathname.startsWith("/api/site-record/") && request.method === "GET") {
        const name = decodeURIComponent(url.pathname.slice("/api/site-record/".length));
        const rec = await env.BUNDLES.getByName("site:" + name).siteGet();
        // Fresh site is an expected state, not an error: answer
        // 200 so the browser console stays clean on first publish.
        return rec
          ? json(200, { name, published: true, value: rec.value, sequence: rec.sequence, validity: rec.validity })
          : json(200, { name, published: false, sequence: 0 });
      }
      if (url.pathname === "/api/site-record" && request.method === "POST") {
        const { name, record } = await readJson(request);
        if (typeof name !== "string" || typeof record !== "string" || record.length > 8192)
          return json(400, { error: "name and record required" });
        let envelope;
        try {
          envelope = Uint8Array.from(atob(record), (c) => c.charCodeAt(0));
        } catch { return json(400, { error: "record must be base64" }); }
        const verified = await verifySiteRecord(name, envelope);
        if (verified.error) return json(400, { error: verified.error });
        const stored = await env.BUNDLES.getByName("site:" + name).sitePut({
          value: verified.value, sequence: verified.sequence,
          validity: verified.validity, record,
        });
        if (stored.status !== 200) return json(stored.status, stored);
        await env.BUNDLES.getByName("site:index").siteIndexAdd(name);
        const routed = await pushToRouting(name, envelope).catch(() => false);
        return json(200, { name, value: verified.value,
          sequence: verified.sequence, routed });
      }
      if (url.pathname === "/api/site-delegation" && request.method === "POST") {
        const { cert, sig } = await readJson(request);
        const error = await verifyCert(cert, sig);
        if (error) return json(400, { error });
        const result = await env.BUNDLES
          .getByName("site-delegation:" + cert.ipns)
          .siteDelegationRegister(cert, sig);
        return json(result.status, result);
      }
      if (url.pathname === "/api/site-delegation/revoke" && request.method === "POST") {
        const { certId, ipns, time, revokeSig } = await readJson(request);
        const error = await verifyRevoke({ certId, ipns, time }, revokeSig);
        if (error) return json(400, { error });
        const result = await env.BUNDLES
          .getByName("site-delegation:" + ipns)
          .siteDelegationRevoke(certId);
        return json(result.status, { ...result, ipns });
      }
      if (url.pathname === "/api/site-publish-intent" && request.method === "POST") {
        const { cert, sig, intent, intentSig } = await readJson(request);
        const error = await authorizeIntent({ cert, sig, intent, intentSig });
        if (error) return json(400, { error });
        const result = await env.BUNDLES
          .getByName("site-delegation:" + cert.ipns)
          .sitePublishIntent(cert, sig, intent);
        return json(result.status, result);
      }
      if (url.pathname === "/api/site-push" && request.method === "POST") {
        const pushed = await relaySitePush(request);
        return json(pushed.status, pushed.body);
      }
      if (url.pathname.startsWith("/api/host-keys/") && request.method === "GET") {
        const name = decodeURIComponent(url.pathname.slice("/api/host-keys/".length));
        const host = await relayHostKeys(name);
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
    const names = await env.BUNDLES.getByName("site:index").siteIndexList();
    for (const name of names) {
      const rec = await env.BUNDLES.getByName("site:" + name).siteGet();
      if (!rec || Date.parse(rec.validity) < Date.now() + 86400e3) continue;
      const envelope = Uint8Array.from(atob(rec.record), (c) => c.charCodeAt(0));
      await pushToRouting(name, envelope).catch(() => false);
    }
  },
};
