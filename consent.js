// Generic scoped consents + signer delegation (docs/scoped-consents.md).
// Standards-shaped, no partner or chain lock-in:
//   UCAN 0.10 JWT (EdDSA) over did:key Ed25519 identities,
//   JCS (RFC 8785 subset) for signed structs, CAIP-2/10 account ids,
//   EIP-4361-shaped sign-in message adapted to a Hypersnap FID,
//   EIP-712 typed-data consent receipt for wallet countersigning,
//   WalletConnect v2 pairing URI parse/build for QR/code handoff.
// A delegation is a fresh scoped Ed25519 signer + a UCAN capability
// grant + a Pako core consent record + a hash-chained audit receipt.
// The full-strength item never moves; expiry/revoke live in the
// consent record and the UCAN exp, enforced by whoever honors them.
(function (root, factory) {
  const api = factory();
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  root.Consent = api;
})(typeof self !== "undefined" ? self : globalThis, function () {
  "use strict";
  const subtle = globalThis.crypto.subtle;
  const enc = new TextEncoder(), dec = new TextDecoder();

  class ConsentError extends Error {
    constructor(code, message) { super(message || code); this.code = code; }
  }
  const fail = (code, msg) => { throw new ConsentError(code, msg); };
  // Short delegate expiry is policy, not a caller preference:
  // no grant or renewal may end more than 30 days from approval.
  const MAX_DELEGATE_SECONDS = 30 * 86400;
  const DEFAULT_DELEGATE_SECONDS = 7 * 86400;
  function assertDelegateUntil(until, at) {
    if (!Number.isInteger(until) || until <= at)
      fail("bad_scope", "until must be a future integer epoch second");
    if (until > at + MAX_DELEGATE_SECONDS)
      fail("bad_scope",
        "delegate access ends within 30 days; renew to extend");
  }

  function b64u(bytes) {
    let s = "";
    for (let i = 0; i < bytes.length; i += 0x8000)
      s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  function unb64u(s) {
    if (typeof s !== "string" || !/^[A-Za-z0-9_-]*$/.test(s))
      fail("bad_encoding", "invalid base64url");
    const b = atob(s.replace(/-/g, "+").replace(/_/g, "/") +
      "=".repeat((4 - s.length % 4) % 4));
    return Uint8Array.from(b, c => c.charCodeAt(0));
  }
  const hex = bytes => [...bytes].map(b =>
    b.toString(16).padStart(2, "0")).join("");
  const sha256 = async bytes =>
    new Uint8Array(await subtle.digest("SHA-256", bytes));

  // JCS subset: sorted keys, NFC, integers only (same as pako.js).
  function jcs(v) {
    if (v === null) return "null";
    if (typeof v === "boolean") return v ? "true" : "false";
    if (typeof v === "number") {
      if (!Number.isInteger(v)) fail("bad_struct", "non-integer in signed struct");
      return String(v);
    }
    if (typeof v === "string") return JSON.stringify(v.normalize("NFC"));
    if (Array.isArray(v)) return "[" + v.map(jcs).join(",") + "]";
    if (typeof v === "object")
      return "{" + Object.keys(v).sort().filter(k => v[k] !== undefined)
        .map(k => JSON.stringify(k.normalize("NFC")) + ":" + jcs(v[k]))
        .join(",") + "}";
    fail("bad_struct", "unserializable value in signed struct");
  }

  // ---- did:key Ed25519 (multicodec 0xed01 varint + base58btc) ----
  const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
  function b58encode(bytes) {
    let n = 0n;
    for (const b of bytes) n = (n << 8n) | BigInt(b);
    let out = "";
    while (n > 0n) { out = B58[Number(n % 58n)] + out; n /= 58n; }
    for (const b of bytes) { if (b === 0) out = "1" + out; else break; }
    return out || "1";
  }
  function b58decode(text) {
    let n = 0n;
    for (const c of text) {
      const i = B58.indexOf(c);
      if (i < 0) fail("bad_did", "invalid base58 in did:key");
      n = n * 58n + BigInt(i);
    }
    const bytes = [];
    while (n > 0n) { bytes.unshift(Number(n & 255n)); n >>= 8n; }
    for (const c of text) { if (c === "1") bytes.unshift(0); else break; }
    return new Uint8Array(bytes);
  }
  function didKeyFromEd25519(publicKey) {
    if (!publicKey || publicKey.length !== 32)
      fail("bad_did", "Ed25519 public key must be 32 bytes");
    const prefixed = new Uint8Array(34);
    prefixed[0] = 0xed; prefixed[1] = 0x01; prefixed.set(publicKey, 2);
    return "did:key:z" + b58encode(prefixed);
  }
  function ed25519FromDidKey(did) {
    if (typeof did !== "string" || !did.startsWith("did:key:z"))
      fail("bad_did", "not a did:key");
    const bytes = b58decode(did.slice("did:key:z".length));
    if (bytes.length !== 34 || bytes[0] !== 0xed || bytes[1] !== 0x01)
      fail("bad_did", "did:key is not Ed25519");
    return bytes.slice(2);
  }

  // ---- CAIP-2 / CAIP-10 account ids ----
  function caipAccount(namespace, reference, address) {
    if (!/^[a-z0-9-]{3,8}$/.test(namespace) ||
        !/^[a-zA-Z0-9-]{1,32}$/.test(reference) ||
        !/^[a-zA-Z0-9]{1,64}$/.test(String(address)))
      fail("bad_caip", "invalid CAIP-10 parts");
    return namespace + ":" + reference + ":" + address;
  }
  // CAIP-2 namespace is 3-8 chars; "hsnap" is the CAIP-shaped
  // (unregistered) namespace for Hypersnap account ids.
  const hypersnapAccount = fid => caipAccount("hsnap", "mainnet", fid);

  // Resource URI a capability is scoped to. Caller-owned app/item
  // namespaces; Hyperpass core never interprets them.
  function resourceUri({ fid, app, item }) {
    return "hyperpass://fid/" + fid + "/app/" +
      encodeURIComponent(app) + "/item/" + encodeURIComponent(item);
  }

  // ---- UCAN 0.10 (JWT, EdDSA) ----
  async function issueUcan({ issuerPrivPkcs8, issuerPub, audienceDid,
      capabilities, exp, nbf, iat, facts, proofs }) {
    if (!Array.isArray(capabilities) || !capabilities.length)
      fail("bad_ucan", "capabilities required");
    for (const c of capabilities)
      if (!c || typeof c.with !== "string" || typeof c.can !== "string")
        fail("bad_ucan", "capability needs with + can");
    ed25519FromDidKey(audienceDid);
    const now = iat || Math.floor(Date.now() / 1000);
    const header = { alg: "EdDSA", typ: "JWT", ucv: "0.10.0" };
    const payload = { iss: didKeyFromEd25519(issuerPub), aud: audienceDid,
      exp, nbf: nbf || now, iat: now, att: capabilities,
      prf: proofs || [], ...(facts ? { fct: facts } : {}) };
    if (!Number.isInteger(exp) || exp <= now)
      fail("bad_ucan", "exp must be a future integer epoch second");
    const input = b64u(enc.encode(jcs(header))) + "." +
      b64u(enc.encode(jcs(payload)));
    const key = await subtle.importKey("pkcs8", issuerPrivPkcs8,
      { name: "Ed25519" }, false, ["sign"]);
    const sig = new Uint8Array(await subtle.sign({ name: "Ed25519" },
      key, enc.encode(input)));
    return input + "." + b64u(sig);
  }
  async function verifyUcan(token, { audience, with: resource, can, at } = {}) {
    const parts = String(token || "").split(".");
    if (parts.length !== 3) fail("bad_ucan", "not a UCAN JWT");
    let header, payload;
    try {
      header = JSON.parse(dec.decode(unb64u(parts[0])));
      payload = JSON.parse(dec.decode(unb64u(parts[1])));
    } catch (e) { fail("bad_ucan", "UCAN does not parse"); }
    if (header.alg !== "EdDSA" || header.ucv !== "0.10.0")
      fail("bad_ucan", "unsupported UCAN header");
    const now = at || Math.floor(Date.now() / 1000);
    if (!Number.isInteger(payload.exp) || payload.exp <= now)
      fail("expired", "UCAN expired");
    if (payload.nbf && payload.nbf > now + 60)
      fail("expired", "UCAN not yet valid");
    if (audience && payload.aud !== audience)
      fail("bad_ucan", "UCAN audience mismatch");
    const pub = ed25519FromDidKey(payload.iss);
    const key = await subtle.importKey("raw", pub,
      { name: "Ed25519" }, false, ["verify"]);
    const ok = await subtle.verify({ name: "Ed25519" }, key,
      unb64u(parts[2]), enc.encode(parts[0] + "." + parts[1]));
    if (!ok) fail("bad_proof", "UCAN signature invalid");
    if (resource || can) {
      const allowed = (payload.att || []).some(c =>
        (!resource || c.with === resource || c.with === "*") &&
        (!can || c.can === can || c.can === "*"));
      if (!allowed) fail("revoked", "UCAN does not grant this capability");
    }
    return payload;
  }

  // ---- audit receipts: hash-chained, in Pako core ----
  async function appendReceipt(core, spec) {
    core.receipts = core.receipts || [];
    const prev = core.receipts.length
      ? core.receipts[core.receipts.length - 1].hash : "genesis";
    const receipt = { id: spec.id || ("rcp_" + b64u(
        globalThis.crypto.getRandomValues(new Uint8Array(12)))),
      kind: spec.kind, app: spec.app || null,
      signer_id: spec.signer_id || null,
      consent_id: spec.consent_id || null,
      scopes: spec.scopes || [], until: spec.until || 0,
      at: spec.at || Math.floor(Date.now() / 1000), prev_hash: prev };
    receipt.hash = hex(await sha256(enc.encode(jcs(receipt))));
    core.receipts.push(receipt);
    return receipt;
  }
  async function verifyReceipts(core) {
    let prev = "genesis";
    for (const r of core.receipts || []) {
      if (r.prev_hash !== prev) fail("bad_proof", "receipt chain broken");
      const { hash, ...unsigned } = r;
      if (hex(await sha256(enc.encode(jcs(unsigned)))) !== hash)
        fail("bad_proof", "receipt hash mismatch " + r.id);
      prev = hash;
    }
    return true;
  }


  // ---- acting-for roles (publish-for-me vs publish-as-agent) ----
  // A scoped grant names three roles separately: author (whose
  // work/name it is), sponsor (the human who authorizes it), and
  // operator (app/device/runtime that acts). `self` collapses
  // author+sponsor to the approving account. `agent` keeps them
  // distinct. Request names/FIDs are claims; resolveActingFor
  // marks a party verified only when its FID is the unlocked
  // approving account. A claimed sponsor label beside a verified
  // author account is display provenance, never proof.
  const cleanRoleText = (v, max) => typeof v === "string"
    ? v.replace(/[<>\"']/g, "").trim().slice(0, max) || null : null;
  function normalizeActingFor(value) {
    if (value === undefined || value === null) return null;
    if (typeof value !== "object" || Array.isArray(value))
      fail("bad_grant", "actingFor must be an object");
    const mode = value.mode === undefined ? "self" : value.mode;
    if (!["self", "agent"].includes(mode))
      fail("bad_grant", "actingFor mode must be self or agent");
    const party = v => {
      if (v === undefined || v === null) return null;
      if (typeof v !== "object" || Array.isArray(v))
        fail("bad_grant", "actingFor party must be an object");
      const fid = v.fid === undefined || v.fid === null || v.fid === ""
        ? null : String(v.fid);
      if (fid && !/^\d{1,19}$/.test(fid))
        fail("bad_grant", "actingFor fid invalid");
      const name = cleanRoleText(v.name || v.displayName, 80);
      const verified = typeof v.verified === "boolean"
        ? v.verified : undefined;
      return fid || name
        ? { fid, name, ...(verified === undefined
            ? {} : { verified }) } : null;
    };
    const author = party(value.author), sponsor = party(value.sponsor);
    if (mode === "agent" && !author)
      fail("bad_grant", "agent actingFor needs an author");
    const operatorLabel = cleanRoleText(
      value.operator && (value.operator.label || value.operator.name), 80);
    return { mode, author, sponsor,
      operator: operatorLabel ? { label: operatorLabel } : null };
  }
  function resolveActingFor(value, { fid, name, app, sourceLabel,
      authorIsAccount: forceAuthor } = {}) {
    const req = normalizeActingFor(value) || { mode: "self",
      author: null, sponsor: null, operator: null };
    const account = { fid: fid == null ? null : String(fid),
      name: cleanRoleText(name, 80), verified: true };
    const operator = { label: (req.operator && req.operator.label) ||
        cleanRoleText(sourceLabel, 80) || cleanRoleText(app, 80),
      app: cleanRoleText(app, 64) };
    if (req.mode === "self") {
      if ((req.author && req.author.fid && account.fid &&
            req.author.fid !== account.fid) ||
          (req.sponsor && req.sponsor.fid && account.fid &&
            req.sponsor.fid !== account.fid))
        fail("bad_grant",
          "self actingFor must name the approving account");
      return { mode: "self", author: account, sponsor: account,
        operator };
    }
    const authorFidIsAccount = !!(req.author.fid && account.fid &&
      req.author.fid === account.fid);
    const sponsorIsAccount = !!(req.sponsor && req.sponsor.fid &&
      account.fid && req.sponsor.fid === account.fid);
    // A newly created setup account can be the author only when
    // the request did not claim a different author FID. A name-only
    // sponsor never adopts the approving account: when the author
    // FID names someone else, the sponsor FID must prove that the
    // approving account is the sponsor. Otherwise an unrelated
    // account (and its sealed main name) would be mislabeled as
    // both the claimed sponsor and the author's.
    if (forceAuthor && req.author.fid && account.fid &&
        !authorFidIsAccount)
      fail("bad_grant",
        "the new account is not the claimed author; unlock or " +
        "create the author account, or unlock the sponsor account");
    const authorIsAccount = authorFidIsAccount ||
      (!!forceAuthor && !req.author.fid) ||
      (!req.author.fid && req.sponsor && req.sponsor.fid &&
        account.fid && req.sponsor.fid !== account.fid);
    if (account.fid && !authorIsAccount && !sponsorIsAccount)
      fail("bad_grant",
        "wrong account for this agent grant: unlock the author " +
        "account or the sponsor account named by FID");
    if (!account.fid && !forceAuthor)
      fail("bad_grant",
        "unlock the author or sponsor account for this agent grant");
    const author = authorIsAccount
      ? { ...account, name: req.author.name || account.name }
      : { fid: req.author.fid, name: req.author.name,
          verified: false };
    const sponsor = sponsorIsAccount
      ? { ...account,
          name: (req.sponsor && req.sponsor.name) || account.name }
      : { fid: req.sponsor && req.sponsor.fid,
          name: req.sponsor && req.sponsor.name,
          verified: false };
    if (author.fid && sponsor.fid && author.fid === sponsor.fid)
      fail("bad_grant", "agent author and sponsor must differ");
    return { mode: "agent", author, sponsor, operator };
  }
  function actingForFacts(actingFor) {
    if (!actingFor) return {};
    return { acting_for: actingFor.mode,
      author_fid: actingFor.author && actingFor.author.fid || null,
      sponsor_fid: actingFor.sponsor && actingFor.sponsor.fid || null };
  }


  // ---- exact agent request / human invite binding ----
  // Two initiation paths converge on one exact scoped request:
  // an agent/app creates it directly, or a human creates an
  // invite package and the agent/operator claims it by adding
  // only destination keys + request id/expiry. Digests bind the
  // grant terms (destination app/item, scopes, expiry, sponsor
  // claim, author, operator) and then the exact destination.
  // A digest is tamper evidence, not authority: the human still
  // approves in Hyperpass, and sponsor proof still comes only
  // from unlocking the sponsor FID account (or author approval).
  const cleanExactText = (v, max) => typeof v === "string"
    ? v.replace(/[<>"']/g, "").trim().slice(0, max) : "";
  const exactB64u = v => {
    if (v instanceof Uint8Array) return b64u(v);
    if (typeof v !== "string") return null;
    const t = v.replace(/=+$/, "");
    if (!/^[A-Za-z0-9_-]+$/.test(t)) return null;
    try { return b64u(unb64u(t)); } catch (e) { return null; }
  };
  function normalizeInitiation(value) {
    if (value === undefined || value === null) return null;
    if (typeof value !== "object" || Array.isArray(value))
      fail("bad_grant", "initiation must be an object");
    const initiatedBy = value.initiatedBy;
    if (!["agent", "human"].includes(initiatedBy))
      fail("bad_grant", "initiation initiatedBy must be agent or human");
    const inviteId = value.inviteId == null ? null
      : String(value.inviteId);
    const inviteDigest = value.inviteDigest == null ? null
      : String(value.inviteDigest).toLowerCase();
    const requestDigest = String(value.requestDigest || "")
      .toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(requestDigest))
      fail("bad_grant", "initiation requestDigest invalid");
    if (initiatedBy === "human") {
      if (!/^[A-Za-z0-9_-]{8,128}$/.test(inviteId || "") ||
          !/^[0-9a-f]{64}$/.test(inviteDigest || ""))
        fail("bad_grant", "human initiation needs invite id + digest");
    } else if (inviteId !== null || inviteDigest !== null) {
      fail("bad_grant", "agent initiation cannot carry an invite");
    }
    return { initiatedBy, inviteId, inviteDigest, requestDigest };
  }
  function exactGrantTerms(req) {
    if (!req || typeof req !== "object" || Array.isArray(req))
      fail("bad_grant", "exact request must be an object");
    const kind = String(req.kind || "");
    const mode = kind === "setup"
      ? String(req.mode || "release") : null;
    const scoped = kind === "delegate" || kind === "anchor" ||
      kind === "anchor-renew" || (kind === "setup" &&
        ["delegate", "anchor", "anchor-renew"].includes(mode));
    if (!scoped)
      fail("bad_grant", "exact agent request needs a scoped kind");
    const app = String(req.app || ""), item = String(req.item || "");
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(app) ||
        !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(item))
      fail("bad_grant", "exact request app/item invalid");
    const scopes = Array.isArray(req.scopes) ? req.scopes.slice() : [];
    if (!scopes.length || scopes.length > 16 ||
        scopes.some(x => typeof x !== "string" || !x ||
          x.length > 64 || /[<>"']/.test(x)) ||
        new Set(scopes).size !== scopes.length)
      fail("bad_scope", "exact request scopes invalid");
    let until = Number(req.until);
    if (!Number.isFinite(until) || until <= 0)
      fail("bad_scope", "exact request until invalid");
    if (until < 1e12) until *= 1000;
    until = Math.floor(until / 1000);
    const actingFor = normalizeActingFor(req.actingFor);
    if (!actingFor || actingFor.mode !== "agent" ||
        !actingFor.author || !actingFor.sponsor ||
        !actingFor.operator || !actingFor.operator.label)
      fail("bad_grant",
        "exact agent request needs author, sponsor, operator");
    if (!actingFor.author.fid && !actingFor.sponsor.fid)
      fail("bad_grant",
        "exact agent request needs author or sponsor FID");
    if (actingFor.author.fid && actingFor.sponsor.fid &&
        actingFor.author.fid === actingFor.sponsor.fid)
      fail("bad_grant", "agent author and sponsor must differ");
    // Opaque destination context: display labels the caller
    // already knows (for example a named destination), bound
    // into the invite/request digests so it cannot be swapped
    // after the human creates the invite. Hyperpass never
    // interprets it.
    let context = null;
    if (req.context !== undefined && req.context !== null) {
      const c = req.context;
      if (typeof c !== "object" || Array.isArray(c) ||
          (c.destination != null &&
            (typeof c.destination !== "object" ||
             Array.isArray(c.destination))))
        fail("bad_grant", "exact request context invalid");
      context = {
        label: cleanExactText(c.label || c.title, 128) || null,
        detail: cleanExactText(c.detail || c.summary, 280) || null,
        destination: c.destination ? {
          label: cleanExactText(c.destination.label ||
            c.destination.name, 128) || null,
          id: cleanExactText(c.destination.id, 128) || null,
        } : null,
      };
      if (context.destination && !context.destination.label &&
          !context.destination.id) context.destination = null;
      if (!context.label && !context.detail &&
          !context.destination) context = null;
    }
    return { kind, mode, app, item,
      label: cleanExactText(req.label, 128) || item,
      purpose: cleanExactText(req.purpose, 200),
      sourceLabel: cleanExactText(req.sourceLabel, 80),
      displayName: cleanExactText(req.displayName, 32),
      scopes, until,
      ...(context ? { context } : {}),
      actingFor: { mode: "agent",
        author: actingFor.author, sponsor: actingFor.sponsor,
        operator: { label: actingFor.operator.label } } };
  }
  function exactDestination(req, terms) {
    const requestId = String(req.requestId || "");
    if (!/^[A-Za-z0-9_-]{8,128}$/.test(requestId))
      fail("bad_grant", "exact request requestId invalid");
    const publicKey = exactB64u(req.publicKey);
    if (!publicKey || unb64u(publicKey).length !== 65 ||
        unb64u(publicKey)[0] !== 0x04)
      fail("bad_grant", "exact request recipient key invalid");
    const anchored = terms.kind === "anchor" ||
      terms.kind === "anchor-renew" || (terms.kind === "setup" &&
        ["anchor", "anchor-renew"].includes(terms.mode));
    let targetPub = null, targetName = null, sequence = null;
    if (anchored) {
      targetPub = req.targetPub == null ? null
        : exactB64u(req.targetPub);
      if (req.targetPub != null &&
          (!targetPub || unb64u(targetPub).length !== 32))
        fail("bad_grant", "exact request target key invalid");
      targetName = req.targetName == null ? null
        : String(req.targetName);
      if (targetName !== null &&
          !/^k51[0-9a-z]{20,100}$/.test(targetName))
        fail("bad_grant", "exact request target name invalid");
      if (!targetPub && !targetName)
        fail("bad_grant", "exact anchor request needs a target");
      sequence = Number(req.sequence);
      if (!Number.isSafeInteger(sequence) || sequence < 1)
        fail("bad_grant", "exact anchor request sequence invalid");
    } else if (req.targetPub != null || req.targetName != null ||
        req.sequence != null) {
      fail("bad_grant", "target fields need an anchor request");
    }
    let expires = Number(req.expires);
    if (!Number.isFinite(expires) || expires <= 0)
      fail("bad_grant", "exact request expires invalid");
    if (expires < 1e12) expires *= 1000;
    expires = Math.floor(expires);
    return { destination: { requestId, publicKey, targetPub,
      targetName, sequence }, expires };
  }
  function assertExactTiming(terms, expires, now) {
    const at = now || Math.floor(Date.now() / 1000);
    if (terms.until <= at || terms.until > at + MAX_DELEGATE_SECONDS)
      fail("bad_scope", "exact request until out of range");
    const cap = terms.kind === "setup" ? 30 * 60000 : 10 * 60000;
    if (expires <= at * 1000 || expires > at * 1000 + cap)
      fail("bad_grant", "exact request expiry out of range");
  }
  const digestStruct = async value =>
    hex(await sha256(enc.encode(jcs(value))));
  async function inviteDigestFor(inviteId, terms) {
    return digestStruct({ v: 1, type: "hyperpass-agent-invite",
      inviteId, initiatedBy: "human", terms });
  }
  async function requestDigestFor(initiation, terms, destination,
      expires) {
    return digestStruct({ v: 1, type: "hyperpass-exact-request",
      initiatedBy: initiation.initiatedBy,
      inviteId: initiation.inviteId,
      inviteDigest: initiation.inviteDigest,
      terms, destination, expires });
  }
  function flatExactRequest(terms, destination, expires, initiation) {
    return { kind: terms.kind,
      ...(terms.mode ? { mode: terms.mode } : {}),
      app: terms.app, item: terms.item, label: terms.label,
      purpose: terms.purpose, sourceLabel: terms.sourceLabel,
      ...(terms.displayName
        ? { displayName: terms.displayName } : {}),
      scopes: terms.scopes.slice(), until: terms.until,
      ...(terms.context ? { context: terms.context } : {}),
      actingFor: terms.actingFor,
      requestId: destination.requestId,
      publicKey: destination.publicKey,
      ...(destination.targetPub
        ? { targetPub: destination.targetPub } : {}),
      ...(destination.targetName
        ? { targetName: destination.targetName } : {}),
      ...(destination.sequence
        ? { sequence: destination.sequence } : {}),
      expires, initiation };
  }
  async function createAgentInvite(input, opts = {}) {
    const terms = exactGrantTerms(input);
    if (!terms.actingFor.sponsor.fid)
      fail("bad_grant", "human invite needs sponsor FID");
    const at = opts.now || Math.floor(Date.now() / 1000);
    if (terms.until <= at || terms.until > at + MAX_DELEGATE_SECONDS)
      fail("bad_scope", "invite until out of range");
    const inviteId = String(opts.inviteId || ("inv_" + b64u(
      globalThis.crypto.getRandomValues(new Uint8Array(12)))));
    if (!/^[A-Za-z0-9_-]{8,128}$/.test(inviteId))
      fail("bad_grant", "invite id invalid");
    const digest = await inviteDigestFor(inviteId, terms);
    return { v: 1, type: "hyperpass-agent-invite", inviteId,
      initiatedBy: "human", terms, digest };
  }
  async function verifyAgentInvite(invite, opts = {}) {
    if (!invite || invite.v !== 1 ||
        invite.type !== "hyperpass-agent-invite" ||
        invite.initiatedBy !== "human")
      fail("bad_grant", "not a human agent invite");
    const terms = exactGrantTerms(invite.terms);
    if (!terms.actingFor.sponsor.fid)
      fail("bad_grant", "human invite needs sponsor FID");
    const inviteId = String(invite.inviteId || "");
    if (!/^[A-Za-z0-9_-]{8,128}$/.test(inviteId))
      fail("bad_grant", "invite id invalid");
    const digest = await inviteDigestFor(inviteId, terms);
    if (String(invite.digest || "").toLowerCase() !== digest)
      fail("bad_proof", "invite terms were changed");
    const at = opts.now || Math.floor(Date.now() / 1000);
    if (!opts.allowExpired &&
        (terms.until <= at ||
          terms.until > at + MAX_DELEGATE_SECONDS))
      fail("bad_scope", "invite until out of range");
    return { v: 1, type: "hyperpass-agent-invite", inviteId,
      initiatedBy: "human", terms, digest };
  }
  async function claimAgentInvite(invite, destinationInput,
      opts = {}) {
    const checked = await verifyAgentInvite(invite, opts);
    const { destination, expires } =
      exactDestination(destinationInput || {}, checked.terms);
    assertExactTiming(checked.terms, expires, opts.now);
    const initiation = { initiatedBy: "human",
      inviteId: checked.inviteId, inviteDigest: checked.digest,
      requestDigest: null };
    initiation.requestDigest = await requestDigestFor(
      initiation, checked.terms, destination, expires);
    return flatExactRequest(checked.terms, destination, expires,
      initiation);
  }
  async function createAgentRequest(input, opts = {}) {
    const terms = exactGrantTerms(input);
    const { destination, expires } = exactDestination(input, terms);
    assertExactTiming(terms, expires, opts.now);
    const initiation = { initiatedBy: "agent", inviteId: null,
      inviteDigest: null, requestDigest: null };
    initiation.requestDigest = await requestDigestFor(
      initiation, terms, destination, expires);
    return flatExactRequest(terms, destination, expires, initiation);
  }
  async function verifyExactRequest(req, opts = {}) {
    if (!req || req.initiation === undefined ||
        req.initiation === null) return null;
    const initiation = normalizeInitiation(req.initiation);
    const terms = exactGrantTerms(req);
    const { destination, expires } = exactDestination(req, terms);
    if (initiation.initiatedBy === "human") {
      if (!terms.actingFor.sponsor.fid)
        fail("bad_grant", "human invite needs sponsor FID");
      const wantInvite = await inviteDigestFor(
        initiation.inviteId, terms);
      if (wantInvite !== initiation.inviteDigest)
        fail("bad_proof", "invite terms were changed");
    }
    const want = await requestDigestFor(initiation, terms,
      destination, expires);
    if (want !== initiation.requestDigest)
      fail("bad_proof", "exact request was changed");
    if (!opts.allowExpired) assertExactTiming(terms, expires,
      opts.now);
    return initiation;
  }
  function initiationFacts(initiation) {
    const init = initiation ? normalizeInitiation(initiation) : null;
    if (!init) return {};
    return { initiated_by: init.initiatedBy,
      invite_id: init.inviteId,
      request_digest: init.requestDigest };
  }

  // ---- scoped signer delegation ----
  // Creates a fresh Ed25519 signer, records it in core.signers,
  // grants a scoped consent carrying the UCAN, appends a receipt.
  // Returns the seed once: seal it as the app's item / release it
  // sealed to the app. Core never stores the seed.
  async function createDelegation(core, { issuerPrivPkcs8, issuerPub,
      app, item, itemId, scopes, until, resource, fid, now, label, sourceLabel, actingFor, initiation }) {
    const at = now || Math.floor(Date.now() / 1000);
    if (!Array.isArray(scopes) || !scopes.length ||
        scopes.some(s => typeof s !== "string" || !s || s.length > 64))
      fail("bad_scope", "scopes required");
    assertDelegateUntil(until, at);
    const kp = await subtle.generateKey({ name: "Ed25519" }, true,
      ["sign", "verify"]);
    const pub = new Uint8Array(await subtle.exportKey("raw", kp.publicKey));
    const jwk = await subtle.exportKey("jwk", kp.privateKey);
    const seed = unb64u(jwk.d);
    const did = didKeyFromEd25519(pub);
    const withUri = resource || resourceUri({ fid, app, item });
    const capabilities = scopes.map(can => ({ with: withUri, can }));
    const roles = actingFor ? normalizeActingFor(actingFor) : null;
    const ucan = await issueUcan({ issuerPrivPkcs8, issuerPub,
      audienceDid: did, capabilities, exp: until, iat: at,
      facts: { app, item: item || null, ...actingForFacts(roles),
        ...initiationFacts(initiation) } });
    const init = initiation ? normalizeInitiation(initiation) : null;
    const signer = { id: "sgn_" + b64u(
        globalThis.crypto.getRandomValues(new Uint8Array(12))),
      label: sourceLabel || label || app, source_label: sourceLabel || null,
      kind: "ed25519", app,
      public_key: b64u(pub), did, scope: scopes.slice(),
      resource: withUri, created: at, expires: until, revoked: false,
      ...(roles ? { acting_for: roles } : {}),
      ...(init ? { initiation: init } : {}) };
    core.signers = (core.signers || []).concat(signer);
    const consent = { id: "con_" + b64u(
        globalThis.crypto.getRandomValues(new Uint8Array(12))),
      app, item_id: itemId || null, action: "delegate",
      scopes: scopes.slice(), signer_id: signer.id,
      resource: withUri, ucan, granted_by: "owner",
      granted_at: at, until, revoked: false,
      ...(roles ? { acting_for: roles } : {}),
      ...(init ? { initiation: init } : {}) };
    core.consents = (core.consents || []).concat(consent);
    const receipt = await appendReceipt(core, { kind: "grant", app,
      signer_id: signer.id, consent_id: consent.id, scopes,
      until, at });
    return { signer, seed, ucan, consent, receipt };
  }

  // Anchor delegation: the delegate key is caller-supplied and
  // never leaves the app; Hyperpass records the scoped consent
  // for that public key and (in auth) signs one anchor record
  // with the sealed main key pointing at the delegate name.
  // No seed is created, stored, or released. `anchor` is the
  // public record fields {name, targetName, sequence,
  // validityUntil, itemId} stored on the signer so Settings
  // renew/revoke can re-sign superseding records.
  async function createAnchorDelegation(core, { issuerPrivPkcs8,
      issuerPub, app, item, itemId, scopes, until, resource, fid,
      now, label, sourceLabel, delegatePub, anchor, actingFor, initiation }) {
    const at = now || Math.floor(Date.now() / 1000);
    if (!Array.isArray(scopes) || !scopes.length ||
        scopes.some(x => typeof x !== "string" || !x || x.length > 64))
      fail("bad_scope", "scopes required");
    assertDelegateUntil(until, at);
    if (!delegatePub || delegatePub.length !== 32)
      fail("bad_grant", "delegate public key must be 32 bytes");
    if (!anchor || typeof anchor.name !== "string" ||
        typeof anchor.targetName !== "string" ||
        !Number.isSafeInteger(anchor.sequence) ||
        anchor.sequence < 1 ||
        !Number.isSafeInteger(anchor.validityUntil) ||
        anchor.validityUntil <= at || anchor.validityUntil > until)
      fail("bad_grant", "anchor fields invalid");
    // Identity chain guard: a name that is already the delegate
    // target of another main name cannot become a main name.
    // Granting from the delegate would strand the original main
    // name: revoking the new grant could never move it.
    if (anchor.name === anchor.targetName)
      fail("bad_grant", "main name cannot point at itself");
    if ((core.signers || []).some(s => s.anchor &&
        s.anchor.target_name === anchor.name &&
        s.anchor.name !== anchor.name))
      fail("bad_grant",
        "that key is a delegate, not the main key");
    const did = didKeyFromEd25519(delegatePub);
    const withUri = resource || resourceUri({ fid, app, item });
    const capabilities = scopes.map(can => ({ with: withUri, can }));
    const roles = actingFor ? normalizeActingFor(actingFor) : null;
    const ucan = await issueUcan({ issuerPrivPkcs8, issuerPub,
      audienceDid: did, capabilities, exp: until, iat: at,
      facts: { app, item: item || null, anchor: anchor.name,
        anchor_target: anchor.targetName,
        ...actingForFacts(roles), ...initiationFacts(initiation) } });
    const signer = { id: "sgn_" + b64u(
        globalThis.crypto.getRandomValues(new Uint8Array(12))),
      label: sourceLabel || label || app, source_label: sourceLabel || null,
      kind: "ed25519", app,
      public_key: b64u(delegatePub), did, scope: scopes.slice(),
      resource: withUri, created: at, expires: until,
      revoked: false, ...(roles ? { acting_for: roles } : {}),
      ...(initiation ? { initiation: normalizeInitiation(initiation) } : {}),
      anchor: { name: anchor.name, target_name: anchor.targetName,
        sequence: anchor.sequence,
        validity_until: anchor.validityUntil,
        item_id: anchor.itemId || itemId || null } };
    // One live delegate per main name: the pointer names exactly
    // one delegate, so a new grant for the same main name
    // supersedes every earlier live grant for it. Superseded
    // grants stay in core as history; they no longer verify
    // against core and cannot be renewed back to life.
    const superseded = (core.signers || []).filter(s =>
      s.anchor && s.anchor.name === anchor.name &&
      !s.revoked && !s.superseded_at);
    const supersededIds = new Set(superseded.map(s => s.id));
    core.signers = (core.signers || []).map(s =>
      supersededIds.has(s.id)
        ? { ...s, superseded_at: at, superseded_by: signer.id,
            revoke_queued_at: null } : s).concat(signer);
    core.consents = (core.consents || []).map(c =>
      supersededIds.has(c.signer_id) && !c.revoked
        ? { ...c, revoked: true, revoked_at: at,
            superseded: true } : c);
    const consent = { id: "con_" + b64u(
        globalThis.crypto.getRandomValues(new Uint8Array(12))),
      app, item_id: itemId || null, action: "anchor",
      scopes: scopes.slice(), signer_id: signer.id,
      resource: withUri, ucan, granted_by: "owner",
      granted_at: at, until, revoked: false,
      ...(roles ? { acting_for: roles } : {}),
      ...(initiation ? { initiation: normalizeInitiation(initiation) } : {}) };
    core.consents = (core.consents || []).concat(consent);
    const receipt = await appendReceipt(core, { kind: "grant", app,
      signer_id: signer.id, consent_id: consent.id, scopes,
      until, at });
    for (const old of superseded)
      await appendReceipt(core, { kind: "supersede",
        app: old.app, signer_id: old.id,
        scopes: old.scope || [], until: old.expires || 0, at });
    return { signer, ucan, consent, receipt,
      superseded: [...supersededIds] };
  }
  // Record a superseding anchor record (renew/revoke) on the
  // signer so the next one increments from the right sequence.
  function noteAnchorRecord(core, signerId, anchor) {
    let found = false;
    core.signers = (core.signers || []).map(s => {
      if (s.id !== signerId || !s.anchor) return s;
      found = true;
      return { ...s, anchor: { ...s.anchor,
        sequence: anchor.sequence,
        validity_until: anchor.validityUntil } };
    });
    if (!found) fail("revoked", "unknown anchor signer");
    return true;
  }
  // Public key inside a k51 name, or null. Mirrors anchor.js;
  // duplicated so grant verification stays dependency-free.
  function pubFromAnchorName(name) {
    if (typeof name !== "string" || !/^k51[0-9a-z]+$/.test(name))
      return null;
    let n = 0n;
    for (const c of name.slice(1))
      n = n * 36n + BigInt(
        "0123456789abcdefghijklmnopqrstuvwxyz".indexOf(c));
    const bytes = [];
    while (n > 0n) { bytes.unshift(Number(n & 255n)); n >>= 8n; }
    if (bytes.length !== 40 || bytes[0] !== 1 || bytes[1] !== 0x72 ||
        bytes[2] !== 0 || bytes[3] !== 36 || bytes[4] !== 8 ||
        bytes[5] !== 1 || bytes[6] !== 0x12 || bytes[7] !== 32)
      return null;
    return new Uint8Array(bytes.slice(8));
  }
  // Offline revoke intent lives in core with the signer, so it
  // survives reseal/reopen. It is not revocation yet: execution
  // still fetches the current anchor and supersedes that record.
  async function queueRevokeDelegation(core, signerId, now) {
    const at = now || Math.floor(Date.now() / 1000);
    const signer = (core.signers || []).find(s => s.id === signerId);
    if (!signer) fail("revoked", "unknown signer");
    if (signer.revoked || signer.superseded_at)
      return { signer, queued: false };
    if (!signer.revoke_queued_at) {
      core.signers = core.signers.map(s => s.id === signerId
        ? { ...s, revoke_queued_at: at } : s);
      await appendReceipt(core, { kind: "revoke-queued",
        app: signer.app, signer_id: signerId,
        scopes: signer.scope || [], until: signer.expires || 0, at });
    }
    return { signer: core.signers.find(s => s.id === signerId),
      queued: true };
  }
  async function revokeDelegation(core, signerId, now) {
    const at = now || Math.floor(Date.now() / 1000);
    const signer = (core.signers || []).find(s => s.id === signerId);
    if (!signer) fail("revoked", "unknown signer");
    core.signers = core.signers.map(s => s.id === signerId
      ? { ...s, revoked: true, revoked_at: at,
          revoke_queued_at: null } : s);
    core.consents = (core.consents || []).map(c =>
      c.signer_id === signerId && !c.revoked
        ? { ...c, revoked: true, revoked_at: at } : c);
    return appendReceipt(core, { kind: "revoke", app: signer.app,
      signer_id: signerId, scopes: signer.scope || [],
      until: signer.expires || 0, at });
  }
  async function renewDelegation(core, { issuerPrivPkcs8, issuerPub,
      signerId, until, now }) {
    const at = now || Math.floor(Date.now() / 1000);
    const signer = (core.signers || []).find(s => s.id === signerId);
    if (!signer || signer.revoked || signer.superseded_at)
      fail("revoked", "signer revoked, superseded, or unknown");
    assertDelegateUntil(until, at);
    // Renewal only extends. A short renew choice must never cut
    // a longer live grant short.
    if (signer.expires && until <= signer.expires)
      fail("bad_scope", "renewal must extend past current expiry");
    const capabilities = (signer.scope || []).map(can =>
      ({ with: signer.resource, can }));
    const ucan = await issueUcan({ issuerPrivPkcs8, issuerPub,
      audienceDid: signer.did, capabilities, exp: until, iat: at,
      facts: { app: signer.app, renewed: signerId } });
    core.signers = core.signers.map(s => s.id === signerId
      ? { ...s, expires: until } : s);
    core.consents = (core.consents || []).map(c =>
      c.signer_id === signerId && !c.revoked
        ? { ...c, until, ucan } : c);
    const receipt = await appendReceipt(core, { kind: "renew",
      app: signer.app, signer_id: signerId,
      scopes: signer.scope || [], until, at });
    return { ucan, receipt };
  }
  // Live check a verifier runs before honoring a delegated action:
  // signer known + unrevoked + unexpired in core, UCAN verifies
  // for exactly this resource/capability/audience.
  async function verifyDelegation(core, { signerId, ucan, can, at }) {
    const now = at || Math.floor(Date.now() / 1000);
    const signer = (core.signers || []).find(s => s.id === signerId);
    if (!signer || signer.revoked || signer.superseded_at ||
        (signer.expires && signer.expires <= now))
      fail("revoked", "delegation revoked, superseded, or expired");
    if (can && !(signer.scope || []).includes(can))
      fail("revoked", "scope not granted");
    await verifyUcan(ucan, { audience: signer.did,
      with: signer.resource, can, at: now });
    return signer;
  }

  // ---- EIP-4361-shaped sign-in, adapted to Hypersnap ----
  function siweMessage({ domain, address, fid, statement, uri, nonce,
      issuedAt, expirationTime }) {
    const lines = [domain + " wants you to sign in with your Hypersnap ID:",
      "fid:" + fid,
      "custody:" + address, ""];
    if (statement) lines.push(statement, "");
    lines.push("URI: " + uri, "Version: 1",
      "Chain ID: hsnap:mainnet", "Nonce: " + nonce,
      "Issued At: " + issuedAt);
    if (expirationTime) lines.push("Expiration Time: " + expirationTime);
    return lines.join("\n");
  }
  function parseSiweMessage(text) {
    const lines = String(text || "").split("\n");
    const m = lines[0] && lines[0].match(
      /^(.+) wants you to sign in with your Hypersnap ID:$/);
    if (!m) fail("bad_siwe", "not a Hypersnap sign-in message");
    const field = name => {
      const line = lines.find(l => l.startsWith(name + ": "));
      return line ? line.slice(name.length + 2) : null;
    };
    const fid = (lines[1] || "").match(/^fid:(\d+)$/);
    const custody = (lines[2] || "").match(/^custody:(0x[0-9a-fA-F]{40})$/);
    if (!fid || !custody) fail("bad_siwe", "missing fid/custody lines");
    return { domain: m[1], fid: fid[1], address: custody[1],
      uri: field("URI"), version: field("Version"),
      chainId: field("Chain ID"), nonce: field("Nonce"),
      issuedAt: field("Issued At"),
      expirationTime: field("Expiration Time") };
  }

  // ---- EIP-712 typed consent receipt (wallet countersign) ----
  function eip712ConsentReceipt({ app, item, action, scopes, until,
      consentId, signerDid, fid }) {
    return { domain: { name: "Hyperpass Consent", version: "1" },
      types: { ConsentReceipt: [
        { name: "app", type: "string" }, { name: "item", type: "string" },
        { name: "action", type: "string" },
        { name: "scopes", type: "string" },
        { name: "until", type: "uint256" },
        { name: "consentId", type: "string" },
        { name: "signerDid", type: "string" },
        { name: "fid", type: "uint256" } ] },
      primaryType: "ConsentReceipt",
      message: { app, item: item || "", action,
        scopes: (scopes || []).join(","), until,
        consentId, signerDid: signerDid || "", fid: Number(fid || 0) } };
  }

  // ---- WalletConnect v2 pairing URI (QR / code handoff) ----
  function wcPairingUri({ topic, symKey, relay }) {
    if (!/^[0-9a-f]{64}$/.test(topic || "") ||
        !/^[0-9a-f]{64}$/.test(symKey || ""))
      fail("bad_pairing", "topic and symKey must be 32-byte hex");
    return "wc:" + topic + "@2?relay-protocol=" +
      encodeURIComponent(relay || "irn") + "&symKey=" + symKey;
  }
  function parseWcPairingUri(uri) {
    const m = String(uri || "").match(
      /^wc:([0-9a-f]{64})@2\?(.+)$/);
    if (!m) fail("bad_pairing", "not a WalletConnect v2 pairing URI");
    const params = new URLSearchParams(m[2]);
    const symKey = params.get("symKey") || "";
    if (!/^[0-9a-f]{64}$/.test(symKey))
      fail("bad_pairing", "pairing URI symKey invalid");
    return { topic: m[1], symKey,
      relay: params.get("relay-protocol") || "irn" };
  }

  // ---- BYO external-wallet custody grant (EIP-712) ----
  // The user's external wallet is custody; Hyperpass never holds
  // it. The wallet signs exactly one typed struct naming fid,
  // custody, app/item, the scoped signer did, scopes, resource,
  // nonce, deadline, and until. Domain binds product + version;
  // chainId 1 is wallet-compatibility only (no chain lock-in:
  // the network is named in the resource/message, and no tx is
  // ever sent). Replay is stopped by deadline + a nonce registry
  // in core consents; expiry by until; revoke is a core record
  // (plus KEY_REMOVE at the network layer if the signer was also
  // registered there). Renewal needs a fresh wallet signature
  // with a fresh nonce.
  const CONSENT_DOMAIN = { name: "Hyperpass Consent", version: "1",
    chainId: 1 };
  const CONSENT_GRANT_TYPES = [
    { name: "fid", type: "uint256" },
    { name: "custody", type: "address" },
    { name: "app", type: "string" }, { name: "item", type: "string" },
    { name: "signerDid", type: "string" },
    { name: "scopes", type: "string" },
    { name: "resource", type: "string" },
    { name: "nonce", type: "uint256" },
    { name: "deadline", type: "uint256" },
    { name: "until", type: "uint256" } ];
  function eip712ConsentGrant({ fid, custody, app, item, signerDid,
      scopes, resource, nonce, deadline, until }) {
    ed25519FromDidKey(signerDid);
    return { domain: { ...CONSENT_DOMAIN },
      types: { EIP712Domain: [
          { name: "name", type: "string" },
          { name: "version", type: "string" },
          { name: "chainId", type: "uint256" } ],
        ConsentGrant: CONSENT_GRANT_TYPES },
      primaryType: "ConsentGrant",
      message: { fid: String(fid), custody, app, item: item || "",
        signerDid, scopes: (scopes || []).join(","),
        resource, nonce: String(nonce),
        deadline: String(deadline), until: String(until) } };
  }
  // Verify a wallet-signed grant and record signer + consent +
  // receipt in core. typedDataDigest/recoverAddress are injected
  // (hypersnap.js / auth-crypto.js) so this module stays free of
  // secp256k1/keccak duplication. signerSeed, when supplied,
  // issues a UCAN whose authority root is the EIP-712 signature
  // carried in facts (custody is secp256k1; UCAN EdDSA issuer is
  // the signer itself, so verifiers must check the EIP-712 proof,
  // not the UCAN iss, for custody authority).
  async function recordExternalGrant(core, { typedData, signature,
      typedDataDigest, recoverAddress, signerSeed, at }) {
    const now = at || Math.floor(Date.now() / 1000);
    const m = typedData && typedData.message;
    if (!m || typedData.primaryType !== "ConsentGrant" ||
        !typedData.domain ||
        typedData.domain.name !== CONSENT_DOMAIN.name ||
        typedData.domain.version !== CONSENT_DOMAIN.version ||
        Number(typedData.domain.chainId) !== CONSENT_DOMAIN.chainId)
      fail("bad_grant", "not a Hyperpass Consent grant");
    const deadline = Number(m.deadline), until = Number(m.until);
    if (!Number.isInteger(deadline) || deadline <= now)
      fail("expired", "grant deadline passed; sign a fresh grant");
    try { assertDelegateUntil(until, now); }
    catch (e) { fail("expired", e.message); }
    const nonce = String(m.nonce);
    if ((core.consents || []).some(c =>
        c.granted_by === "external-wallet" &&
        String(c.external_nonce) === nonce &&
        String(c.custody).toLowerCase() ===
          String(m.custody).toLowerCase()))
      fail("replay", "grant nonce already used");
    const digest = typedDataDigest(typedData);
    const recovered = recoverAddress(digest, signature);
    if (!recovered || recovered.toLowerCase() !==
        String(m.custody).toLowerCase())
      fail("bad_proof", "wallet signature does not match custody");
    const scopes = String(m.scopes || "").split(",").filter(Boolean);
    if (!scopes.length) fail("bad_scope", "grant scopes required");
    const pub = ed25519FromDidKey(m.signerDid);
    let ucan = null;
    if (signerSeed) {
      const pkcs8 = new Uint8Array(48);
      pkcs8.set([0x30,0x2e,0x02,0x01,0x00,0x30,0x05,0x06,0x03,0x2b,
        0x65,0x70,0x04,0x22,0x04,0x20]); pkcs8.set(signerSeed, 16);
      ucan = await issueUcan({ issuerPrivPkcs8: pkcs8, issuerPub: pub,
        audienceDid: m.signerDid,
        capabilities: scopes.map(can => ({ with: m.resource, can })),
        exp: until, iat: now,
        facts: { custody: m.custody, fid: Number(m.fid),
          eip712: typeof signature === "string" ? signature
            : "0x" + hex(signature),
          nonce: Number(m.nonce) } });
      pkcs8.fill(0);
    }
    const signer = { id: "sgn_" + b64u(
        globalThis.crypto.getRandomValues(new Uint8Array(12))),
      label: m.app, kind: "ed25519", app: m.app,
      public_key: b64u(pub), did: m.signerDid, scope: scopes,
      resource: m.resource, created: now, expires: until,
      revoked: false };
    core.signers = (core.signers || []).concat(signer);
    const consent = { id: "con_" + b64u(
        globalThis.crypto.getRandomValues(new Uint8Array(12))),
      app: m.app, item_id: null, action: "delegate", scopes,
      signer_id: signer.id, resource: m.resource, ucan,
      granted_by: "external-wallet", custody: m.custody,
      fid: Number(m.fid), external_nonce: nonce,
      eip712_signature: typeof signature === "string" ? signature
        : "0x" + hex(signature),
      granted_at: now, until, revoked: false };
    core.consents = (core.consents || []).concat(consent);
    const receipt = await appendReceipt(core, { kind: "grant",
      app: m.app, signer_id: signer.id, consent_id: consent.id,
      scopes, until, at: now });
    return { signer, consent, receipt, ucan };
  }

  // ---- delegated-key proof binding ----
  // A standalone Ed25519 delegated key bound to an Ethereum EOA
  // custody by EIP-712 attestation, carried as a JSON proof with a
  // UCAN capability grant. Core is generic delegated-key only:
  // subjectId is an opaque app-interpreted identifier for the key
  // (the app decides what it names); Hyperpass never parses it.
  const DELEGATED_KEY_TYPES = [
    { name: "fid", type: "uint256" },
    { name: "custody", type: "address" },
    { name: "app", type: "string" },
    { name: "delegatedDid", type: "string" },
    { name: "delegatedKey", type: "string" },
    { name: "subjectId", type: "string" },
    { name: "scopes", type: "string" },
    { name: "resource", type: "string" },
    { name: "nonce", type: "uint256" },
    { name: "deadline", type: "uint256" },
    { name: "until", type: "uint256" },
    { name: "supersedes", type: "string" } ];
  function eip712DelegatedKeyAttestation({ fid, custody, app,
      delegatedDid, delegatedKey, subjectId, scopes, resource,
      nonce, deadline, until, supersedes }) {
    const pub = ed25519FromDidKey(delegatedDid);
    if (delegatedKey && delegatedKey !== b64u(pub))
      fail("bad_grant", "delegatedKey does not match delegatedDid");
    return { domain: { ...CONSENT_DOMAIN },
      types: { EIP712Domain: [
          { name: "name", type: "string" },
          { name: "version", type: "string" },
          { name: "chainId", type: "uint256" } ],
        DelegatedKeyAttestation: DELEGATED_KEY_TYPES },
      primaryType: "DelegatedKeyAttestation",
      message: { fid: String(fid), custody, app, delegatedDid,
        delegatedKey: b64u(pub), subjectId: String(subjectId || ""),
        scopes: (scopes || []).join(","), resource,
        nonce: String(nonce), deadline: String(deadline),
        until: String(until), supersedes: supersedes || "" } };
  }
  // JSON proof document: everything a verifier needs offline
  // except revocation state (core / network layer) and the
  // EIP-712 digest + ecrecover primitives it injects.
  async function buildDelegatedKeyProof({ typedData, signature,
      signerSeed, at }) {
    const m = typedData.message;
    const pub = ed25519FromDidKey(m.delegatedDid);
    const scopes = String(m.scopes || "").split(",").filter(Boolean);
    let ucan = null;
    if (signerSeed) {
      const pkcs8 = new Uint8Array(48);
      pkcs8.set([0x30,0x2e,0x02,0x01,0x00,0x30,0x05,0x06,0x03,0x2b,
        0x65,0x70,0x04,0x22,0x04,0x20]); pkcs8.set(signerSeed, 16);
      ucan = await issueUcan({ issuerPrivPkcs8: pkcs8, issuerPub: pub,
        audienceDid: m.delegatedDid,
        capabilities: scopes.map(can => ({ with: m.resource, can })),
        exp: Number(m.until),
        iat: at || Math.floor(Date.now() / 1000),
        facts: { custody: m.custody, fid: Number(m.fid),
          subject_id: m.subjectId,
          eip712: typeof signature === "string" ? signature
            : "0x" + hex(signature), nonce: Number(m.nonce) } });
      pkcs8.fill(0);
    }
    return { v: 1, kind: "hyperpass-delegated-key-proof",
      delegated: { did: m.delegatedDid, public_key: b64u(pub),
        subject_id: m.subjectId },
      custody: m.custody, fid: Number(m.fid), app: m.app,
      scopes, resource: m.resource, until: Number(m.until),
      supersedes: m.supersedes || null,
      attestation: { typed_data: typedData,
        signature: typeof signature === "string" ? signature
          : "0x" + hex(signature) },
      ucan };
  }
  async function verifyDelegatedKeyProof(proof, { typedDataDigest,
      recoverAddress, core, can, at }) {
    const now = at || Math.floor(Date.now() / 1000);
    if (!proof || proof.v !== 1 ||
        proof.kind !== "hyperpass-delegated-key-proof" ||
        !proof.attestation || !proof.delegated)
      fail("bad_grant", "not a delegated-key proof");
    const td = proof.attestation.typed_data, m = td && td.message;
    if (!m || td.primaryType !== "DelegatedKeyAttestation" ||
        !td.domain || td.domain.name !== CONSENT_DOMAIN.name ||
        td.domain.version !== CONSENT_DOMAIN.version ||
        Number(td.domain.chainId) !== CONSENT_DOMAIN.chainId)
      fail("bad_grant", "not a Hyperpass delegated-key attestation");
    if (Number(m.deadline) <= now)
      fail("expired", "attestation deadline passed");
    if (Number(m.until) <= now ||
        Number(m.until) > now + MAX_DELEGATE_SECONDS ||
        proof.until !== Number(m.until))
      fail("expired", "delegated key expired or ends after 30 days");
    const pub = ed25519FromDidKey(m.delegatedDid);
    if (proof.delegated.did !== m.delegatedDid ||
        proof.delegated.public_key !== b64u(pub) ||
        m.delegatedKey !== b64u(pub) ||
        proof.delegated.subject_id !== m.subjectId ||
        proof.custody !== m.custody ||
        proof.resource !== m.resource)
      fail("bad_grant", "proof does not match attestation");
    const scopes = String(m.scopes || "").split(",").filter(Boolean);
    if (!scopes.length || proof.scopes.join(",") !== scopes.join(","))
      fail("bad_scope", "proof scopes do not match attestation");
    if (can && !scopes.includes(can))
      fail("revoked", "scope not granted");
    const recovered = recoverAddress(typedDataDigest(td),
      proof.attestation.signature);
    if (!recovered || recovered.toLowerCase() !==
        String(m.custody).toLowerCase())
      fail("bad_proof", "attestation signature does not match custody");
    if (proof.ucan)
      await verifyUcan(proof.ucan, { audience: m.delegatedDid,
        with: m.resource, can, at: now });
    if (core) {
      const signer = (core.signers || []).find(
        s => s.did === m.delegatedDid);
      if (signer && (signer.revoked ||
          (signer.expires && signer.expires <= now)))
        fail("revoked", "delegated key revoked or expired in core");
      if ((core.consents || []).some(c =>
          c.granted_by === "external-wallet" &&
          String(c.external_nonce) === String(m.nonce) &&
          c.revoked))
        fail("revoked", "attestation nonce revoked");
    }
    return { did: m.delegatedDid, subjectId: m.subjectId,
      custody: m.custody, fid: Number(m.fid), scopes,
      resource: m.resource, until: Number(m.until) };
  }
  // Record a verified proof in core (signer + consent + receipt).
  // Rotation: supersedes names the old delegated did; the old
  // signer + its consents are revoked in the same step, so a
  // rotated-away key stops verifying against core immediately.
  async function recordDelegatedKeyProof(core, { proof,
      typedDataDigest, recoverAddress, at }) {
    const now = at || Math.floor(Date.now() / 1000);
    const verified = await verifyDelegatedKeyProof(proof,
      { typedDataDigest, recoverAddress, at: now });
    const m = proof.attestation.typed_data.message;
    if ((core.consents || []).some(c =>
        c.granted_by === "external-wallet" &&
        String(c.external_nonce) === String(m.nonce) &&
        String(c.custody).toLowerCase() ===
          String(m.custody).toLowerCase()))
      fail("replay", "attestation nonce already used");
    let rotated = null;
    if (m.supersedes) {
      const old = (core.signers || []).find(s => s.did === m.supersedes);
      if (old && !old.revoked) {
        await revokeDelegation(core, old.id, now);
        rotated = old.id;
      }
    }
    const signer = { id: "sgn_" + b64u(
        globalThis.crypto.getRandomValues(new Uint8Array(12))),
      label: m.app, kind: "ed25519", app: m.app,
      public_key: proof.delegated.public_key, did: m.delegatedDid,
      subject_id: m.subjectId, scope: verified.scopes,
      resource: m.resource, created: now, expires: verified.until,
      revoked: false };
    core.signers = (core.signers || []).concat(signer);
    const consent = { id: "con_" + b64u(
        globalThis.crypto.getRandomValues(new Uint8Array(12))),
      app: m.app, item_id: null, action: "delegate",
      scopes: verified.scopes, signer_id: signer.id,
      resource: m.resource, ucan: proof.ucan || null,
      granted_by: "external-wallet", custody: m.custody,
      fid: Number(m.fid), external_nonce: String(m.nonce),
      eip712_signature: proof.attestation.signature,
      granted_at: now, until: verified.until, revoked: false };
    core.consents = (core.consents || []).concat(consent);
    const receipt = await appendReceipt(core,
      { kind: rotated ? "rotate" : "grant", app: m.app,
        signer_id: signer.id, consent_id: consent.id,
        scopes: verified.scopes, until: verified.until, at: now });
    return { signer, consent, receipt, rotated };
  }

  // ---- delegate grant consumption contract ----
  // The sealed delegate payload is one grant document. The app
  // that requested the delegation decrypts it (openDelegateResult),
  // stores the seed privately, and publishes/stores the public
  // fields: signerPub is the key whose signatures the app honors
  // for exactly `scopes` on `resource` until `until`. Renewal is a
  // fresh UCAN for the same signerDid (verifyDelegateGrant accepts
  // it via opts.ucan; effective expiry/scopes come from it).
  // Revocation is a core record: an offline grant cannot prove
  // non-revocation, so verifiers that care pass core or a
  // revokedSignerIds list they maintain, and expiry always binds.
  // Proof: external-wallet grants carry the custody EIP-712
  // ConsentGrant (verifiable offline with injected digest/recover);
  // owner (passkey bundle) grants carry consent/receipt ids and a
  // UCAN issued by the bundle-admin key, whose authority root is
  // the sealed handoff itself, not an offline custody signature.
  function buildDelegateGrant({ fid, app, item, signer, consent,
      receipt, ucan, seed, grantedBy, typedData, signature, anchor,
      actingFor, initiation }) {
    const pub = ed25519FromDidKey(signer.did);
    return { v: 1, kind: "hyperpass-delegate-grant",
      fid: fid == null ? null : String(fid), app, item,
      signerId: signer.id, signerDid: signer.did,
      signerPub: b64u(pub),
      scopes: (signer.scope || []).slice(),
      sourceLabel: signer.source_label || null,
      actingFor: normalizeActingFor(actingFor ||
        signer.acting_for || (consent && consent.acting_for)) || null,
      initiation: initiation || signer.initiation ||
        (consent && consent.initiation)
        ? normalizeInitiation(initiation || signer.initiation ||
            consent.initiation) : null,
      until: signer.expires, resource: signer.resource,
      ucan: ucan || null,
      ...(seed ? { seed: b64u(seed) } : {}),
      ...(anchor ? { anchor } : {}),
      proof: { grantedBy: grantedBy ||
          (consent && consent.granted_by) || "owner",
        consentId: consent ? consent.id : null,
        receiptHash: receipt ? receipt.hash : null,
        ...(typedData ? { typedData, signature } : {}) } };
  }
  async function verifyDelegateGrant(grant, opts = {}) {
    const now = opts.at || Math.floor(Date.now() / 1000);
    if (!grant || grant.v !== 1 ||
        grant.kind !== "hyperpass-delegate-grant")
      fail("bad_grant", "not a delegate grant");
    const pub = ed25519FromDidKey(grant.signerDid);
    if (grant.signerPub !== b64u(pub))
      fail("bad_grant", "signerPub does not match signerDid");
    if (!Array.isArray(grant.scopes) || !grant.scopes.length ||
        grant.scopes.some(s => typeof s !== "string" || !s))
      fail("bad_scope", "grant scopes required");
    if (opts.app && grant.app !== opts.app)
      fail("bad_grant", "grant app mismatch");
    if (opts.item && grant.item !== opts.item)
      fail("bad_grant", "grant item mismatch");
    if (opts.fid != null && String(grant.fid) !== String(opts.fid))
      fail("bad_grant", "grant fid mismatch");
    const actingFor = grant.actingFor
      ? normalizeActingFor(grant.actingFor) : null;
    if (opts.actingForMode && (!actingFor ||
        actingFor.mode !== opts.actingForMode))
      fail("bad_grant", "grant acting-for mode mismatch");
    if (opts.authorFid != null && (!actingFor || !actingFor.author ||
        String(actingFor.author.fid) !== String(opts.authorFid)))
      fail("bad_grant", "grant author mismatch");
    if (opts.sponsorFid != null && (!actingFor || !actingFor.sponsor ||
        String(actingFor.sponsor.fid) !== String(opts.sponsorFid)))
      fail("bad_grant", "grant sponsor mismatch");
    const initiation = grant.initiation
      ? normalizeInitiation(grant.initiation) : null;
    if (opts.initiatedBy && (!initiation ||
        initiation.initiatedBy !== opts.initiatedBy))
      fail("bad_grant", "grant initiation mismatch");
    if (opts.inviteId != null && (!initiation ||
        initiation.inviteId !== String(opts.inviteId)))
      fail("bad_grant", "grant invite mismatch");
    if (opts.requestDigest != null && (!initiation ||
        initiation.requestDigest !==
          String(opts.requestDigest).toLowerCase()))
      fail("bad_grant", "grant request digest mismatch");
    const resource = opts.resource || grant.resource;
    if (!resource || grant.resource !== resource)
      fail("bad_grant", "grant resource mismatch");
    if (grant.fid != null && grant.app && grant.item &&
        resource !== resourceUri({ fid: grant.fid, app: grant.app,
          item: grant.item }))
      fail("bad_grant", "grant resource does not name fid/app/item");
    if ((opts.revokedSignerIds || []).includes(grant.signerId))
      fail("revoked", "delegate grant revoked");
    if (opts.core) {
      const signer = (opts.core.signers || []).find(
        s => s.id === grant.signerId);
      if (!signer || signer.revoked || signer.superseded_at ||
          (signer.expires && signer.expires <= now))
        fail("revoked",
          "delegate grant revoked, superseded, or expired in core");
      if (signer.did !== grant.signerDid)
        fail("bad_grant", "core signer does not match grant");
      if (signer.acting_for && jcs(normalizeActingFor(
            signer.acting_for)) !== jcs(actingFor))
        fail("bad_grant", "core acting-for does not match grant");
      if (signer.initiation && jcs(normalizeInitiation(
            signer.initiation)) !== jcs(initiation))
        fail("bad_grant", "core initiation does not match grant");
    }
    // Anchor grants: the pointer target must be this delegate
    // key, and an expired anchor stops honoring even inside
    // the UCAN term (opts.anchor supplies a fresher record
    // after a Settings renewal; opts.allowExpiredAnchor skips
    // only the expiry check, never the binding checks).
    const anchor = opts.anchor || grant.anchor || null;
    if (anchor) {
      const targetPub = pubFromAnchorName(anchor.targetName);
      if (!pubFromAnchorName(anchor.name) || !targetPub ||
          b64u(targetPub) !== grant.signerPub ||
          anchor.value !== "/ipns/" + anchor.targetName ||
          !Number.isSafeInteger(anchor.sequence) ||
          anchor.sequence < 1 ||
          !Number.isSafeInteger(anchor.validityUntil))
        fail("bad_grant", "anchor does not name this delegate key");
      if (!opts.allowExpiredAnchor && anchor.validityUntil <= now)
        fail("expired", "anchor record expired");
      if (Number.isInteger(grant.until) &&
          anchor.validityUntil > grant.until && !opts.ucan)
        fail("bad_grant", "anchor outlives delegate grant");
    }
    // UCAN is the portable capability: audience is the signer,
    // capabilities name resource+scopes, exp is expiry. A renewed
    // UCAN (same audience/resource) supersedes grant.until/scopes.
    const token = opts.ucan || grant.ucan;
    if (!token) fail("bad_grant", "grant carries no UCAN proof");
    const payload = await verifyUcan(token,
      { audience: grant.signerDid, with: resource,
        can: opts.can, at: now });
    if (!Number.isInteger(payload.iat) ||
        payload.exp - payload.iat > MAX_DELEGATE_SECONDS + 300)
      fail("bad_scope", "delegate grant term exceeds 30 days");
    const ucanScopes = (payload.att || [])
      .filter(c => c.with === resource).map(c => c.can);
    if (!ucanScopes.length)
      fail("revoked", "UCAN grants no scope on this resource");
    if (opts.can && !ucanScopes.includes(opts.can) &&
        !ucanScopes.includes("*"))
      fail("revoked", "scope not granted");
    const proof = grant.proof || {};
    if (proof.typedData) {
      const m = proof.typedData.message || {};
      if (proof.typedData.primaryType !== "ConsentGrant" ||
          m.signerDid !== grant.signerDid ||
          m.app !== grant.app || m.item !== (grant.item || "") ||
          m.resource !== resource ||
          String(m.fid) !== String(grant.fid) ||
          Number(m.until) !== Number(grant.until) ||
          String(m.scopes || "") !== grant.scopes.join(","))
        fail("bad_grant", "wallet proof does not match grant");
      if (opts.typedDataDigest && opts.recoverAddress) {
        const recovered = opts.recoverAddress(
          opts.typedDataDigest(proof.typedData), proof.signature);
        if (!recovered || recovered.toLowerCase() !==
            String(m.custody).toLowerCase())
          fail("bad_proof", "wallet proof signature mismatch");
      }
    }
    const { seed, ...publicGrant } = grant;
    return { ...publicGrant, ...(anchor ? { anchor } : {}),
      scopes: ucanScopes,
      until: payload.exp, grantedUntil: grant.until,
      renewed: payload.exp !== grant.until };
  }
  // One signed action under a grant: the signer signs a canonical
  // struct naming capability, resource, and a digest of whatever
  // the app is about to honor (content hash, CID, request hash).
  // The app owns digest meaning; core binds it to the grant and
  // refuses loose digests/nonces that make replay checks mushy.
  const ACTION_DIGEST_RE = /^[A-Za-z0-9][A-Za-z0-9._~:/+=-]{7,255}$/;
  const ACTION_NONCE_RE = /^[A-Za-z0-9_-]{16,128}$/;
  function assertActionDigest(digest) {
    if (typeof digest !== "string" || !ACTION_DIGEST_RE.test(digest))
      fail("bad_proof",
        "action digest must be 8-256 URL-safe digest characters");
    return digest;
  }
  function delegateActionKey(action) {
    if (!action || typeof action !== "object")
      fail("bad_grant", "delegate action required");
    return [action.signerDid, action.can, action.resource,
      action.digest, action.nonce].join("|");
  }
  // Replay guard for apps/gateways. Default memory store is for
  // one process; pass {store:{has,add}} (sync or async) backed by
  // the app database for durable replay protection. The key binds
  // signer + capability + resource + digest + nonce.
  function createDelegateReplayGuard(opts = {}) {
    const ttlSec = opts.ttlSec == null ? 3600 : opts.ttlSec;
    const maxEntries = opts.maxEntries == null ? 10000
      : opts.maxEntries;
    if (!Number.isInteger(ttlSec) || ttlSec < 60 || ttlSec > 86400 ||
        !Number.isInteger(maxEntries) || maxEntries < 1)
      fail("bad_grant", "bad replay guard bounds");
    const memory = new Map();
    const store = opts.store || {
      has: key => memory.has(key),
      add: (key, expiresAt) => memory.set(key, expiresAt) };
    return {
      async checkAndRemember(action, at) {
        const now = at || Math.floor(Date.now() / 1000);
        if (!opts.store) {
          for (const [key, exp] of memory)
            if (exp <= now) memory.delete(key);
          if (memory.size >= maxEntries)
            fail("replay", "replay guard full; refusing action");
        }
        const key = delegateActionKey(action);
        if (await store.has(key))
          fail("replay", "delegate action already used");
        await store.add(key, now + ttlSec);
        return key;
      },
      get size() { return memory.size; } };
  }
  async function signDelegateAction(seed, { can, resource, digest,
      at, nonce }) {
    if (!seed || seed.length !== 32 || !can || !resource)
      fail("bad_grant", "action needs seed, can, resource, digest");
    assertActionDigest(digest);
    const actionAt = at || Math.floor(Date.now() / 1000);
    if (!Number.isInteger(actionAt) || actionAt < 1)
      fail("bad_grant", "action time must be epoch seconds");
    const actionNonce = nonce || b64u(globalThis.crypto
      .getRandomValues(new Uint8Array(18)));
    if (!ACTION_NONCE_RE.test(actionNonce))
      fail("bad_grant", "action nonce must be 16-128 URL-safe chars");
    const pkcs8 = new Uint8Array(48);
    pkcs8.set([0x30,0x2e,0x02,0x01,0x00,0x30,0x05,0x06,0x03,0x2b,
      0x65,0x70,0x04,0x22,0x04,0x20]); pkcs8.set(seed, 16);
    try {
      const key = await subtle.importKey("pkcs8", pkcs8,
        { name: "Ed25519" }, true, ["sign"]);
      const jwk = await subtle.exportKey("jwk", key);
      const signerDid = didKeyFromEd25519(unb64u(jwk.x));
      const action = { v: 1, kind: "hyperpass-delegate-action",
        signerDid, can, resource, digest,
        at: actionAt, nonce: actionNonce };
      const signature = new Uint8Array(await subtle.sign(
        { name: "Ed25519" }, key, enc.encode(jcs(action))));
      return { ...action, signature: b64u(signature) };
    } finally { pkcs8.fill(0); }
  }
  async function verifyDelegateAction(grant, signed, opts = {}) {
    const now = opts.at || Math.floor(Date.now() / 1000);
    if (!signed || signed.v !== 1 ||
        signed.kind !== "hyperpass-delegate-action" ||
        signed.signerDid !== grant.signerDid)
      fail("bad_grant", "not a delegate action for this grant");
    assertActionDigest(signed.digest);
    if (typeof signed.nonce !== "string" ||
        !ACTION_NONCE_RE.test(signed.nonce))
      fail("bad_proof", "delegate action nonce is too weak");
    if (!signed.can || signed.resource !== grant.resource)
      fail("bad_grant", "delegate action resource mismatch");
    if (opts.can && signed.can !== opts.can)
      fail("revoked", "action capability mismatch");
    // The verifier must name the digest it is about to honor.
    // allowAnyDigest is an explicit diagnostic escape, never the
    // default acceptance path.
    if (!opts.digest && !opts.allowAnyDigest)
      fail("bad_proof", "expected action digest required");
    if (opts.digest && signed.digest !== assertActionDigest(
        String(opts.digest)))
      fail("bad_proof", "action digest mismatch");
    const maxAge = opts.maxAgeSec == null ? 600 : opts.maxAgeSec;
    const maxFuture = opts.maxFutureSec == null ? 60
      : opts.maxFutureSec;
    if (!Number.isInteger(maxAge) || maxAge < 1 || maxAge > 3600 ||
        !Number.isInteger(maxFuture) || maxFuture < 0 ||
        maxFuture > 300)
      fail("bad_grant", "action freshness bounds out of range");
    if (!Number.isInteger(signed.at) ||
        signed.at > now + maxFuture || now - signed.at > maxAge)
      fail("expired", "delegate action stale");
    const verified = await verifyDelegateGrant(grant,
      { ...opts, can: signed.can, resource: signed.resource,
        at: signed.at });
    const { signature, ...action } = signed;
    if (typeof signature !== "string" || !signature)
      fail("bad_proof", "delegate action signature missing");
    const key = await subtle.importKey("raw",
      ed25519FromDidKey(grant.signerDid),
      { name: "Ed25519" }, false, ["verify"]);
    let ok = false;
    try {
      ok = await subtle.verify({ name: "Ed25519" }, key,
        unb64u(signature), enc.encode(jcs(action)));
    } catch (e) { ok = false; }
    if (!ok) fail("bad_proof", "delegate action signature invalid");
    let replayKey = null;
    if (opts.replayGuard)
      replayKey = await opts.replayGuard.checkAndRemember(
        action, now);
    else if (opts.replayStore) {
      replayKey = delegateActionKey(action);
      if (await opts.replayStore.has(replayKey))
        fail("replay", "delegate action already used");
      await opts.replayStore.add(replayKey, now + 3600);
    } else if (opts.seenActionKeys) {
      replayKey = delegateActionKey(action);
      if (opts.seenActionKeys.has(replayKey))
        fail("replay", "delegate action already used");
      opts.seenActionKeys.add(replayKey);
    }
    return { grant: verified, action, replayKey };
  }

  // ---- open verifier + contributor aggregation ----
  // Portable public source: a grant with the seed removed, the
  // signed action it authorizes, and optional anchor record.
  // Source labels are display/routing data only; authority is
  // always grant + action (+ anchor record) verification.
  const cleanSourceText = (v, max) => typeof v === "string"
    ? v.replace(/[<>\"']/g, "").trim().slice(0, max) || null : null;
  function publicDelegateGrant(grant) {
    if (!grant || typeof grant !== "object")
      fail("bad_grant", "grant required");
    const { seed, ...publicGrant } = grant;
    return publicGrant;
  }
  function buildContributorSource({ grant, action, anchorRecord,
      source } = {}) {
    if (!grant || grant.kind !== "hyperpass-delegate-grant")
      fail("bad_grant", "contributor source needs a delegate grant");
    if (action && (action.kind !== "hyperpass-delegate-action" ||
        action.signerDid !== grant.signerDid))
      fail("bad_grant", "contributor action does not match grant");
    const src = source || {};
    return { v: 1, kind: "hyperpass-contributor-source",
      source: { id: cleanSourceText(src.id, 128),
        label: cleanSourceText(src.label || grant.sourceLabel, 80),
        device: cleanSourceText(src.device, 80) },
      grant: publicDelegateGrant(grant),
      ...(action ? { action } : {}),
      ...(anchorRecord ? { anchorRecord } : {}) };
  }
  async function delegateGrantStatus(grant, opts = {}) {
    const now = opts.at || Math.floor(Date.now() / 1000);
    const anchor = opts.anchor || (grant && grant.anchor) || null;
    const base = { fid: grant && grant.fid != null
        ? String(grant.fid) : null,
      app: grant && grant.app || null,
      item: grant && grant.item || null,
      signerId: grant && grant.signerId || null,
      signerDid: grant && grant.signerDid || null,
      sourceLabel: grant && grant.sourceLabel || null,
      actingFor: grant && grant.actingFor || null,
      scopes: grant && Array.isArray(grant.scopes)
        ? grant.scopes.slice() : [],
      until: grant && Number.isInteger(grant.until)
        ? grant.until : null,
      anchorName: anchor && anchor.name || null,
      anchorTargetName: anchor && anchor.targetName || null,
      anchorSequence: anchor && anchor.sequence || null,
      anchorValidityUntil: anchor && anchor.validityUntil || null,
      proof: grant && grant.proof
        ? { grantedBy: grant.proof.grantedBy || null,
            consentId: grant.proof.consentId || null } : null };
    try {
      const live = await verifyDelegateGrant(grant, opts);
      const renewBy = Math.min(live.until,
        anchor && anchor.validityUntil
          ? anchor.validityUntil : live.until);
      const within = opts.expiringWithinSec == null
        ? 7 * 86400 : opts.expiringWithinSec;
      return { ...base, state: renewBy - now <= within
          ? "expiring" : "active",
        code: null, message: null, scopes: live.scopes,
        until: live.until, renewBy,
        secondsLeft: Math.max(0, renewBy - now),
        renewed: !!live.renewed };
    } catch (e) {
      const code = e && e.code || "bad_grant";
      return { ...base,
        state: code === "expired" ? "expired"
          : code === "revoked" ? "revoked" : "invalid",
        code, message: String(e && e.message || e),
        renewBy: null, secondsLeft: 0, renewed: false };
    }
  }
  // One-call anchor verification for hosts/gateways. The grant
  // proves scope/expiry; the anchor record proves the stable
  // main name currently points at this delegate. When a record
  // verifier is supplied (SDK supplies anchor.js), the signed
  // record itself is checked and must match the grant fields.
  async function verifyAnchorDelegate(grant, opts = {}) {
    if (!grant || !(opts.anchor || grant.anchor))
      fail("bad_grant", "anchor grant required");
    const live = await verifyDelegateGrant(grant, opts);
    const anchor = live.anchor;
    const record = opts.anchorRecord || anchor.record || null;
    let recordVerified = null;
    if (record && opts.verifyAnchorRecord) {
      recordVerified = await opts.verifyAnchorRecord(
        anchor.name, record, { at: opts.at });
      if (recordVerified.targetName !== anchor.targetName ||
          recordVerified.sequence !== anchor.sequence ||
          recordVerified.validityUntil !== anchor.validityUntil)
        fail("bad_proof", "anchor record does not match grant");
    } else if (opts.requireAnchorRecord) {
      fail("bad_proof", "anchor record verification required");
    }
    let action = null;
    if (opts.action) {
      const checked = await verifyDelegateAction(grant,
        opts.action, { ...opts, can: opts.can || opts.action.can,
          digest: opts.digest });
      action = checked.action;
    }
    return { grant: live, anchor, record: recordVerified,
      action, status: await delegateGrantStatus(grant, opts) };
  }
  // Aggregate signed contributor sources without trusting the
  // aggregator: every source is verified independently, bad or
  // duplicate sources are rejected with a code, and quorum is
  // counted by distinct FID and distinct signer. Multi-device
  // grants for one FID count as devices, not extra people.
  async function verifyContributorSources(sources, opts = {}) {
    if (!Array.isArray(sources))
      fail("bad_grant", "contributor sources must be an array");
    const can = opts.can || "publish";
    const accepted = [], rejected = [], seen = new Set();
    for (let index = 0; index < sources.length; index++) {
      const entry = sources[index] || {};
      const grant = entry.grant || entry;
      const action = entry.action || null;
      try {
        if (!grant || grant.kind !== "hyperpass-delegate-grant")
          fail("bad_grant", "not a contributor grant");
        if (grant.seed)
          fail("bad_grant", "contributor source carries a seed");
        if (opts.resource && grant.resource !== opts.resource)
          fail("bad_grant", "contributor resource mismatch");
        if (opts.app && grant.app !== opts.app)
          fail("bad_grant", "contributor app mismatch");
        if (opts.item && grant.item !== opts.item)
          fail("bad_grant", "contributor item mismatch");
        const anchor = opts.anchor || grant.anchor || null;
        const live = anchor
          ? (await verifyAnchorDelegate(grant, { ...opts, can,
              anchor, anchorRecord: entry.anchorRecord ||
                opts.anchorRecord,
              requireAnchorRecord: !!opts.requireAnchorRecord }))
              .grant
          : await verifyDelegateGrant(grant, { ...opts, can });
        let checkedAction = null;
        if (action) {
          checkedAction = (await verifyDelegateAction(grant,
            action, { ...opts, can, digest: opts.digest })).action;
        } else if (opts.requireAction || opts.digest ||
            opts.replayGuard || opts.replayStore ||
            opts.seenActionKeys) {
          fail("bad_proof", "contributor signed action required");
        }
        const dupeKey = grant.signerDid + "|" +
          (checkedAction
            ? checkedAction.digest + "|" + checkedAction.nonce
            : grant.signerId);
        if (seen.has(dupeKey)) fail("duplicate",
          "duplicate contributor source");
        seen.add(dupeKey);
        accepted.push({ index,
          source: entry.source || { id: null,
            label: grant.sourceLabel || null, device: null },
          fid: grant.fid == null ? null : String(grant.fid),
          signerId: grant.signerId, signerDid: grant.signerDid,
          signerPub: grant.signerPub, actingFor: live.actingFor || null,
          initiation: live.initiation || null,
          authorFid: live.actingFor && live.actingFor.author
            ? live.actingFor.author.fid : null,
          sponsorFid: live.actingFor && live.actingFor.sponsor
            ? live.actingFor.sponsor.fid : null,
          scopes: live.scopes,
          until: live.until, resource: live.resource,
          anchor: live.anchor || null,
          action: checkedAction });
      } catch (e) {
        rejected.push({ index,
          signerId: grant && grant.signerId || null,
          code: e && e.code || "bad_grant",
          message: String(e && e.message || e) });
      }
    }
    const distinctFids = [...new Set(accepted
      .map(x => x.fid).filter(Boolean))];
    const distinctSigners = [...new Set(accepted
      .map(x => x.signerDid))];
    const distinctAuthorFids = [...new Set(accepted
      .map(x => x.authorFid).filter(Boolean))];
    const distinctSponsorFids = [...new Set(accepted
      .map(x => x.sponsorFid).filter(Boolean))];
    const minDistinctFids = opts.minDistinctFids == null
      ? 1 : opts.minDistinctFids;
    const minSigners = opts.minSigners == null
      ? 1 : opts.minSigners;
    return { ok: distinctFids.length >= minDistinctFids &&
        distinctSigners.length >= minSigners,
      can, resource: opts.resource || null,
      digest: opts.digest || null,
      accepted, rejected, distinctFids, distinctSigners,
      distinctAuthorFids, distinctSponsorFids,
      counts: { accepted: accepted.length,
        rejected: rejected.length,
        distinctFids: distinctFids.length,
        distinctSigners: distinctSigners.length,
        distinctAuthorFids: distinctAuthorFids.length,
        distinctSponsorFids: distinctSponsorFids.length },
      quorum: { minDistinctFids, minSigners } };
  }
  // Open a sealed delegate/setup-delegate result with the
  // recipient private key the app generated for the request.
  // privateKey: ECDH P-256 CryptoKey (deriveBits) or PKCS8 bytes.
  async function openDelegateResult(result, { privateKey,
      requestId }) {
    if (!result || !result.publicKey || !result.ciphertext ||
        !requestId)
      fail("bad_grant", "sealed result + requestId required");
    const peer = await subtle.importKey("raw",
      unb64u(result.publicKey),
      { name: "ECDH", namedCurve: "P-256" }, false, []);
    const priv = privateKey instanceof Uint8Array
      ? await subtle.importKey("pkcs8", privateKey,
          { name: "ECDH", namedCurve: "P-256" }, false,
          ["deriveBits"])
      : privateKey;
    const shared = await subtle.deriveBits(
      { name: "ECDH", public: peer }, priv, 256);
    const hkdf = await subtle.importKey("raw", shared, "HKDF",
      false, ["deriveKey"]);
    const key = await subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256",
        salt: enc.encode(requestId),
        info: enc.encode("hyperpass-release-app-key-v1") },
      hkdf, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
    const sealed = unb64u(result.ciphertext);
    let plain;
    try {
      plain = await subtle.decrypt(
        { name: "AES-GCM", iv: sealed.slice(0, 12),
          additionalData: enc.encode(requestId) },
        key, sealed.slice(12));
    } catch (e) { fail("bad_proof", "sealed result does not open"); }
    let grant;
    try { grant = JSON.parse(dec.decode(plain)); }
    catch (e) { fail("bad_grant", "delegate payload is not JSON"); }
    if (!grant || grant.kind !== "hyperpass-delegate-grant")
      fail("bad_grant", "sealed payload is not a delegate grant");
    return grant;
  }

  return { ConsentError, jcs, b64u, unb64u,
    MAX_DELEGATE_SECONDS, DEFAULT_DELEGATE_SECONDS,
    assertDelegateUntil, queueRevokeDelegation,
    delegateActionKey, createDelegateReplayGuard,
    didKeyFromEd25519, ed25519FromDidKey,
    caipAccount, hypersnapAccount, resourceUri,
    issueUcan, verifyUcan,
    appendReceipt, verifyReceipts,
    createDelegation, createAnchorDelegation, noteAnchorRecord,
    pubFromAnchorName, revokeDelegation, renewDelegation,
    verifyDelegation,
    siweMessage, parseSiweMessage, eip712ConsentReceipt,
    eip712ConsentGrant, recordExternalGrant, CONSENT_DOMAIN,
    eip712DelegatedKeyAttestation, buildDelegatedKeyProof,
    verifyDelegatedKeyProof, recordDelegatedKeyProof,
    normalizeActingFor, resolveActingFor, normalizeInitiation,
    exactGrantTerms, createAgentInvite, verifyAgentInvite,
    claimAgentInvite, createAgentRequest, verifyExactRequest,
    buildDelegateGrant, verifyDelegateGrant,
    signDelegateAction, verifyDelegateAction, openDelegateResult,
    publicDelegateGrant, buildContributorSource,
    delegateGrantStatus, verifyAnchorDelegate,
    verifyContributorSources,
    wcPairingUri, parseWcPairingUri };
});
