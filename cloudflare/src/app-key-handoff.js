// Generic app-key handoff for native apps: release, setup,
// delegate, anchor.
//
// The app generates an ephemeral P-256 recipient keypair and a
// requestId, registers {kind, app, item, label, purpose,
// requestId, publicKey, expires, mode?, scopes?, until?,
// displayName?} here, and opens the returned approveUrl in the
// system browser. Hyperpass web (trusted origin, passkey there)
// runs the same sheet as the web SDK: account first (create a
// Hypersnap ID profile-first, or unlock an existing one), then
// the app item (create+seal opaque bytes when none exists), then
// explicit approve. Release/setup-release seals the item bytes
// to the recipient key; delegate/setup-delegate seals a fresh
// scoped signer + capability instead, never the full item.
// Only ciphertext plus result metadata (FID, profile, item and
// setup flags, consent proof ids) is posted back. The app polls
// with a receipt secret and decrypts locally; the terminal
// result is single-read, then the relay record is deleted. No
// custody, no passkey, no TeamID/AASA in the app; the relay
// sees ciphertext and metadata (app/item/purpose/expiry/timing,
// result FID/profile/flags) only.
//
// Seal stays SDK-overlay only: a seal request, or a setup
// payload, would carry the app's item bytes through the relay
// in plaintext, so both are refused here. Setup without a
// payload creates random opaque item bytes inside Hyperpass.
// The hyperpass namespace is forbidden: custody/backup items
// can never be released through a handoff.
import "../../consent.js";
const Consent = globalThis.Consent;

export const HANDOFF_MAX_MS = 10 * 60 * 1000;
// Setup can include creating an ID, profile, and backup in the
// sheet, so its pairing window is longer. Release/delegate are
// one approve tap and stay at 10 minutes.
export const HANDOFF_SETUP_MAX_MS = 30 * 60 * 1000;

const clean = (v, max) => String(v || "")
  .replace(/[<>\"']/g, "").trim().slice(0, max);

function b64uBytes(v) {
  try {
    const s = String(v || "").replace(/-/g, "+").replace(/_/g, "/");
    return Uint8Array.from(atob(s + "=".repeat((4 - s.length % 4) % 4)),
      c => c.charCodeAt(0));
  } catch { return null; }
}


function normalizeActingFor(value, resolved = false) {
  if (value === undefined || value === null) return null;
  if (typeof value !== "object" || Array.isArray(value)) return false;
  const mode = value.mode === undefined ? "self" : value.mode;
  if (!["self", "agent"].includes(mode)) return false;
  const party = v => {
    if (v === undefined || v === null) return null;
    if (typeof v !== "object" || Array.isArray(v)) return false;
    const fid = v.fid === undefined || v.fid === null || v.fid === ""
      ? null : String(v.fid);
    if (fid && !/^\d{1,19}$/.test(fid)) return false;
    const name = clean(v.name || v.displayName, 80) || null;
    if (resolved && typeof v.verified !== "boolean") return false;
    return fid || name ? { fid, name,
      ...(resolved ? { verified: v.verified } : {}) } : null;
  };
  const author = party(value.author), sponsor = party(value.sponsor);
  const requestedSponsor = resolved
    ? party(value.requestedSponsor) : null;
  if (author === false || sponsor === false ||
      requestedSponsor === false) return false;
  if (resolved && value.sponsorChanged !== undefined &&
      typeof value.sponsorChanged !== "boolean") return false;
  if (mode === "agent" && !author) return false;
  if (resolved && (!author || !sponsor)) return false;
  const operatorLabel = clean(value.operator &&
    (value.operator.label || value.operator.name), 80) || null;
  const operatorApp = resolved
    ? clean(value.operator && value.operator.app, 64) || null : null;
  return { mode, author, sponsor,
    ...(resolved && requestedSponsor ? { requestedSponsor } : {}),
    ...(resolved && value.sponsorChanged === true
      ? { sponsorChanged: true } : {}),
    operator: operatorLabel || operatorApp
      ? { label: operatorLabel, ...(resolved
          ? { app: operatorApp } : {}) } : null };
}
export function normalizeInviteContext(value) {
  if (value === undefined || value === null) return null;
  if (typeof value !== "object" || Array.isArray(value) ||
      (value.destination != null &&
        (typeof value.destination !== "object" ||
         Array.isArray(value.destination)))) return false;
  const out = {
    label: clean(value.label || value.title, 128) || null,
    detail: clean(value.detail || value.summary, 280) || null,
    destination: value.destination ? {
      label: clean(value.destination.label ||
        value.destination.name, 128) || null,
      id: clean(value.destination.id, 128) || null,
    } : null,
  };
  if (out.destination && !out.destination.label &&
      !out.destination.id) out.destination = null;
  return out.label || out.detail || out.destination ? out : null;
}
function actingForMatchesRequest(metaRoles, reqRoles) {
  if (!reqRoles) return true;
  if (!metaRoles || metaRoles.mode !== reqRoles.mode) return false;
  const partyMatches = (want, got) => {
    if (!want) return true;
    if (!got) return false;
    if (want.fid && got.fid !== want.fid) return false;
    // A verified account may fill in its profile name; an
    // unverified claimed name must come back unchanged.
    return !want.name || got.name === want.name || got.verified;
  };
  if (!partyMatches(reqRoles.author, metaRoles.author))
    return false;
  // The user chooses the sponsor by authenticating. A changed
  // sponsor is valid only when the originally requested sponsor
  // is preserved exactly as provenance and the actual sponsor
  // is the verified authenticated account. Author never moves.
  const sponsorMatches = partyMatches(reqRoles.sponsor,
    metaRoles.sponsor);
  if (!sponsorMatches) {
    if (metaRoles.mode !== "agent" ||
        metaRoles.sponsorChanged !== true ||
        !metaRoles.sponsor || !metaRoles.sponsor.verified ||
        !metaRoles.sponsor.fid ||
        (metaRoles.author &&
          metaRoles.author.fid === metaRoles.sponsor.fid) ||
        !partyMatches(reqRoles.sponsor,
          metaRoles.requestedSponsor) ||
        !metaRoles.requestedSponsor ||
        metaRoles.requestedSponsor.verified)
      return false;
  } else if (metaRoles.sponsorChanged ||
      metaRoles.requestedSponsor) {
    return false;
  }
  const wantOp = reqRoles.operator && reqRoles.operator.label;
  const gotOp = metaRoles.operator && metaRoles.operator.label;
  return !wantOp || gotOp === wantOp;
}

function normalizeInitiation(value) {
  if (value === undefined || value === null) return null;
  try { return Consent.normalizeInitiation(value); }
  catch { return false; }
}
export async function verifyHandoffInitiation(req, now = Date.now()) {
  if (!req || !req.initiation) return { req };
  try {
    await Consent.verifyExactRequest(req,
      { now: Math.floor(now / 1000) });
    return { req };
  } catch (e) {
    return { error: "exact request was changed" };
  }
}

export function validateHandoffRequest(body, now = Date.now()) {
  if (!body || !["release", "setup", "delegate", "anchor",
        "anchor-renew"]
        .includes(body.kind))
    return { error: "only release, setup, delegate, anchor, and " +
      "anchor-renew " +
      "handoffs are supported" };
  if (body.payload !== undefined)
    return { error: "payload must not transit the relay; setup " +
      "creates the item in Hyperpass" };
  if (typeof body.app !== "string" ||
      !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(body.app) ||
      body.app.toLowerCase() === "hyperpass" ||
      typeof body.item !== "string" ||
      !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(body.item) ||
      typeof body.requestId !== "string" ||
      !/^[A-Za-z0-9_-]{8,128}$/.test(body.requestId))
    return { error: "bad app, item, or requestId" };
  const pub = b64uBytes(body.publicKey);
  if (!pub || pub.length !== 65 || pub[0] !== 0x04)
    return { error: "bad recipient key" };
  let expires = Number(body.expires);
  if (!Number.isFinite(expires) || expires <= 0)
    return { error: "bad expiry" };
  if (expires < 1e12) expires *= 1000;
  if (expires <= now) return { error: "request already expired" };
  const expiryCap = now + (body.kind === "setup"
    ? HANDOFF_SETUP_MAX_MS : HANDOFF_MAX_MS);
  if (body.initiation && expires > expiryCap)
    return { error: "exact request expiry out of range" };
  expires = Math.min(expires, expiryCap);
  const req = { kind: body.kind, app: body.app, item: body.item,
    label: clean(body.label, 128) || body.item,
    sourceLabel: clean(body.sourceLabel, 80),
    purpose: clean(body.purpose, 200),
    displayName: clean(body.displayName, 32),
    requestId: body.requestId,
    publicKey: String(body.publicKey), expires };
  const actingFor = normalizeActingFor(body.actingFor);
  if (actingFor === false) return { error: "bad actingFor" };
  if (actingFor) req.actingFor = actingFor;
  const initiation = normalizeInitiation(body.initiation);
  if (initiation === false) return { error: "bad initiation" };
  if (initiation) req.initiation = initiation;
  const context = normalizeInviteContext(body.context);
  if (context === false) return { error: "bad context" };
  if (context) req.context = context;
  if (body.kind === "setup") {
    req.mode = body.mode === undefined ? "release" : body.mode;
    if (!["release", "delegate", "anchor", "anchor-renew"].includes(req.mode))
      return { error: "bad setup mode" };
  }
  if (body.kind === "delegate" || (body.kind === "anchor" || body.kind === "anchor-renew") ||
      (body.kind === "setup" &&
        (req.mode === "delegate" || (req.mode === "anchor" || req.mode === "anchor-renew")))) {
    if (!Array.isArray(body.scopes) || !body.scopes.length ||
        body.scopes.length > 16 ||
        body.scopes.some(x => typeof x !== "string" || !x ||
          x.length > 64 || /[<>"']/.test(x)))
      return { error: "delegation needs scopes" };
    let until = Number(body.until);
    if (!Number.isFinite(until) || until <= 0)
      return { error: "delegation needs an expiry" };
    if (until < 1e12) until *= 1000;
    if (until <= now || until > now + 30 * 86400000)
      return { error: "delegation expiry out of range" };
    req.scopes = body.scopes.slice();
    req.until = Math.floor(until / 1000);
  }
  if ((body.kind === "anchor" || body.kind === "anchor-renew") ||
      (body.kind === "setup" && (req.mode === "anchor" || req.mode === "anchor-renew"))) {
    // Caller-held delegate key: public half and/or its name,
    // plus the next anchor sequence. No delegate seed ever
    // transits the relay.
    if (body.targetPub !== undefined) {
      const t = b64uBytes(body.targetPub);
      if (!t || t.length !== 32)
        return { error: "bad delegate key" };
      req.targetPub = String(body.targetPub);
    }
    if (body.targetName !== undefined) {
      if (typeof body.targetName !== "string" ||
          !/^k51[0-9a-z]{20,100}$/.test(body.targetName))
        return { error: "bad delegate name" };
      req.targetName = body.targetName;
    }
    if (!req.targetPub && !req.targetName)
      return { error: "anchor needs a delegate key or name" };
    const sequence = Number(body.sequence);
    if (!Number.isSafeInteger(sequence) || sequence < 1)
      return { error: "anchor needs a sequence" };
    req.sequence = sequence;
  }
  const scoped = body.kind === "delegate" || body.kind === "anchor" ||
    body.kind === "anchor-renew" || (body.kind === "setup" &&
      ["delegate", "anchor", "anchor-renew"].includes(req.mode));
  if (req.actingFor && !scoped)
    return { error: "actingFor needs a scoped request" };
  if (req.initiation && (!scoped || !req.actingFor ||
      req.actingFor.mode !== "agent"))
    return { error: "initiation needs an agent scoped request" };
  return { req };
}

// Result metadata contract (docs/ftue-pairing-states.md): the
// sealed body stays opaque; meta names FID/profile/app/item,
// setup flags, and consent proof ids so the requesting app can
// finish its own setup. The relay validates and bounds meta and
// binds it to the registered request (app/item, setup mode,
// delegate scopes subset + expiry no later than requested);
// unknown fields are dropped. Meta is
// routing data, not authorization.
function validateMeta(meta, rec, statusResult = false) {
  if (meta === undefined || meta === null) {
    // Setup/delegate results must carry meta: the app cannot
    // finish setup, or know its scopes, without it.
    return rec && rec.kind !== "release"
      ? { error: "result meta required" } : { meta: null };
  }
  if (typeof meta !== "object" || Array.isArray(meta) || meta.v !== 1)
    return { error: "bad result meta" };
  if (meta.fid !== null && meta.fid !== undefined &&
      !/^\d{1,19}$/.test(String(meta.fid)))
    return { error: "bad result meta fid" };
  if (rec && (meta.app !== rec.app || meta.item !== rec.item))
    return { error: "result meta does not match request" };
  let profile = null;
  if (meta.profile !== null && meta.profile !== undefined) {
    if (typeof meta.profile !== "object" ||
        Array.isArray(meta.profile))
      return { error: "bad result meta profile" };
    const url = clean(meta.profile.url, 512) || null;
    if (url && !/^https:\/\//.test(url))
      return { error: "bad result meta profile url" };
    const pfp = clean(meta.profile.pfp, 512) || null;
    if (pfp && !/^https:\/\//.test(pfp))
      return { error: "bad result meta profile pfp" };
    const display = clean(meta.profile.display ||
      meta.profile.displayName || meta.profile.name, 128) || null;
    profile = { display, displayName: display, name: display,
      pfp, url };
  }
  // displayName and name are the same value under both spellings
  // apps read; derive each from whichever arrived so a result
  // never loses the name in relay validation.
  const displayName = (profile && profile.displayName) ||
    clean(meta.displayName || meta.name, 128) || null;
  if (!profile && displayName)
    profile = { display: displayName, displayName,
      name: displayName, pfp: null, url: null };
  const out = { v: 1,
    fid: meta.fid == null ? null : String(meta.fid),
    displayName, name: displayName,
    profile,
    app: clean(meta.app, 64), item: clean(meta.item, 64),
    label: clean(meta.label, 128),
    sourceLabel: clean(meta.sourceLabel, 80) || null };
  if (!statusResult && rec && rec.sourceLabel &&
      out.sourceLabel !== rec.sourceLabel)
    return { error: "result meta sourceLabel mismatch" };
  if (meta.actingFor !== undefined && meta.actingFor !== null) {
    const roles = normalizeActingFor(meta.actingFor, true);
    if (roles === false) return { error: "bad result meta actingFor" };
    if (rec && !actingForMatchesRequest(roles, rec.actingFor))
      return { error: "result meta actingFor mismatch" };
    out.actingFor = roles;
  } else if (rec && rec.actingFor) {
    return { error: "result meta actingFor required" };
  }
  if (meta.initiation !== undefined && meta.initiation !== null) {
    const initiation = normalizeInitiation(meta.initiation);
    if (initiation === false)
      return { error: "bad result meta initiation" };
    if (rec && JSON.stringify(initiation) !==
        JSON.stringify(rec.initiation || null))
      return { error: "result meta initiation mismatch" };
    out.initiation = initiation;
  } else if (rec && rec.initiation) {
    return { error: "result meta initiation required" };
  }
  if (meta.context !== undefined && meta.context !== null) {
    const context = normalizeInviteContext(meta.context);
    if (context === false ||
        (rec && JSON.stringify(context) !==
          JSON.stringify(rec.context || null)))
      return { error: "result meta context mismatch" };
    out.context = context;
  } else if (rec && rec.context) {
    return { error: "result meta context required" };
  }
  if (rec && rec.kind === "setup") {
    const s = meta.setup;
    if (!s || typeof s !== "object" ||
        s.mode !== (rec.mode || "release") ||
        typeof s.createdAccount !== "boolean" ||
        typeof s.createdItem !== "boolean" ||
        typeof s.existingItem !== "boolean")
      return { error: "bad result meta setup flags" };
    out.setup = { mode: s.mode,
      createdAccount: s.createdAccount,
      createdItem: s.createdItem, existingItem: s.existingItem };
  }
  const idOk = (v, prefix) => typeof v === "string" &&
    new RegExp("^" + prefix + "_[A-Za-z0-9_-]{8,64}$").test(v);
  if (meta.itemId !== undefined) {
    if (!idOk(meta.itemId, "itm"))
      return { error: "bad result meta itemId" };
    out.itemId = meta.itemId;
  }
  const delegate = rec && (rec.kind === "delegate" ||
    (rec.kind === "anchor" || rec.kind === "anchor-renew") ||
    (rec.kind === "setup" &&
      (rec.mode === "delegate" || (rec.mode === "anchor" || rec.mode === "anchor-renew"))));
  if (delegate) {
    // The user may grant less than the app asked for: scopes a
    // non-empty subset of the request, expiry no later than
    // requested. Granting more than asked is refused.
    const scopesOk = Array.isArray(meta.scopes) &&
      meta.scopes.length > 0 && meta.scopes.length <= 16 &&
      meta.scopes.every(x => typeof x === "string" && x &&
        x.length <= 64 && !/[<>"']/.test(x) &&
        (statusResult || rec.scopes.includes(x))) &&
      new Set(meta.scopes).size === meta.scopes.length;
    const until = Number(meta.until);
    if (!idOk(meta.signerId, "sgn") ||
        typeof meta.signerDid !== "string" ||
        !/^did:key:z[1-9A-HJ-NP-Za-km-z]{20,128}$/
          .test(meta.signerDid) ||
        !scopesOk ||
        !Number.isFinite(until) || until <= 0 ||
        (!statusResult && until > Number(rec.until)))
      return { error: "bad result meta delegation" };
    out.signerId = meta.signerId;
    out.signerDid = meta.signerDid;
    out.scopes = meta.scopes.slice();
    out.until = until;
    // Consumption contract fields: signerPub is the public key
    // whose action signatures the app honors; resource names
    // fid/app/item; grantedBy says which proof root applies.
    if (meta.signerPub !== undefined) {
      const pub = b64uBytes(meta.signerPub);
      if (!pub || pub.length !== 32)
        return { error: "bad result meta signerPub" };
      out.signerPub = meta.signerPub;
    }
    if (meta.resource !== undefined) {
      const want = "hyperpass://fid/" + out.fid + "/app/" +
        encodeURIComponent(rec.app) + "/item/" +
        encodeURIComponent(rec.item);
      if (meta.resource !== want)
        return { error: "bad result meta resource" };
      out.resource = meta.resource;
    }
    if (meta.grantedBy !== undefined) {
      if (!["owner", "external-wallet"].includes(meta.grantedBy))
        return { error: "bad result meta grantedBy" };
      out.grantedBy = meta.grantedBy;
    }
    const anchored = (rec.kind === "anchor" || rec.kind === "anchor-renew") ||
      (rec.kind === "setup" && (rec.mode === "anchor" || rec.mode === "anchor-renew"));
    if (anchored && (!statusResult || meta.anchor)) {
      // Anchor meta is public routing data: main name, delegate
      // name, sequence, validity, and the signed record itself
      // (the app posts it; signature is authorization).
      const a = meta.anchor;
      const nameOk = v => typeof v === "string" &&
        /^k51[0-9a-z]{20,100}$/.test(v);
      if (!a || typeof a !== "object" || !nameOk(a.name) ||
          !nameOk(a.targetName) ||
          a.value !== "/ipns/" + a.targetName ||
          (rec.targetName && a.targetName !== rec.targetName) ||
          !Number.isSafeInteger(a.sequence) || a.sequence < 1 ||
          (!statusResult && a.sequence < rec.sequence) ||
          !Number.isSafeInteger(a.validityUntil) ||
          a.validityUntil <= 0 ||
          (!statusResult &&
            a.validityUntil > Number(rec.until)) ||
          (a.validity !== undefined && a.validity !== null &&
            (typeof a.validity !== "string" ||
             a.validity.length > 40)) ||
          (a.record !== undefined && a.record !== null &&
            (typeof a.record !== "string" ||
             !/^[A-Za-z0-9_-]+$/.test(a.record) ||
             a.record.length > 4096)) ||
          (!statusResult &&
            (typeof a.validity !== "string" ||
             typeof a.record !== "string")))
        return { error: "bad result meta anchor" };
      out.anchor = { name: a.name, targetName: a.targetName,
        value: a.value, sequence: a.sequence,
        validity: a.validity || null,
        validityUntil: a.validityUntil,
        record: a.record || null };
    }
  }
  if (statusResult) {
    if (!["removed", "removal-queued", "renewed"]
        .includes(meta.status))
      return { error: "bad result meta status" };
    const epoch = v => v === null || v === undefined ? null
      : Number.isSafeInteger(Number(v)) && Number(v) > 0
        ? Number(v) : undefined;
    const effectiveUntil = epoch(meta.effectiveUntil);
    const grantUntil = epoch(meta.grantUntil);
    const pointerUntil = epoch(meta.pointerUntil);
    const removedAt = epoch(meta.removedAt);
    const queuedAt = epoch(meta.queuedAt);
    if ([effectiveUntil, grantUntil, pointerUntil, removedAt,
        queuedAt].includes(undefined) ||
        typeof meta.accessBlocked !== "boolean" ||
        (meta.ucan !== undefined &&
          (typeof meta.ucan !== "string" ||
           meta.ucan.length > 8192)))
      return { error: "bad result meta status fields" };
    Object.assign(out, { status: meta.status, effectiveUntil,
      grantUntil, pointerUntil, accessBlocked:
        meta.accessBlocked, removedAt, queuedAt,
      ...(meta.ucan ? { ucan: meta.ucan } : {}) });
  }
  if (meta.proof !== undefined) {
    const p = meta.proof;
    if (!p || typeof p !== "object" || !idOk(p.consentId, "con") ||
        typeof p.receiptHash !== "string" ||
        !/^[A-Za-z0-9_-]{8,128}$/.test(p.receiptHash))
      return { error: "bad result meta proof" };
    out.proof = { consentId: p.consentId,
      receiptHash: p.receiptHash };
  }
  return { meta: out };
}

export function validateHandoffResult(body, rec) {
  if (!body || typeof body !== "object") return { error: "bad result" };
  if (body.error) {
    return ["cancelled", "expired"].includes(body.error)
      ? { status: body.error } : { error: "bad result error" };
  }
  const r = body.result || {};
  if (["removed", "removal-queued", "renewed"]
      .includes(body.status)) {
    // Existing-grant action in the sheet: no sealed grant is
    // released, but the app must hear the action and expiry,
    // never a later Cancel. Only anchor/delegate requests can
    // finish this way, and meta stays bound to the request.
    const scoped = rec && (rec.kind === "delegate" ||
      rec.kind === "anchor" || rec.kind === "anchor-renew" ||
      (rec.kind === "setup" &&
        ["delegate", "anchor", "anchor-renew"]
          .includes(rec.mode)));
    if (!scoped || r.status !== body.status)
      return { error: "bad status result" };
    const { meta, error } = validateMeta(r.meta, rec, true);
    if (error) return { error };
    if (!meta || meta.status !== body.status)
      return { error: "bad status result meta" };
    return { status: body.status,
      result: { status: body.status, meta } };
  }
  const b64u = v => typeof v === "string" &&
    /^[A-Za-z0-9_-]+$/.test(v) && v.length <= 120000;
  if (!b64u(r.publicKey) || !b64u(r.ciphertext))
    return { error: "bad result" };
  const pub = b64uBytes(r.publicKey);
  if (!pub || pub.length !== 65 || pub[0] !== 0x04)
    return { error: "bad result key" };
  const { meta, error } = validateMeta(r.meta, rec);
  if (error) return { error };
  return { status: "done",
    result: { publicKey: r.publicKey, ciphertext: r.ciphertext,
      ...(meta ? { meta } : {}) } };
}
