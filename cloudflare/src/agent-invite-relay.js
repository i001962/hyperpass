// Generic human -> agent invite relay.
//
// The human/app supplies defaults once (author identity,
// operator, scope, expiry, opaque destination context;
// sponsor is optional context, never proof). The
// relay stores the exact invite terms and returns a claim
// link/code/prompt. The agent claims with destination keys
// only; the relay constructs and verifies the exact request
// against the invite digest, then registers the existing
// app-key handoff for human passkey approval. No manual JSON
// moves between human and agent, and no app-specific meaning
// lives here: context is display-only opaque labels.
import "../../consent.js";
const Consent = globalThis.Consent;

export const AGENT_INVITE_MAX_MS = 7 * 86400000;
export const AGENT_INVITE_DEFAULT_MS = 86400000;

const clean = (v, max) => typeof v === "string"
  ? v.replace(/[<>\"']/g, "").trim().slice(0, max) : "";

export function normalizeInviteContext(value) {
  if (value === undefined || value === null) return null;
  if (typeof value !== "object" || Array.isArray(value))
    return false;
  const destination = value.destination;
  if (destination !== undefined && destination !== null &&
      (typeof destination !== "object" ||
       Array.isArray(destination))) return false;
  const out = {
    label: clean(value.label || value.title, 128) || null,
    detail: clean(value.detail || value.summary, 280) || null,
    destination: destination ? {
      label: clean(destination.label || destination.name, 128) ||
        null,
      id: clean(destination.id, 128) || null,
    } : null,
  };
  if (out.destination && !out.destination.label &&
      !out.destination.id) out.destination = null;
  return out.label || out.detail || out.destination ? out : null;
}

export function inviteSummary(invite, context = null) {
  const t = invite.terms, roles = t.actingFor;
  return {
    app: t.app, item: t.item, label: t.label,
    purpose: t.purpose || null,
    sourceLabel: t.sourceLabel || null,
    kind: t.kind, mode: t.mode || null,
    scopes: t.scopes.slice(), until: t.until,
    author: roles.author, sponsor: roles.sponsor,
    operator: roles.operator,
    context: context || t.context || null,
    inviteId: invite.inviteId, inviteDigest: invite.digest,
  };
}

export async function createRelayInvite(body, now = Date.now()) {
  if (!body || typeof body !== "object" || Array.isArray(body))
    return { error: "invite terms required" };
  const context = normalizeInviteContext(body.context);
  if (context === false) return { error: "bad invite context" };
  const input = body.invite && body.invite.terms
    ? body.invite.terms : body.terms || body;
  const termsInput = { ...input,
    ...(context ? { context } : {}) };
  let invite;
  try {
    invite = await Consent.createAgentInvite(termsInput,
      { now: Math.floor(now / 1000),
        inviteId: body.invite && body.invite.inviteId });
    if (body.invite && body.invite.digest &&
        body.invite.digest !== invite.digest)
      return { error: "invite terms were changed" };
  } catch (e) {
    return { error: String(e && e.message || "bad invite terms") };
  }
  let claimWindowMs = Number(body.claimWindowMs ||
    (Number(body.claimWindowHours) > 0
      ? Number(body.claimWindowHours) * 3600000 : 0) ||
    AGENT_INVITE_DEFAULT_MS);
  if (!Number.isFinite(claimWindowMs) || claimWindowMs < 60000)
    return { error: "bad claim window" };
  claimWindowMs = Math.min(claimWindowMs, AGENT_INVITE_MAX_MS);
  const expires = Math.min(now + claimWindowMs,
    invite.terms.until * 1000);
  if (expires <= now + 30000)
    return { error: "invite expiry too soon" };
  return { invite, context: invite.terms.context || context,
    expires };
}

export async function claimRelayInvite(rec, body,
    now = Date.now()) {
  if (!rec) return { error: "invite expired", status: 410 };
  if (rec.status !== "waiting")
    return { error: "invite already " + rec.status, status: 409 };
  if (!body || typeof body !== "object" || Array.isArray(body))
    return { error: "destination keys required" };
  const allowed = new Set(["claim", "requestId", "publicKey",
    "targetPub", "targetName", "sequence"]);
  const extra = Object.keys(body).filter(k => !allowed.has(k));
  if (extra.length)
    return { error: "claim adds destination keys only" };
  const terms = rec.invite.terms;
  const cap = terms.kind === "setup" ? 30 * 60000 : 10 * 60000;
  const expires = Math.min(now + cap - 1000, rec.expires,
    terms.until * 1000);
  if (expires <= now + 30000)
    return { error: "invite expired", status: 410 };
  try {
    const request = await Consent.claimAgentInvite(rec.invite, {
      requestId: body.requestId, publicKey: body.publicKey,
      targetPub: body.targetPub, targetName: body.targetName,
      sequence: body.sequence, expires,
    }, { now: Math.floor(now / 1000) });
    await Consent.verifyExactRequest(request,
      { now: Math.floor(now / 1000) });
    return { request };
  } catch (e) {
    return { error: String(e && e.message ||
      "claim destination invalid") };
  }
}

export function invitePrompt({ claimUrl, code, summary,
    expires }) {
  const author = summary.author.name || "the author";
  const sponsor = summary.sponsor &&
    (summary.sponsor.name || summary.sponsor.fid)
    ? summary.sponsor.name || ("FID " + summary.sponsor.fid)
    : null;
  const operator = summary.operator.label || "the operator";
  const where = summary.context && summary.context.destination &&
    summary.context.destination.label;
  return "Claim this Hyperpass agent invite" +
    (where ? " for " + where : "") + ": " + claimUrl +
    "\nCode: " + code +
    "\nIt asks to publish as " + author + ", operated by " +
    operator + ", until " +
    new Date(summary.until * 1000).toISOString() +
    ". A human will choose and authenticate the sponsor " +
    "account" + (sponsor
      ? " (requested sponsor context: " + sponsor +
        ", not proof)" : "") +
    ". Claim it with your destination keys only; do not change " +
    "the author, operator, scope, expiry, or context. " +
    "Then poll the returned receipt and tell the human to review " +
    "the pending approval. Invite claim expires " +
    new Date(expires).toISOString() + ".";
}
