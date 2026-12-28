import { test } from "node:test";
import assert from "node:assert/strict";
import { createRelayInvite, claimRelayInvite, inviteSummary,
  invitePrompt } from "../src/agent-invite-relay.js";
import { validateHandoffRequest, verifyHandoffInitiation }
  from "../src/app-key-handoff.js";

const pub65 = Buffer.concat([Buffer.from([4]),
  Buffer.alloc(64, 9)]).toString("base64url");
const targetPub = Buffer.alloc(32, 7).toString("base64url");
const now = Date.now();
const body = {
  terms: { kind: "setup", mode: "anchor",
    app: "example-app", item: "main-key", label: "Main key",
    purpose: "Publish as agent", sourceLabel: "sandbox",
    scopes: ["publish"],
    until: Math.floor(now / 1000) + 7 * 86400,
    actingFor: { mode: "agent",
      author: { fid: "4294967310", name: "Agent" },
      sponsor: { fid: "4163", name: "Human" },
      operator: { label: "sandbox" } } },
  context: { destination: { label: "Example destination",
    id: "dest-1" }, detail: "Agent posts go here." },
};

test("invite relay defaults summary prompt and claim exact", async () => {
  const made = await createRelayInvite(body, now);
  assert.equal(made.error, undefined);
  assert.equal(made.invite.terms.context.destination.label,
    "Example destination");
  const summary = inviteSummary(made.invite, made.context);
  assert.equal(summary.author.name, "Agent");
  assert.equal(summary.sponsor.fid, "4163");
  const prompt = invitePrompt({
    claimUrl: "https://example.test/auth#agent-invite=x.y",
    code: "x.y", summary, expires: made.expires });
  assert.match(prompt, /publish as Agent/);
  assert.match(prompt, /choose and authenticate the sponsor/);
  assert.match(prompt, /requested sponsor context: Human, not proof/);
  assert.doesNotMatch(prompt, /authorized by Human/);
  assert.match(prompt, /destination keys only/);
  assert.doesNotMatch(prompt, /\{.*terms/);

  const rec = { status: "waiting", invite: made.invite,
    context: made.context, expires: made.expires };
  const claimed = await claimRelayInvite(rec, {
    claim: "secret", requestId: "req-12345678",
    publicKey: pub65, targetPub, sequence: 3 }, now);
  assert.equal(claimed.error, undefined);
  assert.equal(claimed.request.initiation.initiatedBy, "human");
  assert.equal(claimed.request.context.destination.id, "dest-1");
  const { req, error } = validateHandoffRequest(
    claimed.request, now);
  assert.equal(error, undefined);
  assert.equal(req.context.destination.label,
    "Example destination");
  assert.equal((await verifyHandoffInitiation(req, now)).error,
    undefined);
});

test("claim cannot alter terms or context", async () => {
  const made = await createRelayInvite(body, now);
  const rec = { status: "waiting", invite: made.invite,
    context: made.context, expires: made.expires };
  const altered = await claimRelayInvite(rec, {
    claim: "secret", requestId: "req-12345678",
    publicKey: pub65, targetPub, sequence: 3,
    scopes: ["publish", "admin"] }, now);
  assert.match(altered.error, /destination keys only/);
  const claimed = await claimRelayInvite(rec, {
    claim: "secret", requestId: "req-12345678",
    publicKey: pub65, targetPub, sequence: 3 }, now);
  const tampered = { ...claimed.request,
    context: { destination: { label: "Other", id: "dest-2" } } };
  const { req } = validateHandoffRequest(tampered, now);
  assert.match((await verifyHandoffInitiation(req, now)).error,
    /changed/);
});

test("sponsor optional context and bounded context", async () => {
  const noSponsor = structuredClone(body);
  delete noSponsor.terms.actingFor.sponsor;
  const made = await createRelayInvite(noSponsor, now);
  assert.equal(made.error, undefined);
  assert.equal(inviteSummary(made.invite).sponsor, null);
  assert.doesNotMatch(invitePrompt({
    claimUrl: "https://example.test/auth#agent-invite=x.y",
    code: "x.y", summary: inviteSummary(made.invite),
    expires: made.expires }), /authorized by/);
  assert.match((await createRelayInvite(
    { ...body, context: { destination: "x" } }, now)).error,
    /context/);
});
