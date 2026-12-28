#!/usr/bin/env node
// Generic human-agent initiation CLI. No app vocabulary: the
// caller supplies app/item/scopes/roles and destination keys.
// Human path: create invite -> agent claim -> human approves the
// exact request in Hyperpass. Agent path: request -> same exact
// request shape, initiatedBy:"agent".
import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";

const Consent = createRequire(import.meta.url)("../consent.js");

function usage() {
  console.error(`Usage:
  node scripts/agent-invite.mjs create \\
    --kind setup --mode anchor --app example-app --item main-key \\
    --label "Main key" --purpose "Publish for you" \\
    --source-label Runtime --scope publish --days 7 \\
    --author-fid 4294967310 --author-name Agent \\
    --sponsor-fid 4163 --sponsor-name Human \\
    --operator Runtime > invite.json

  node scripts/agent-invite.mjs claim invite.json \\
    --request-id REQUEST_ID --public-key P256_B64URL \\
    --target-pub ED25519_B64URL --sequence 1 \\
    --expires-minutes 5 > request.json

  node scripts/agent-invite.mjs request \\
    [same term flags as create] \\
    --request-id REQUEST_ID --public-key P256_B64URL \\
    --target-pub ED25519_B64URL --sequence 1 > request.json

  node scripts/agent-invite.mjs verify invite.json
  node scripts/agent-invite.mjs verify request.json`);
  process.exit(2);
}

function parseArgs(argv) {
  const out = { _: [], scope: [] };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (!arg.startsWith("--")) { out._.push(arg); continue; }
    const key = arg.slice(2);
    const value = argv[++i];
    if (value === undefined) usage();
    if (key === "scope") out.scope.push(value);
    else out[key] = value;
  }
  return out;
}

function terms(args) {
  const days = Number(args.days || 7);
  const until = args.until
    ? Number(args.until)
    : Math.floor(Date.now() / 1000) + days * 86400;
  return {
    kind: args.kind || "setup",
    mode: args.mode || "anchor",
    app: args.app,
    item: args.item,
    label: args.label || args.item,
    purpose: args.purpose || "",
    sourceLabel: args["source-label"] || args.operator || "",
    displayName: args["display-name"] || undefined,
    scopes: args.scope.length ? args.scope : ["publish"],
    until,
    actingFor: {
      mode: "agent",
      author: { fid: args["author-fid"] || null,
        name: args["author-name"] || null },
      sponsor: { fid: args["sponsor-fid"] || null,
        name: args["sponsor-name"] || null },
      operator: { label: args.operator || args["source-label"] || "" },
    },
  };
}

function destination(args) {
  const minutes = Number(args["expires-minutes"] || 5);
  return {
    requestId: args["request-id"],
    publicKey: args["public-key"],
    targetPub: args["target-pub"] || undefined,
    targetName: args["target-name"] || undefined,
    sequence: args.sequence ? Number(args.sequence) : undefined,
    expires: args.expires
      ? Number(args.expires)
      : Date.now() + minutes * 60000,
  };
}

async function readJson(path) {
  if (!path) usage();
  return JSON.parse(await readFile(path, "utf8"));
}

const [command, ...rest] = process.argv.slice(2);
const args = parseArgs(rest);
try {
  let out;
  if (command === "create") {
    out = await Consent.createAgentInvite(terms(args),
      { inviteId: args["invite-id"] || undefined });
  } else if (command === "claim") {
    out = await Consent.claimAgentInvite(
      await readJson(args._[0]), destination(args));
  } else if (command === "request") {
    out = await Consent.createAgentRequest(
      { ...terms(args), ...destination(args) });
  } else if (command === "verify") {
    const value = await readJson(args._[0]);
    if (value && value.type === "hyperpass-agent-invite") {
      const invite = await Consent.verifyAgentInvite(value);
      out = { ok: true, type: invite.type,
        inviteId: invite.inviteId, digest: invite.digest,
        terms: invite.terms };
    } else {
      const initiation = await Consent.verifyExactRequest(value);
      if (!initiation) throw new Error("request has no initiation");
      out = { ok: true, initiation,
        destination: { app: value.app, item: value.item,
          requestId: value.requestId,
          publicKey: value.publicKey,
          targetPub: value.targetPub || null,
          targetName: value.targetName || null,
          sequence: value.sequence || null },
        scopes: value.scopes, until: value.until,
        expires: value.expires, actingFor: value.actingFor };
    }
  } else usage();
  console.log(JSON.stringify(out, null, 2));
} catch (e) {
  console.error("agent-invite: " + (e.message || e));
  process.exit(1);
}
