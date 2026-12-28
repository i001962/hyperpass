// Server entry point. Import neither the browser SDK nor the hosted relay.
import Consent from "../consent.js";

export class AuthorizationError extends Error {
  constructor(code) {
    super(code);
    this.name = "AuthorizationError";
    this.code = code;
  }
}
function reject(code) { throw new AuthorizationError(code); }
const valid = value => typeof value === "string" && value.trim() !== "";

// resolve() is local policy, not a grant sent by the requesting client.
// consume() must atomically check the same policy revision and claim the
// replay key in shared, durable storage before returning "accepted".
export function createVerifier({ resolve, consume }) {
  if (typeof resolve !== "function" || typeof consume !== "function")
    throw new TypeError("A trusted resolver and atomic consumer are required");
  return async function authorize({ signerId, action, expected }) {
    const { app, item, fid, can, digest } = expected || {};
    if (![app, item, can, digest, signerId].every(valid) ||
        !/^[1-9][0-9]*$/.test(String(fid)) || can === "*" ||
        (typeof fid !== "string" && !Number.isSafeInteger(fid)))
      reject("invalid_policy");
    let signed;
    try { signed = structuredClone(action); }
    catch { reject("invalid_action"); }
    const resource = Consent.resourceUri({ app, item, fid });
    let current;
    try {
      current = structuredClone(await resolve({ app, item, fid: String(fid), signerId }));
    } catch { reject("unavailable"); }
    if (!current) reject("unavailable");
    if (current.state === "revoked") reject("revoked");
    if (current.state !== "active" || !valid(current.revision)) reject("unavailable");
    const grant = current.grant;
    if (!grant || typeof grant !== "object" || grant.signerId !== signerId || "seed" in grant ||
        grant.anchor || grant.proof?.typedData) reject("unsupported_grant");
    const opts = { app, item, fid, can, resource, digest };
    try {
      const { action: checked } = await Consent.verifyDelegateAction(grant, signed, opts);
      const live = await Consent.verifyDelegateGrant(grant, opts);
      const replayKey = Consent.delegateActionKey(checked);
      const receipt = Object.freeze({ app, item, fid: String(fid), signerId,
        signerDid: live.signerDid, can, digest, resource, until: live.until,
        actionAt: checked.at, revision: current.revision, replayKey });
      let decision;
      try { decision = await consume(receipt); }
      catch { reject("unavailable"); }
      if (decision === "replay") reject("replay");
      if (decision === "revoked") reject("revoked");
      if (decision !== "accepted") reject("unavailable");
      return receipt;
    } catch (error) {
      if (error instanceof AuthorizationError) throw error;
      if (error?.code === "expired" || error?.code === "revoked") reject(error.code);
      reject("invalid_action");
    }
  };
}
