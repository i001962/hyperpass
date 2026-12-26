// App-key envelope write authorization.
//
// Native contract: the app never decrypts the account bundle and
// never holds custody. It unlocks only the app-key envelope with
// passkey PRF and authorizes writes with a scoped Ed25519 device
// signer (CryptoKit Curve25519.Signing) whose public key custody
// authorized once via Hypersnap KEY_ADD (pairing approval in
// Hyperpass web). The relay therefore anchors an Ed25519 write
// signature to one of:
//   1. the signerPub already stored with the envelope (rotation
//      signed by the previous signer), or
//   2. a live Hypersnap signer for rec.fid holding every device
//      scope, unexpired, with rec.custody resolving to rec.fid, or
//   3. a custody signature (browser Hyperpass only; native apps
//      must not use this path).
// A self-asserted rec.signerPub on a first write proves nothing
// and is rejected. The statement binds credential ID + SHA-256 of
// the exact record; monotonic updatedAt (enforced in the store)
// makes a captured write replay only itself, never a rollback.
export const DEVICE_SCOPES = [1, 2, 3, 4, 5, 6, 11];
export const FORBIDDEN_RELAY_ITEMS = [
  ["hyperpass", "custody-seed"],
  ["hyperpass", "encrypted-backup-record"],
];

export function appKeyRecordError(rec, cid) {
  if (!rec || rec.credentialId !== cid ||
      !/^0x[0-9a-fA-F]{40}$/.test(String(rec.custody || "")) ||
      !/^\d{1,19}$/.test(String(rec.fid || "")) ||
      !Number.isFinite(Number(rec.updatedAt)) ||
      Number(rec.updatedAt) <= 0 ||
      (rec.signerPub != null &&
        !/^[0-9a-fA-F]{64}$/.test(String(rec.signerPub))) ||
      !rec.envelope || rec.envelope.pako !== 1 ||
      !Array.isArray(rec.envelope.items) ||
      !Array.isArray(rec.envelope.unlock))
    return "app-key bundle write not authorized";
  const owner = rec.envelope.owner || {};
  if (owner.type !== "hypersnap-fid" ||
      String(owner.fid) !== String(rec.fid) ||
      String(owner.custody || "").toLowerCase() !==
        String(rec.custody).toLowerCase())
    return "app-key bundle owner mismatch";
  // Envelope-only native unlock requires a passkey-PRF unlock entry
  // bound to this credential; without it the native app would need
  // the account bundle, which the contract forbids.
  if (!rec.envelope.unlock.some(u => u && u.kind === "passkey-prf" &&
      u.credential_id === cid))
    return "app-key bundle has no passkey unlock for this credential";
  // Custody material must never ride the relay envelope: whoever
  // unlocks the envelope can decrypt every item in it, so a sealed
  // custody item would hand custody to any native app process.
  for (const item of rec.envelope.items) {
    if (!item || typeof item.app !== "string" ||
        typeof item.type !== "string")
      return "app-key bundle write not authorized";
    if (!item.tombstone && FORBIDDEN_RELAY_ITEMS.some(
      ([app, type]) => item.app === app && item.type === type))
      return "custody items must not be synced to the app-key relay";
  }
  return null;
}

// deps: { verifyEd25519(pubHex, statement, sigHex),
//         custodySigOk(custody, statement, sigHex),
//         signers(fid) -> [{key, scopes, expiresAt}],
//         fidForCustody(custody) -> fid string|null,
//         now() -> ms }
export async function authorizeAppKeyWrite(
    { rec, old, statement, sig, custodySig }, deps) {
  if (old) {
    if (String(old.custody).toLowerCase() !==
        String(rec.custody).toLowerCase() ||
        String(old.fid) !== String(rec.fid))
      return false;
    if (old.signerPub && sig &&
        await deps.verifyEd25519(old.signerPub, statement, sig))
      return true;
  }
  if (sig) {
    try {
      const fid = await deps.fidForCustody(rec.custody);
      if (fid && String(fid) === String(rec.fid)) {
        const nowSec = Math.floor(deps.now() / 1000);
        for (const signer of await deps.signers(rec.fid)) {
          if (DEVICE_SCOPES.every(s => (signer.scopes || []).includes(s)) &&
              (!signer.expiresAt || signer.expiresAt > nowSec) &&
              await deps.verifyEd25519(signer.key, statement, sig))
            return true;
        }
      }
    } catch { /* node read failed: fall through to custody path */ }
  }
  if (custodySig)
    return deps.custodySigOk(rec.custody, statement, custodySig);
  return false;
}
