// Account backups only. No DOM, storage, network or SDK dependencies.
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else root.AccountBackup = factory();
})(typeof self === "undefined" ? globalThis : self, function () {
  "use strict";
  const maxBytes = 2 * 1024 * 1024;
  async function parse(A, text, requireExport = false) {
    if (typeof text !== "string" || text.length > maxBytes || A.enc.encode(text).length > maxBytes)
      throw new Error("Encrypted backup file is too large.");
    let parsed;
    try { parsed = JSON.parse(text); }
    catch { throw new Error("Choose the original encrypted backup JSON file."); }
    if (parsed?.pako === 1) throw new Error("This is an app-key bundle. Choose your account backup instead.");
    let rec = parsed;
    if (parsed?.type === "hyperpass-encrypted-backup") {
      if (parsed.version !== 1 || !parsed.record || !parsed.checksum)
        throw new Error("Unsupported or incomplete encrypted backup. Try a different copy.");
      const checksum = A.hex(new Uint8Array(await crypto.subtle.digest(
        "SHA-256", A.enc.encode(JSON.stringify(parsed.record)))));
      if (checksum !== parsed.checksum)
        throw new Error("Encrypted backup file checksum does not match. Try another copy.");
      rec = parsed.record;
    } else if (requireExport) {
      throw new Error("Choose the encrypted account file from Save your backup.");
    }
    if (!rec || typeof rec.custody !== "string" || !rec.signerPub ||
        !(rec.recoverySealed || rec.passphraseSealed || rec.prfSealed))
      throw new Error("Not an encrypted backup file.");
    return rec;
  }

  // Never trust the file to choose expensive KDF parameters. This check
  // rehearses the current account's own export without importing it.
  async function rehearse(A, text, active, secret, opens) {
    if (!active?.custody) throw new Error("Unlock this account on your own device first.");
    const file = await parse(A, text, true);
    if (active.custody !== file.custody ||
        (active.fid && file.fid && String(active.fid) !== String(file.fid)))
      throw new Error("This file is for a different account. Nothing changed.");
    if ((active.recoveryGen || 1) !== (file.recoveryGen || 1) ||
        ["salt", "recoverySealed", "passphraseSealed", "passphraseKdf"].some(
          name => JSON.stringify(active[name]) !== JSON.stringify(file[name])))
      throw new Error("This copy has different recovery settings. Save a fresh backup and check it.");
    if (!file.recoverySealed && !file.passphraseSealed)
      throw new Error("Add a backup password and save a new copy before checking.");
    if (!secret || !await opens(file, secret))
      throw new Error("That did not open this copy. Check your code or backup password and try again.");
    return true;
  }
  return { parse, rehearse, maxBytes };
});
