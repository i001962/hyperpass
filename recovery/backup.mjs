// Portable account backup reader. No storage, relay, app SDK or DOM.
// HSAuth is the same implementation used by the signer.
export const MAX_BYTES = 2 * 1024 * 1024;

export async function inspectBackup(A, text) {
  if (typeof text !== "string" || text.length > MAX_BYTES ||
      A.enc.encode(text).length > MAX_BYTES)
    throw new Error("Choose an account backup smaller than 2 MiB.");
  let file;
  try { file = JSON.parse(text); }
  catch { throw new Error("Unreadable file. Choose the original JSON backup."); }
  if (file?.pako === 1)
    throw new Error("This is an app-key bundle. Choose the account backup instead.");
  if (file?.type !== "hyperpass-encrypted-backup" || file.version !== 1 ||
      !file.record || typeof file.checksum !== "string")
    throw new Error("Choose a version 1 Hyperpass encrypted account backup.");
  const rec = file.record;
  const digest = await crypto.subtle.digest("SHA-256", A.enc.encode(JSON.stringify(rec)));
  if (A.hex(new Uint8Array(digest)) !== file.checksum)
    throw new Error("File contents changed. Try another copy of your backup.");
  if (!/^0x[0-9a-f]{40}$/i.test(rec.custody))
    throw new Error("Missing or invalid account address.");
  if (!rec.recoverySealed && !rec.passphraseSealed)
    throw new Error("This file requires the original passkey service. Use it to add a backup password and export again.");
  return rec;
}

export async function openBackup(A, record, method, secret, use) {
  if (typeof secret !== "string" || !secret.trim())
    throw new Error("Enter the secret you saved separately.");
  const password = method === "password";
  if (!password && method !== "code") throw new Error("Choose an unlock method.");
  const seal = password ? record.passphraseSealed : record.recoverySealed;
  if (!seal) throw new Error("That method is unavailable for this file.");
  const h = record.passphraseKdf || {};
  const rounds = h.iter ?? h.iterations ?? A.LEGACY_PASSPHRASE_ITERATIONS;
  if (password && (![A.LEGACY_PASSPHRASE_ITERATIONS, A.PASSPHRASE_ITERATIONS].includes(rounds)
      || (h.domain && h.domain !== A.PASSPHRASE_DOMAIN)))
    throw new Error("Unsupported password settings. Try the matching recovery code.");
  let bytes, keyBytes;
  try {
    try {
      const key = password
        ? await A.aesKeyFromPassphrase(secret, A.unb64(h.salt || record.salt), rounds, h.domain || null)
        : await A.aesKeyFromRecovery(secret.trim().toUpperCase(), A.unb64(record.salt));
      bytes = await A.open(key, seal, "custody:" + record.custody);
    } catch {
      throw new Error("Could not open this file. Check the method and use the secret saved with this version.");
    }
    const payload = JSON.parse(A.dec.decode(bytes));
    if (!/^(?:0x)?[0-9a-f]{64}$/i.test(payload.custodyPriv))
      throw new Error("Unsupported account key format.");
    keyBytes = A.unhex(payload.custodyPriv);
    const address = A.custodyAddress(keyBytes);
    if (address.toLowerCase() !== record.custody.toLowerCase())
      throw new Error("The key does not match the account address. Stop and try another copy.");
    return await use(address, keyBytes);
  } finally {
    bytes?.fill(0);
    keyBytes?.fill(0);
  }
}
