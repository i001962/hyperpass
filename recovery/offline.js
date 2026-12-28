const el = id => document.getElementById(id);
let record, epoch = 0, timer;
function status(message, error = false) {
  el("status").dataset.error = String(error);
  el("status").textContent = message;
}
function hideKey() {
  clearTimeout(timer);
  el("key").textContent = "";
  el("confirm").checked = false;
  el("reveal").disabled = true;
}
function reset(clearFile = true) {
  epoch++;
  record = null;
  hideKey();
  el("secret").value = "";
  el("unlock").hidden = el("exit").hidden = true;
  el("exit").open = false;
  el("check").disabled = false;
  if (clearFile) el("file").value = "";
  status("");
}
function methodChanged() {
  hideKey();
  el("secret").value = "";
  el("label").textContent = el("method").selectedOptions[0].textContent;
}
el("file").onchange = async () => {
  reset(false);
  const file = el("file").files[0], turn = epoch;
  if (!file) return;
  try {
    if (file.size > MAX_BYTES) throw new Error("File too large. Choose an account backup.");
    const rec = await inspectBackup(HSAuth, await file.text());
    if (turn !== epoch) return;
    record = rec;
    const method = el("method");
    method.options[0].disabled = !rec.recoverySealed;
    method.options[1].disabled = !rec.passphraseSealed;
    method.value = rec.recoverySealed ? "code" : "password";
    methodChanged();
    el("unlock").hidden = false;
    el("secret").focus();
  } catch (err) { if (turn === epoch) status(err.message, true); }
};
async function run(reveal) {
  if (!record || el("check").disabled || (reveal && !el("confirm").checked)) return;
  const turn = epoch;
  const secret = el("secret").value;
  el("secret").value = "";
  el("check").disabled = true;
  hideKey();
  status("Checking on this device…");
  try {
    await openBackup(HSAuth, record, el("method").value, secret, (address, key) => {
      if (turn !== epoch || document.hidden) return;
      status("This file opens. Compare this address with your saved account address: " +
        address + ". This does not check whether a newer backup exists.");
      el("exit").hidden = false;
      if (reveal && el("exit").open) {
        el("key").textContent = "0x" + HSAuth.hex(key);
        timer = setTimeout(hideKey, 30000);
      }
    });
  } catch (err) { if (turn === epoch) status(err.message, true); }
  finally { if (turn === epoch) el("check").disabled = false; }
}
el("method").onchange = () => { epoch++; el("check").disabled = false; methodChanged(); status(""); };
el("check").onclick = () => run(false);
el("confirm").onchange = () => { el("reveal").disabled = !el("confirm").checked; };
el("reveal").onclick = () => run(true);
el("clear").onclick = () => reset();
el("exit").ontoggle = () => { if (!el("exit").open) hideKey(); };
window.addEventListener("pagehide", () => reset());
document.addEventListener("visibilitychange", () => {
  if (document.hidden) { epoch++; hideKey(); el("secret").value = ""; el("check").disabled = false; }
});
if (location.protocol !== "file:" || window.top !== window || !window.crypto?.subtle) {
  el("file").disabled = true;
  el("clear").disabled = true;
  status("Open the built HTML file directly in a trusted browser with Web Crypto. Do not use a web server or embedded view.", true);
}
