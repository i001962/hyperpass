/* Hyperpass SDK — Sign in with Hypersnap as a script tag.
   Usage:
     <script src="https://hyperpass.castrater.xyz/hyperpass.js"></script>
     const id = await Hyperpass.connect({ app: "my-game" });
     await Hyperpass.request({ type: "cast.publish", text: "hello" });
   Self-host: Hyperpass.configure({ origin: "https://pass.example.com", node: "https://haatz.quilibrium.com" });
   The app never sees keys. The popup is the trust boundary. */
(function () {
  "use strict";
  let origin = "https://hyperpass.castrater.xyz";
  // Deployment preflight checks the fetched page. Browser navigation is
  // a separate request and still requires a trusted signer origin.
  // A signed manifest supplements the SDK pin. It cannot replace it.
  let authHash = "594332e27517a59aff93b4bd17568f986d0f9e9a179cc8162e560aa75c2139c7";
  let authVerified = null;
  // Sandboxed embed (e.g. a console preview: site pages get
  // CSP `sandbox` with no allow-same-origin, so this document has
  // an opaque origin). Chrome blocks framing the signer page from
  // an opaque ancestor under ANY frame-ancestors value (verified:
  // *, https: http:, blob:/data: all refuse), so iframe modal and
  // silent vault frame can never load here. Route straight to the
  // popup instead of hanging on a blocked frame. The popup still
  // inherits the sandbox unless the host adds
  // allow-popups-to-escape-sandbox; auth names that state plainly.
  function opaqueContext() {
    try {
      if (window.origin === "null") return true;
      const anc = window.location.ancestorOrigins;
      for (let i = 0; anc && i < anc.length; i++)
        if (anc[i] === "null") return true;
    } catch (e) { return true; }
    return false;
  }
  // Display name for "Continue to <site>": explicit appName wins,
  // else the page's own site name/title. A renamed site
  // keeps its stable app id (grants/signer reuse) while its display
  // name changes; without this fallback auth humanized the stale
  // app slug.
  // Display only; grants stay keyed by app id + proven origin.
  function callerDisplayName(opts) {
    const named = opts && (opts.appName || opts.appDisplayName);
    if (named) return named;
    try {
      const meta = document.querySelector(
        'meta[property="og:site_name"],meta[name="application-name"]');
      const fromMeta = meta && meta.getAttribute("content");
      const raw = String(fromMeta ||
          String(document.title || "").split(/\s+[|\u2013\u2014-]\s+/)[0])
        .replace(/[<>"]/g, "").trim().slice(0, 64);
      if (raw && !/^(untitled|home|index|sign into hypersnap)$/i.test(raw))
        return raw;
    } catch (e) {}
    return null;
  }
  // Signed release manifest, off by default on the dev channel.
  // configure({ manifestKey: "<base64 raw Ed25519 public key>" })
  // turns on enforcement: SDK fetches
  // /.well-known/hyperpass-manifest.json from the signer origin,
  // verifies the Ed25519 signature, and requires the signer page
  // hash to match the manifest. Release key never lives on server.
  let manifestKey = null;
  async function verifySignerPage() {
    if (!authHash && manifestKey) throw new Error("manifest requires a signer page pin");
    if (!authHash) return true;
    if (authVerified === origin) return true;
    let expected = authHash;
    // A hung auth fetch must never strand the pill tap in silence:
    // every verification fetch times out and surfaces as an error
    // the button/banner can name, with retry on the next tap.
    const timedFetch = async (url) => {
      const ctl = new AbortController();
      const timer = setTimeout(() => ctl.abort(), 8000);
      try { return await fetch(url,
        { cache: "no-store", signal: ctl.signal }); }
      catch (e) { throw new Error("signer page unreachable (" +
        (e && e.name === "AbortError" ? "timed out" :
          String(e && e.message || e).slice(0, 120)) + ")"); }
      finally { clearTimeout(timer); }
    };
    if (manifestKey) {
      const mr = await timedFetch(origin +
        "/.well-known/hyperpass-manifest.json");
      if (!mr.ok) throw new Error("release manifest unreachable");
      const m = await mr.json();
      if (!m.sig) throw new Error("release manifest unsigned");
      if (m.format !== 2 || m.alg !== "Ed25519" ||
          !m.files || typeof m.files !== "object" || Array.isArray(m.files) ||
          !Object.values(m.files).every(v => /^sha256:[0-9a-f]{64}$/.test(v)))
        throw new Error("unsupported release manifest");
      const canonical = JSON.stringify({
        format: 2, alg: "Ed25519", version: m.version, issued: m.issued,
        files: Object.entries(m.files).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)
      });
      const pub = await crypto.subtle.importKey("raw",
        Uint8Array.from(atob(manifestKey), c => c.charCodeAt(0)),
        { name: "Ed25519" }, false, ["verify"]);
      const ok = await crypto.subtle.verify("Ed25519", pub,
        Uint8Array.from(atob(m.sig), c => c.charCodeAt(0)),
        new TextEncoder().encode(canonical));
      if (!ok) throw new Error("release manifest signature invalid");
      if (m.files["auth.html"] !== "sha256:" + expected)
        throw new Error("release does not match the pinned signer page");
    }
    // Code assets are no-store, but a stale edge/browser copy can
    // still answer once after a deploy. On mismatch, retry once
    // cache-busted before refusing: stale-cache mismatch must not
    // strand the user until a hard refresh. A real tamper still
    // fails both fetches and refuses.
    let hex = "";
    for (let attempt = 0; attempt < 2; attempt++) {
      const r = await timedFetch(origin + "/auth" +
        (attempt ? "?v=" + Date.now() : ""));
      if (!r.ok) throw new Error("signer page unreachable");
      const buf = await r.arrayBuffer();
      const digest = await crypto.subtle.digest("SHA-256", buf);
      hex = [...new Uint8Array(digest)]
        .map(b => b.toString(16).padStart(2, "0")).join("");
      if (hex === expected) break;
    }
    if (hex !== expected) {
      // Deploy skew: this running SDK may be a stale cached copy
      // whose pin predates the live signer page. Fetch the current
      // SDK cache-busted; if its pin matches the live page, the
      // fix is one automatic reload, not a dead sign-in button.
      // If the fresh pin also mismatches, refuse as before: that
      // is tamper or a broken deploy, never auto-trusted.
      try {
        const fresh = await timedFetch(origin + "/hyperpass.js?v=" +
          Date.now());
        const freshPin = fresh.ok &&
          ((await fresh.text()).match(
            /let authHash = "([0-9a-f]{64})"/) || [])[1];
        const guard = "hp-sdk-reload:" + hex;
        if (freshPin === hex &&
            !sessionStorage.getItem(guard)) {
          sessionStorage.setItem(guard, "1");
          location.reload();
          throw new Error("Updating Hyperpass, reloading\u2026");
        }
      } catch (e) {
        if (/reloading/.test(String(e && e.message || e))) throw e;
      }
      throw new Error("Sign-in is updating. Reload the page and " +
        "try again.");
    }
    authVerified = origin;
    return true;
  }
  const MARK_SVG = "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 72 100\" width=\"18\" height=\"24\" aria-hidden=\"true\" focusable=\"false\"><mask id=\"hpm\" maskUnits=\"userSpaceOnUse\" x=\"0\" y=\"0\" width=\"72\" height=\"100\"><rect width=\"72\" height=\"100\" fill=\"#fff\"/><rect x=\"19\" y=\"20\" width=\"34\" height=\"13\" rx=\"6.5\" fill=\"#000\"/><path d=\"M32.5 100 V66 a3.5 3.5 0 0 1 7 0 V100 Z\" fill=\"#000\"/></mask><g fill=\"#ffffff\" mask=\"url(#hpm)\"><circle cx=\"36\" cy=\"30\" r=\"27\"/><path d=\"M24 42 H48 L58 96 a4 4 0 0 1-4 4 H18 a4 4 0 0 1-4-4 Z\"/></g><circle cx=\"28\" cy=\"26.5\" r=\"3\" fill=\"#ffffff\"/><circle cx=\"44\" cy=\"26.5\" r=\"3\" fill=\"#ffffff\"/></svg>";
  const MARK_SVG_INVERSE = "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 72 100\" width=\"18\" height=\"24\" aria-hidden=\"true\" focusable=\"false\"><mask id=\"hpm\" maskUnits=\"userSpaceOnUse\" x=\"0\" y=\"0\" width=\"72\" height=\"100\"><rect width=\"72\" height=\"100\" fill=\"#fff\"/><rect x=\"19\" y=\"20\" width=\"34\" height=\"13\" rx=\"6.5\" fill=\"#000\"/><path d=\"M32.5 100 V66 a3.5 3.5 0 0 1 7 0 V100 Z\" fill=\"#000\"/></mask><g fill=\"#121417\" mask=\"url(#hpm)\"><circle cx=\"36\" cy=\"30\" r=\"27\"/><path d=\"M24 42 H48 L58 96 a4 4 0 0 1-4 4 H18 a4 4 0 0 1-4-4 Z\"/></g><circle cx=\"28\" cy=\"26.5\" r=\"3\" fill=\"#121417\"/><circle cx=\"44\" cy=\"26.5\" r=\"3\" fill=\"#121417\"/></svg>";
  let node = "https://hypersnap.castrater.xyz";
  let nodes = [node, "https://hypersnap.imgnai.com"];
  let network = 1;
  let relayFallback = true;
  let seq = 0;
  const pending = new Map();
  window.addEventListener("message", e => {
    if (e.origin !== origin) return;
    const d = e.data || {};
    if (d.type === "hyperpass-ready") {
      const p = pending.get(d.id);
      if (p && p.reveal) p.reveal();
      if (d.id === "account" && window.__hpAccountReveal) window.__hpAccountReveal();
      return;
    }
    if (d.type !== "hyperpass-result" || !pending.has(d.id)) return;
    const { resolve, reject } = pending.get(d.id);
    pending.delete(d.id);
    if (d.error) reject(new Error(d.error)); else resolve(d.result);
  });
  // Origin proof hello: postMessage from this origin so the signer
  // page can bind sealed signer leaves to event.origin, which page
  // script cannot forge. Retried until the frame answers or the
  // request settles; the signer page ignores repeats.
  function sendHello(target, id, isDone) {
    let tries = 0;
    const tick = () => {
      if (isDone() || tries++ > 60) return;
      try { target.postMessage({ type: "hyperpass-vault-hello", id }, origin); } catch (e) {}
      setTimeout(tick, 150);
    };
    tick();
  }
  // Client styling/behavior config. App devs control presentation;
  // provider keeps consent copy, trust checks, passkey flow.
  let ui = { theme: {}, placement: "popup", size: { width: 480, height: 760 },
    label: null, mark: null, chipFormat: "name-fid", sections: null,
    onConnect: null, onDisconnect: null, onError: null };
  // Published forks bake template HTML at publish time, so a
  // fork rendered before the Connect rename keeps painting its own
  // "Sign in with Hyperpass" pill (template render(), not the SDK
  // button) until the owner republishes. configure() runs before
  // that pill exists, so heal it whenever it appears: exact legacy
  // label inside the known template mount only, click handler and
  // signed-in chip untouched. New label = configured ui.label,
  // unless that is itself the legacy string.
  let legacyPillObserver = null;
  function healLegacyPill() {
    try {
      const label = ui.label && ui.label !== "Sign in with Hyperpass"
        ? ui.label : "Connect with Hypersnap";
      document.querySelectorAll("#hpbar button.ftue-pill").forEach(b => {
        if (b.textContent.trim() === "Sign in with Hyperpass") {
          b.textContent = label;
          b.title = label;
        }
      });
    } catch (e) {}
  }
  function watchLegacyPill() {
    healLegacyPill();
    if (legacyPillObserver || typeof MutationObserver === "undefined")
      return;
    // Template mount is in the header, already parsed when the
    // template script calls configure(); watch just it. Fall back
    // to the document only if a host mounts #hpbar later.
    const target = document.getElementById("hpbar") ||
      document.documentElement;
    if (!target) return;
    legacyPillObserver = new MutationObserver(healLegacyPill);
    legacyPillObserver.observe(target,
      { childList: true, subtree: true, characterData: true });
  }

  // Provider-owned contrast, mirroring auth.html: theme colors are
  // hints, never permission to render an invisible button. Omitted
  // onBg/fg are computed from background luminance; a foreground
  // with unreadable contrast against its surface is overridden.
  const NAMED_COLORS = { white:[255,255,255], black:[0,0,0], red:[255,0,0],
    green:[0,128,0], blue:[0,0,255], yellow:[255,255,0], orange:[255,165,0],
    purple:[128,0,128], pink:[255,192,203], gray:[128,128,128],
    grey:[128,128,128], silver:[192,192,192], maroon:[128,0,0],
    navy:[0,0,128], teal:[0,128,128], aqua:[0,255,255], lime:[0,255,0],
    fuchsia:[255,0,255], olive:[128,128,0], brown:[165,42,42],
    gold:[255,215,0], coral:[255,127,80], salmon:[250,128,114],
    khaki:[240,230,140], beige:[245,245,220], ivory:[255,255,240],
    lavender:[230,230,250], skyblue:[135,206,235], lightgray:[211,211,211],
    lightgrey:[211,211,211], darkgray:[169,169,169], darkgrey:[169,169,169],
    whitesmoke:[245,245,245], snow:[255,250,250], ghostwhite:[248,248,255] };
  function parseColor(v) {
    if (!v || typeof v !== "string") return null;
    v = v.trim().toLowerCase();
    if (NAMED_COLORS[v]) return [...NAMED_COLORS[v], 1];
    let m = v.match(/^#([0-9a-f]{3,8})$/);
    if (m) {
      let h = m[1];
      if (h.length === 3 || h.length === 4) h = [...h].map(c => c + c).join("");
      if (h.length !== 6 && h.length !== 8) return null;
      const n = parseInt(h, 16);
      return h.length === 8
        ? [(n >> 24) & 255, (n >> 16) & 255, (n >> 8) & 255, (n & 255) / 255]
        : [(n >> 16) & 255, (n >> 8) & 255, n & 255, 1];
    }
    m = v.match(/^rgba?\(([^)]+)\)$/);
    if (m) {
      const q = m[1].replace("/", " ").split(/[\s,]+/).filter(Boolean);
      if (q.length < 3) return null;
      const ch = x => x.endsWith("%") ? parseFloat(x) * 2.55 : parseFloat(x);
      const rgb = q.slice(0, 3).map(ch);
      const a = q[3] === undefined ? 1
        : (q[3].endsWith("%") ? parseFloat(q[3]) / 100 : parseFloat(q[3]));
      return rgb.some(isNaN) || isNaN(a) ? null : [...rgb, a];
    }
    m = v.match(/^hsla?\(([^)]+)\)$/);
    if (m) {
      const q = m[1].replace("/", " ").split(/[\s,]+/).filter(Boolean);
      if (q.length < 3) return null;
      let h = parseFloat(q[0]);
      if (q[0].endsWith("turn")) h *= 360;
      else if (q[0].endsWith("rad")) h *= 180 / Math.PI;
      const sat = parseFloat(q[1]) / 100, lig = parseFloat(q[2]) / 100;
      const a = q[3] === undefined ? 1
        : (q[3].endsWith("%") ? parseFloat(q[3]) / 100 : parseFloat(q[3]));
      if ([h, sat, lig, a].some(isNaN)) return null;
      h = ((h % 360) + 360) % 360 / 360;
      const f = n => {
        const k = (n + h * 12) % 12;
        return 255 * (lig - sat * Math.min(lig, 1 - lig) *
          Math.max(-1, Math.min(k - 3, 9 - k, 1)));
      };
      return [f(0), f(8), f(4), a];
    }
    m = v.match(/^(?:oklch|lab|lch)\(\s*([0-9.]+)(%?)/);
    if (m) {
      const l = m[2] ? parseFloat(m[1]) / 100 : parseFloat(m[1]);
      if (!isNaN(l)) { const g = Math.round(255 * Math.min(1, Math.max(0, l)));
        return [g, g, g, 1]; }
    }
    return null;
  }
  function luminance(rgb) {
    const f = c => { c /= 255; return c <= 0.03928 ? c / 12.92
      : Math.pow((c + 0.055) / 1.055, 2.4); };
    return 0.2126 * f(rgb[0]) + 0.7152 * f(rgb[1]) + 0.0722 * f(rgb[2]);
  }
  function readableOn(v) {
    const rgb = parseColor(v);
    if (!rgb || rgb[3] < 0.5) return null;
    const l = luminance(rgb);
    const dark = (l + 0.05) / (luminance([20, 20, 20]) + 0.05);
    const light = 1.05 / (l + 0.05);
    return dark >= light ? "#141414" : "#ffffff";
  }
  function cssColor(v) {
    const rgb = parseColor(v);
    if (!rgb || rgb[3] < 0.5) return null;
    return "rgb(" + rgb.slice(0, 3).map(c =>
      Math.round(Math.min(255, Math.max(0, c)))).join(",") + ")";
  }
  function contrastOk(fg, bg) {
    const a = parseColor(fg), b = parseColor(bg);
    if (!a || !b) return false;
    const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
    return (hi + 0.05) / (lo + 0.05) >= 3;
  }
  function hostTheme() {
    const cs = getComputedStyle(document.documentElement);
    const v = n => cs.getPropertyValue(n).trim() || undefined;
    const css = { bg: v("--hyperpass-bg"), fg: v("--hyperpass-fg"),
      onBg: v("--hyperpass-on-bg"),
      surface: v("--hyperpass-surface"), border: v("--hyperpass-border"),
      radius: v("--hyperpass-radius"), font: v("--hyperpass-font") };
    const t = { ...css, ...ui.theme };
    // Fill omitted foregrounds so even an older self-hosted signer
    // page receives a readable pair. Explicit onBg is honored.
    if (t.bg && !t.onBg) t.onBg = readableOn(t.bg) || "#ffffff";
    if (t.surface && !t.fg) t.fg = readableOn(t.surface) || undefined;
    return t;
  }
  function emitChange() {
    window.dispatchEvent(new CustomEvent("hyperpass-change",
      { detail: { session: window.Hyperpass.session() } }));
  }
  // Published-site escape for a sandboxed preview popup: explicit
  // opts win, else canonical/og:url. Display / escape only;
  // never an origin or grant input.
  function publishedUrlFor(req) {
    const candidates = [req && (req.publishedUrl)];
    try {
      const canon = document.querySelector('link[rel="canonical"]');
      if (canon) candidates.push(canon.href);
      const og = document.querySelector('meta[property="og:url"]');
      if (og) candidates.push(og.getAttribute("content"));
    } catch (e) {}
    for (const raw of candidates) {
      try {
        const u = new URL(raw, location.href);
        if (u.protocol === "https:" &&
            !/^(localhost|127\.|0\.0\.0\.0)/.test(u.hostname))
          return u.href;
      } catch (e) {}
    }
    return null;
  }
  function payloadFor(req, id) {
    req = { ...req, node: nodes[0], nodes, network, relayFallback, appUrl: location.href, publishedUrl: publishedUrlFor(req), theme: req.theme || hostTheme() };
    // UTF-8 safe: app display names may carry em dashes/accents
    // (page-title fallback); plain btoa throws outside Latin1.
    const bytes = new TextEncoder().encode(JSON.stringify({ ...req, id }));
    let bin = ""; for (const b of bytes) bin += String.fromCharCode(b);
    return btoa(bin)
      .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  // One stable dialog shell: loading state at final size, provider
  // frame hidden until auth signals its first complete UI is ready
  // (hyperpass-ready). No blank frame, no intermediate stage flash.
  function modalShell(placement, title, onClose, delayReveal, requireReady = false) {
    const dark = matchMedia("(prefers-color-scheme: dark)").matches;
    const overlay = document.createElement("div");
    overlay.dataset.hyperpassOverlay = "1";
    // Delayed reveal: a silent-capable request mounts the frame
    // hidden. If auth signs silently and replies, the user never
    // sees a modal flash. The shell only becomes visible when auth
    // signals interaction is needed (hyperpass-ready) or a grace
    // period passes with the request still pending.
    overlay.style.cssText = "position:fixed;inset:0;z-index:2147483647;" +
      "background:rgba(0,0,0,.45);display:flex;" +
      (placement === "drawer"
        ? "justify-content:flex-end"
        : "align-items:center;justify-content:center");
    if (delayReveal) overlay.style.visibility = "hidden";
    const shell = document.createElement("div");
    shell.style.cssText = "position:relative;overflow:hidden;background:" +
      (dark ? "#1f1f1f" : "#fff") + ";" +
      (placement === "drawer"
        ? "width:min(440px,100vw);height:100dvh"
        : `width:min(${ui.size.width}px,96vw);height:min(${ui.size.height}px,92dvh);border-radius:16px`);
    const loading = document.createElement("div");
    loading.dataset.hyperpassLoading = "1";
    loading.setAttribute("role", "status");
    loading.style.cssText = "position:absolute;inset:0;display:flex;" +
      "flex-direction:column;gap:14px;align-items:center;justify-content:center;" +
      "font:500 15px system-ui;color:" + (dark ? "#f2f2f2" : "#141414");
    const spin = document.createElement("div");
    spin.style.cssText = "width:28px;height:28px;border-radius:50%;" +
      "border:3px solid " + (dark ? "#444" : "#ddd") + ";" +
      "border-top-color:" + (dark ? "#f2f2f2" : "#141414") + ";" +
      "animation:hp-spin .8s linear infinite";
    if (!document.getElementById("hp-spin-style")) {
      const st = document.createElement("style");
      st.id = "hp-spin-style";
      st.textContent = "@keyframes hp-spin{to{transform:rotate(360deg)}}";
      document.head.appendChild(st);
    }
    const label = document.createElement("div");
    label.textContent = "Hyperpass";
    loading.append(spin, label);
    const frame = document.createElement("iframe");
    frame.title = title;
    frame.allow = "publickey-credentials-get " + origin +
      "; publickey-credentials-create " + origin +
      "; web-share " + origin;
    frame.style.cssText = "position:absolute;inset:0;width:100%;height:100%;" +
      "border:0;background:transparent;opacity:0;transition:opacity .12s ease";
    shell.append(loading, frame);
    // Host chrome close: chooser/consent/create states have no
    // in-frame cancel, so the shell x and Escape are their close.
    const x = document.createElement("button");
    x.type = "button"; x.textContent = "\u00d7";
    x.setAttribute("aria-label", "Close");
    x.style.cssText = "position:absolute;top:14px;right:14px;z-index:2;width:36px;height:36px;" +
      "border-radius:50%;border:0;background:rgba(0,0,0,.55);color:#fff;font-size:20px;cursor:pointer";
    const onKey = e => { if (e.key === "Escape" && onClose) onClose(); };
    x.onclick = () => { if (onClose) onClose(); };
    document.addEventListener("keydown", onKey);
    shell.appendChild(x);
    overlay.appendChild(shell);
    let revealed = false;
    const reveal = () => {
      if (revealed) return; revealed = true;
      overlay.style.visibility = "";
      loading.remove();
      frame.style.opacity = "1";
    };
    const showLoading = () => { overlay.style.visibility = ""; };
    // Fallback: never strand the user on the loading shell if an
    // older signer page does not send hyperpass-ready.
    if (!requireReady) frame.addEventListener("load", () => setTimeout(reveal, 2500));
    const teardown = () => { document.removeEventListener("keydown", onKey);
      overlay.remove(); };
    return { overlay, frame, reveal, showLoading, teardown };
  }
  async function popupRequest(req) {
    await verifySignerPage();
    const placement = opaqueContext() ? "popup"
      : (req.placement || ui.placement);
    if (placement === "modal" || placement === "drawer") {
      return new Promise((resolve, reject) => {
        const id = "hp" + (++seq) + Math.random().toString(36).slice(2, 8);
        let shellRef = null;
        const cancel = () => { if (!pending.has(id)) return;
          pending.delete(id); if (shellRef) shellRef.teardown();
          reject(new Error("cancelled")); };
        // A connect that carries a cast can complete silently too.
        const requireReady = req.pendingAction?.type === "cast.publish";
        const { overlay, frame, reveal, showLoading, teardown } =
          modalShell(placement, "Hyperpass", cancel, true, requireReady);
        // Grace period: silent signing usually settles well inside
        // this. Only a request still pending after it earns a
        // visible loading shell.
        const grace = setTimeout(() => {
          if (!pending.has(id)) return;
          if (!requireReady) return showLoading();
          pending.delete(id);
          teardown();
          reject(new Error("No signer reply. Check whether the cast posted before retrying."));
        }, requireReady ? 45000 : 1500);
        const cleanup = () => { clearTimeout(grace); teardown(); };
        shellRef = { teardown: cleanup };
        pending.set(id, { resolve: v => { cleanup(); resolve(v); },
          reject: e => { cleanup(); reject(e); },
          reveal: () => { clearTimeout(grace); reveal(); } });
        overlay.onclick = e => { if (e.target === overlay) cancel(); };
        frame.src = origin + "/auth.html#sdk=" + payloadFor({ ...req, interactive: true }, id);
        document.body.appendChild(overlay);
        frame.addEventListener("load", () =>
          sendHello(frame.contentWindow, id, () => !pending.has(id)));
      });
    }
    return new Promise((resolve, reject) => {
      const id = "hp" + (++seq) + Math.random().toString(36).slice(2, 8);
      pending.set(id, { resolve, reject });
      let features = `width=${ui.size.width},height=${ui.size.height}`;
      if (placement === "popup-centered") {
        const left = Math.max(0, Math.round((window.screenX || 0) +
          ((window.outerWidth || ui.size.width) - ui.size.width) / 2));
        const top = Math.max(0, Math.round((window.screenY || 0) +
          ((window.outerHeight || ui.size.height) - ui.size.height) / 2));
        features += `,left=${left},top=${top}`;
      }
      const popup = window.open(origin + "/auth.html#sdk=" + payloadFor(req, id),
        "hyperpass", features);
      if (!popup) { pending.delete(id); reject(new Error("popup blocked")); return; }
      sendHello(popup, id, () => !pending.has(id));
      const watch = setInterval(() => {
        if (popup.closed && pending.has(id)) {
          clearInterval(watch); pending.delete(id);
          reject(new Error("cancelled"));
        }
      }, 500);
    });
  }
  // One persistent silent vault frame per window session. Fresh
  // frames in incognito/partitioned storage each generated a new
  // vault keypair (IndexedDB does not persist there), so the sealed
  // signer leaf never opened and consent looped. Same frame keeps
  // the in-memory keypair; leaf opens until the window closes.
  let vaultFrame = null, vaultFrameReady = null;
  async function iframeRequest(req, timeoutMs, fresh = false) {
    await verifySignerPage();
    return new Promise((resolve, reject) => {
      const id = "hp" + (++seq) + Math.random().toString(36).slice(2, 8);
      const reuse = !fresh && vaultFrame && vaultFrame.isConnected;
      const frame = reuse ? vaultFrame : document.createElement("iframe");
      if (!reuse && !fresh) { vaultFrame = frame; vaultFrameReady = null; }
      frame.style.display = "none";
      // A missing reply is ambiguous. Never replay a write on timeout.
      const timer = setTimeout(() => {
        cleanup();
        if (vaultFrame === frame) {
          vaultFrame = null;
          vaultFrameReady = null;
          frame.remove();
        }
        reject(new Error("Vault timed out. Check whether the action completed before retrying."));
      }, timeoutMs || 45000);
      function cleanup() {
        clearTimeout(timer);
        pending.delete(id);
        if (fresh) frame.remove();
      }
      pending.set(id, {
        resolve: v => { cleanup(); resolve(v); },
        reject: e => { cleanup(); reject(e); },
      });
      if (reuse) {
        vaultFrameReady.then(() => {
          if (pending.has(id)) frame.contentWindow.postMessage(
            { type: "hyperpass-vault-request", id, req }, origin);
        });
      } else {
        if (!fresh) vaultFrameReady = new Promise(r =>
          frame.addEventListener("load", () => r(), { once: true }));
        frame.src = origin + "/auth.html#sdk=" + payloadFor(req, id);
        document.body.appendChild(frame);
        frame.addEventListener("load", () =>
          sendHello(frame.contentWindow, id, () => !pending.has(id)));
      }
    });
  }
  async function request(req) {
    if (opaqueContext()) return popupRequest(req);
    try { return await iframeRequest(req); }
    catch (e) {
      if (String(e.message).startsWith("consent-required")) return popupRequest(req);
      throw e;
    }
  }
  const SESSION_KEY = "hyperpass-session";
  // Explicit Disconnect must stick. Clearing the session jars is
  // not enough: a host that auto-calls connect() on load, a stale
  // jar rewritten by another tab, or the auth-origin session could
  // silently resurrect the identity the user just disconnected
  // (the ID pill appeared to do nothing). The marker suppresses
  // silent resurrection for that app until an explicit sign-in
  // (chooser row / prompt) succeeds. Remembered rows + signers
  // stay, so reconnect is still one tap and silent after the tap.
  const disconnectKey = app => "hyperpass-disconnected:" + app;
  function readDisconnect(app) {
    if (!app) return null;
    try { return JSON.parse(localStorage.getItem(
      disconnectKey(app)) || "null"); } catch (e) { return null; }
  }
  function writeDisconnect(app, fid) {
    if (!app) return;
    try { localStorage.setItem(disconnectKey(app),
      JSON.stringify({ fid: fid ? String(fid) : null, at: Date.now() })); }
    catch (e) {}
  }
  function clearDisconnect(app) {
    if (!app) return;
    try { localStorage.removeItem(disconnectKey(app)); } catch (e) {}
  }
  // Disconnect is origin-wide: a renamed app id on this origin is
  // the same site, so its marker must not be bypassed by asking
  // under the new label. Explicit reconnect clears every marker.
  function anyDisconnect() {
    let latest = null;
    try {
      for (let i = 0; i < localStorage.length; i++) {
        const key = localStorage.key(i) || "";
        if (!key.startsWith("hyperpass-disconnected:")) continue;
        const m = JSON.parse(localStorage.getItem(key) || "null");
        if (m && (!latest || (m.at || 0) > (latest.at || 0)))
          latest = m;
      }
    } catch (e) {}
    return latest;
  }
  function clearAllDisconnects() {
    try {
      for (let i = localStorage.length - 1; i >= 0; i--) {
        const key = localStorage.key(i) || "";
        if (key.startsWith("hyperpass-disconnected:"))
          localStorage.removeItem(key);
      }
    } catch (e) {}
  }
  // Remembered passkey identities + sealed signer leaves, per
  // account, in app-origin storage. The app session jar only ever
  // held the latest identity, so switching back to an earlier
  // account lost its sealed consent proof and re-asked scopes the
  // account had already granted this app/browser. Origin-wide
  // (not per app id): a renamed app id on the same proven origin
  // is the same site, and the leaf/signer reuse checks in auth
  // still bind origin + scopes + signer liveness.
  const REMEMBERED_IDENTITIES_KEY = "hyperpass-remembered-identities";
  function rememberedIdentities() {
    try {
      const list = JSON.parse(localStorage.getItem(
        REMEMBERED_IDENTITIES_KEY) || "[]");
      return Array.isArray(list) ? list.filter(x => x && x.fid &&
        x.custody) : [];
    } catch (e) { return []; }
  }
  function rememberIdentity(identity, app) {
    if (!identity || identity.byo || !identity.fid ||
        !identity.custody) return;
    const entry = { fid: String(identity.fid),
      custody: String(identity.custody).toLowerCase(),
      name: identity.displayName || null,
      displayName: identity.displayName || null,
      handle: identity.handle || null, pfp: identity.pfp || null,
      app: app || identity.app || null,
      scopes: identity.appSigner && identity.appSigner.scopes || [],
      expiresAt: identity.appSigner && identity.appSigner.exp || 0,
      sealedAppSigner: identity.sealedAppSigner || null,
      lastUsedAt: Date.now() };
    const list = rememberedIdentities().filter(x =>
      !(String(x.fid) === entry.fid &&
        String(x.custody).toLowerCase() === entry.custody));
    // Keep an older sealed leaf when this connect returned none
    // (e.g. vault pubkey unavailable): it may still prove consent.
    const old = rememberedIdentities().find(x =>
      String(x.fid) === entry.fid);
    if (!entry.sealedAppSigner && old && old.sealedAppSigner) {
      entry.sealedAppSigner = old.sealedAppSigner;
      entry.app = old.app || entry.app;
      entry.scopes = old.scopes || entry.scopes;
      entry.expiresAt = old.expiresAt || entry.expiresAt;
    }
    list.unshift(entry);
    try { localStorage.setItem(REMEMBERED_IDENTITIES_KEY,
      JSON.stringify(list.slice(0, 12))); } catch (e) {}
  }
  // In-memory identity from the latest connect in this page. Grant
  // propagation must not depend on app-origin storage surviving
  // (private/partitioned jars): comment right after consent uses
  // this sealed leaf even if the storage write was dropped.
  let memoryIdentity = null, memoryOrigin = null, memoryAt = 0;
  let connectInflight = null;
  const requestInflight = new Map();
  let requestChain = Promise.resolve();
  // Profile saved in Settings (modal iframe or popup): refresh the
  // cached identity so chips show the new name/picture immediately.
  window.addEventListener("message", e => {
    if (e.origin !== origin) return;
    const d = e.data || {};
    if (d.type === "hyperpass-account-changed") {
      // Switch/lock inside the auth account panel: the app session
      // names the old account, so clear every app surface instead
      // of letting comments keep signing as someone Settings no
      // longer shows. Next connect continues as the new account.
      const active = reconcileIdentity();
      if (active && String(active.fid) !== String(d.fid || ""))
        window.Hyperpass.disconnect(active.app).catch(() => {});
      return;
    }
    if (d.type !== "hyperpass-profile-updated") return;
    try {
      const idn = reconcileIdentity();
      if (!idn || String(idn.fid) !== String(d.fid)) return;
      idn.displayName = d.displayName || null;
      idn.pfp = d.pfp || null;
      const raw = JSON.parse(localStorage.getItem(SESSION_KEY) || "null");
      if (raw && raw.identity &&
          String(raw.identity.fid) === String(d.fid)) {
        raw.identity.displayName = idn.displayName;
        raw.identity.pfp = idn.pfp;
        localStorage.setItem(SESSION_KEY, JSON.stringify(raw));
      }
      emitChange();
    } catch (err) {}
  });
  // BYO custody (external wallet): lazy-loaded module from the
  // Hyperpass origin. It runs in the app origin, generates the
  // app-local non-extractable signer there, and asks the user's
  // wallet to sign typed KeyAdd data only. Apps with a strict CSP
  // can include auth-crypto.js, hypersnap.js and byo-wallet.js
  // with their own script tags instead; the loader then no-ops.
  let walletConnectCfg = null;
  let byoPromise = null, consentPromise = null, anchorPromise = null;
  function loadConsent() {
    if (window.Consent) return Promise.resolve(window.Consent);
    if (!consentPromise) consentPromise = (async () => {
      await loadScript(origin + "/consent.js");
      if (!window.Consent)
        throw new Error("consent module failed to load");
      return window.Consent;
    })().catch(e => { consentPromise = null; throw e; });
    return consentPromise;
  }
  function loadAnchor() {
    if (window.Anchor) return Promise.resolve(window.Anchor);
    if (!anchorPromise) anchorPromise = (async () => {
      await loadScript(origin + "/anchor.js");
      if (!window.Anchor)
        throw new Error("anchor module failed to load");
      return window.Anchor;
    })().catch(e => { anchorPromise = null; throw e; });
    return anchorPromise;
  }
  function loadScript(src) {
    return new Promise((resolve, reject) => {
      const el = document.createElement("script");
      el.src = src; el.async = true;
      el.onload = resolve;
      el.onerror = () => reject(new Error("could not load " + src));
      document.head.appendChild(el);
    });
  }
  function loadByo() {
    if (window.HyperpassBYO) return Promise.resolve(window.HyperpassBYO);
    if (!byoPromise) byoPromise = (async () => {
      if (!window.qrcode) await loadScript(origin + "/qrcode.min.js")
        .catch(() => {});
      if (!window.HSAuth) await loadScript(origin + "/auth-crypto.js");
      if (!window.HSHypersnap) await loadScript(origin + "/hypersnap.js");
      await loadScript(origin + "/byo-wallet.js");
      if (!window.HyperpassBYO) throw new Error("BYO wallet module failed to load");
      return window.HyperpassBYO;
    })().catch(e => { byoPromise = null; throw e; });
    return byoPromise;
  }
  const byoCfg = () => ({ nodes, network, walletConnect: walletConnectCfg });
  function normalizeWalletIdentity(sess) {
    if (!sess) return null;
    return { ...sess, displayName: sess.displayName || sess.name || null,
      handle: sess.handle || (sess.profile && sess.profile.username) || null,
      access: sess.access || "guest", guestPass: true, byo: true };
  }
  function storeWalletIdentity(sess) {
    const identity = normalizeWalletIdentity(sess);
    const at = Math.max(Date.now(), identity.connectedAt || 0);
    identity.connectedAt = identity.connectedAt || at;
    memoryIdentity = identity; memoryOrigin = origin; memoryAt = at;
    clearAllDisconnects();
    try { localStorage.setItem(SESSION_KEY,
      JSON.stringify({ origin, identity, at })); } catch (e) {}
    emitChange();
    return identity;
  }
  function clearWalletIdentity(app, silent) {
    const sess = reconcileIdentity(app);
    if (sess && sess.byo && (!app || sess.app === app)) {
      memoryIdentity = null; memoryOrigin = null; memoryAt = 0;
      try { localStorage.removeItem(SESSION_KEY); } catch (e) {}
      if (!silent) emitChange();
    }
  }
  // One active identity per app origin. Three jars used to disagree:
  // the app session (button/comments), the wallet guest-pass session
  // (signing), and the auth-origin account panel (Settings). A wallet
  // connect wrote the first two, but a stale passkey/guest app session
  // could win on reload while comments kept signing as the wallet,
  // and Settings opened whichever passkey account the auth origin
  // remembered. Arbitrate by connect time here, heal the app session
  // jar to the winner, and route Settings to the winner below.
  function identityExpired(idn) {
    return !!(idn && idn.byo && idn.expiresAt &&
      idn.expiresAt <= Date.now());
  }
  function walletCandidates(app) {
    const out = [];
    try {
      for (let i = 0; i < localStorage.length; i++) {
        const key = localStorage.key(i) || "";
        if (!key.startsWith("hyperpass-byo-session:")) continue;
        const keyApp = key.slice("hyperpass-byo-session:".length);
        if (app && keyApp !== app) continue;
        const sess = JSON.parse(localStorage.getItem(key) || "null");
        if (sess && sess.fid && !identityExpired(sess))
          out.push(normalizeWalletIdentity({ ...sess,
            app: sess.app || keyApp }));
      }
    } catch (e) {}
    return out.sort((a, b) =>
      (b.connectedAt || b.at || 0) - (a.connectedAt || a.at || 0));
  }
  function reconcileIdentity(app) {
    let stored = null, storedAt = 0;
    try {
      const raw = JSON.parse(localStorage.getItem(SESSION_KEY) || "null");
      if (raw && raw.origin === origin && raw.identity &&
          !identityExpired(raw.identity)) {
        stored = raw.identity; storedAt = raw.at || 0;
        if (stored.appSigner && stored.appSigner.seed) {
          delete stored.appSigner.seed;
          try { localStorage.setItem(SESSION_KEY,
            JSON.stringify(raw)); } catch (e) {}
        }
      }
    } catch (e) {}
    const memory = memoryOrigin === origin && memoryIdentity &&
      !identityExpired(memoryIdentity) &&
      (!app || !memoryIdentity.app || memoryIdentity.app === app)
      ? memoryIdentity : null;
    const wallet = walletCandidates(app ||
      (memory && memory.app) || (stored && stored.app) || null)[0] ||
      null;
    const walletAt = wallet ? (wallet.connectedAt || wallet.at || 0) : 0;
    // Latest explicit connect wins. Legacy wallet sessions carry no
    // timestamp; they still supersede a non-wallet app session,
    // because signing already uses them (the reported mismatch).
    // A passkey connect deletes the wallet session, so it cannot
    // resurrect after an explicit switch back.
    let winner = null, winnerAt = 0;
    const consider = (idn, at, tie) => {
      if (!idn) return;
      if (!winner || at > winnerAt || (at === winnerAt && tie)) {
        winner = idn; winnerAt = at;
      }
    };
    consider(stored, storedAt, false);
    consider(wallet, walletAt, !stored || !stored.byo);
    consider(memory, memoryAt, true);
    if (!winner) {
      memoryIdentity = null; memoryOrigin = null; memoryAt = 0;
      return null;
    }
    // Explicit disconnect suppresses stale-jar resurrection. A
    // newer explicit connect clears the marker before storing, so
    // anything at or before the marker is the disconnected past.
    const marker = readDisconnect(winner.app || app) ||
      anyDisconnect();
    if (marker && winnerAt <= (marker.at || 0)) {
      memoryIdentity = null; memoryOrigin = null; memoryAt = 0;
      return null;
    }
    memoryIdentity = winner; memoryOrigin = origin;
    memoryAt = Math.max(memoryAt, winnerAt);
    if (!stored || String(stored.fid) !== String(winner.fid) ||
        !!stored.byo !== !!winner.byo || stored.app !== winner.app) {
      try { localStorage.setItem(SESSION_KEY, JSON.stringify(
        { origin, identity: winner, at: winnerAt || Date.now() })); }
      catch (e) {}
    }
    return winner;
  }
  // Cross-tab switch/disconnect: another tab rewriting either jar
  // re-arbitrates and repaints button/chip/comments via onChange.
  window.addEventListener("storage", e => {
    if (!e.key || (e.key !== SESSION_KEY &&
        !e.key.startsWith("hyperpass-byo-session:") &&
        !e.key.startsWith("hyperpass-disconnected:"))) return;
    const before = memoryIdentity && String(memoryIdentity.fid);
    memoryAt = 0;
    const after = reconcileIdentity();
    if (before !== (after && String(after.fid))) emitChange();
  });
  // Remembered wallet accounts live in the app origin (signer +
  // identity), while the chooser lives on the Hyperpass origin and
  // cannot read app storage. The SDK passes display metadata with
  // the sign-in request; the auth page renders Continue rows and
  // hands the chosen FID/custody back. Silent reuse still verifies
  // the local signer + node KEY_ADD before trusting the row.
  function rememberedWalletAccounts(app) {
    const out = [], seen = new Set();
    const add = x => {
      if (!x || !x.fid || !x.custody) return;
      const key = String(x.fid) + "|" +
        String(x.custody).toLowerCase();
      if (seen.has(key)) return;
      seen.add(key);
      out.push({ fid: String(x.fid),
        custody: String(x.custody).toLowerCase(),
        name: x.displayName || x.name || null,
        handle: x.handle || null, pfp: x.pfp || null,
        scopes: Array.isArray(x.scopes) ? x.scopes : [],
        expiresAt: x.expiresAt || 0,
        lastUsedAt: x.lastUsedAt || x.connectedAt || 0,
        walletName: (x.wallet && x.wallet.name) || null });
    };
    // Origin-wide: a renamed app id on this origin is the same
    // site, so remembered rows/sessions under the old app id still
    // belong in the chooser and their signer still proves consent.
    try {
      for (let i = 0; i < localStorage.length; i++) {
        const key = localStorage.key(i) || "";
        if (key.startsWith("hyperpass-byo-remembered:")) {
          const list = JSON.parse(localStorage.getItem(key) || "[]");
          if (Array.isArray(list)) list.forEach(add);
        } else if (key.startsWith("hyperpass-byo-session:"))
          add(JSON.parse(localStorage.getItem(key) || "null"));
      }
    } catch (e) {}
    return out.sort((a, b) =>
      (b.lastUsedAt || 0) - (a.lastUsedAt || 0)).slice(0, 8);
  }
  // Settings for a wallet guest pass lives in the app origin, where
  // the signer and wallet session are. Opening the auth-origin
  // account panel instead showed whichever passkey account that
  // origin remembered (Publisher Demo-1) while comments signed as
  // the wallet (KMac FID 4163). One active identity, one Settings.
  let avatarUpload = null;
  function publicLink(value) {
    if (!value || typeof value !== "string" || value.length > 256) return false;
    try {
      const u = new URL(value);
      return u.protocol === "https:" && !u.username && !u.password;
    } catch { return false; }
  }
  // Same visual system as wallet Settings below: 440px card, 16px
  // radius, 15px type, pill buttons with one blue primary. Edit
  // profile previously used its own gray rectangular style and
  // looked like a different product next to Settings.
  function profilePanel(title, markup) {
    const dark = matchMedia("(prefers-color-scheme: dark)").matches;
    const root = document.createElement("div");
    root.style.cssText = "position:fixed;inset:0;z-index:2147483647;" +
      "background:rgba(0,0,0,.45);display:flex;align-items:center;" +
      "justify-content:center;padding:16px;box-sizing:border-box";
    const box = document.createElement("section");
    box.setAttribute("role", "dialog");
    box.setAttribute("aria-modal", "true");
    box.setAttribute("aria-label", title);
    box.style.cssText = "width:min(440px,100%);max-height:92dvh;" +
      "overflow:auto;border-radius:16px;padding:24px;box-sizing:border-box;" +
      "font:15px system-ui;line-height:1.45;background:" +
      (dark ? "#1f1f1f" : "#fff") + ";color:" +
      (dark ? "#f2f2f2" : "#141414");
    box.innerHTML = markup;
    for (const el of box.querySelectorAll("strong"))
      el.style.cssText = "display:block;margin:0 0 4px;font-size:20px";
    for (const el of box.querySelectorAll("p"))
      el.style.cssText = "margin:0 0 12px;opacity:.8";
    for (const el of box.querySelectorAll("label"))
      if (!el.hidden)
        el.style.cssText = "display:block;margin:0 0 12px;font-weight:500";
    for (const el of box.querySelectorAll("input")) {
      if (el.type === "range") {
        el.style.cssText = "display:block;box-sizing:border-box;" +
          "width:100%;margin:8px 0 0";
        continue;
      }
      el.style.cssText = "display:block;box-sizing:border-box;width:100%;" +
        "font:inherit;font-weight:400;padding:12px 14px;margin:4px 0 0;" +
        "border:1px solid #8886;border-radius:12px;background:transparent;" +
        "color:inherit";
    }
    for (const el of box.querySelectorAll("button")) {
      const primary = el.hasAttribute("data-primary");
      el.style.cssText = "display:block;box-sizing:border-box;width:100%;" +
        "margin:8px 0;padding:12px 18px;border-radius:999px;font:inherit;" +
        "font-weight:500;cursor:pointer;" + (primary
          ? "background:#1a73e8;color:#fff;border:1px solid transparent"
          : "background:transparent;color:inherit;border:1px solid #8886");
    }
    root.append(box);
    document.body.append(root);
    return root;
  }

  // Share only pixels rendered to a fresh canvas after explicit confirmation.
  function chooseAvatar() {
    const upload = avatarUpload;
    return new Promise(resolve => {
      const panel = profilePanel("Choose photo", `
        <strong>Choose a public photo</strong>
        <input type="file" aria-label="Photo" accept="image/jpeg,image/png,image/webp">
        <canvas hidden width="512" height="512" style="width:100%;border-radius:50%"></canvas>
        <label hidden>Zoom<input type="range" min="1" max="3" step=".05" value="1"></label>
        <p role="status">Your app’s image host will receive the cropped photo when you upload. Saving your profile is a separate step.</p>
        <button disabled data-primary>Upload photo</button><button>Cancel</button>`);
      const [file, zoom] = panel.querySelectorAll("input");
      file.parentElement.querySelector("canvas").style.display = "none";
      const [send, cancel] = panel.querySelectorAll("button");
      const canvas = panel.querySelector("canvas"), note = panel.querySelector("p");
      let image;
      const close = url => { image?.close(); panel.remove(); resolve(url); };
      cancel.onclick = () => close(null);
      const draw = () => {
        const ctx = canvas.getContext("2d");
        const size = Math.min(image.width, image.height) / Number(zoom.value);
        ctx.fillStyle = "white";
        ctx.fillRect(0, 0, 512, 512);
        ctx.drawImage(image, (image.width-size)/2, (image.height-size)/2,
          size, size, 0, 0, 512, 512);
      };
      zoom.oninput = draw;
      file.onchange = async () => {
        send.disabled = true;
        file.disabled = true;
        try {
          const f = file.files[0];
          if (!f || !["image/png","image/jpeg","image/webp"].includes(f.type) ||
              f.size > 10 * 1024 * 1024) throw Error("Choose a PNG, JPEG or WebP up to 10 MB.");
          const next = await createImageBitmap(f);
          if (!panel.isConnected) return next.close();
          image?.close();
          image = next;
          zoom.value = "1";
          draw();
          canvas.style.display = "block";
          canvas.hidden = zoom.parentElement.hidden = send.disabled = false;
          note.textContent = "Upload this crop to the app’s image host? It may stay public even if you cancel the profile edit.";
        } catch (e) { note.textContent = e.message; }
        finally { file.disabled = false; }
      };
      send.onclick = async () => {
        send.disabled = file.disabled = zoom.disabled = true;
        try {
          const blob = await new Promise(done => canvas.toBlob(done, "image/jpeg", .9));
          if (!panel.isConnected) return;
          if (!blob) throw Error("Could not prepare photo.");
          const url = await upload(blob);
          if (!publicLink(url)) throw Error("Image host must return a public HTTPS URL.");
          close(url);
        } catch (e) {
          note.textContent = e.message;
          send.disabled = file.disabled = zoom.disabled = false;
        }
      };
      file.focus();
    });
  }

  async function walletProfile(opts, sess) {
    const sdk = window.Hyperpass;
    const current = () => {
      const active = sdk.session();
      return active?.byo && String(active.fid) === String(sess.fid) &&
        active.signerPub === sess.signerPub;
    };
    const panel = profilePanel("Edit profile", `
      <strong>Edit public profile · FID </strong>
      <p>Changes appear across Hypersnap apps.</p>
      <form>
        <label>Display name<input name="display" required maxlength="32"></label>
        <label>Bio<input name="bio" maxlength="256"></label>
        <label>Website<input name="url" type="url" maxlength="256"></label>
        <label>Picture URL<input name="pfp" type="url" maxlength="256" placeholder="Leave empty for initials"></label>
        <button type="button" data-photo>Choose photo</button>
        <p role="status">Loading profile…</p>
        <button type="submit" data-primary>Save profile</button>
        <button type="button" data-cancel>Cancel</button>
      </form>`);
    panel.querySelector("strong").textContent += sess.fid;
    const form = panel.querySelector("form"), note = form.querySelector("p");
    const photo = form.querySelector("[data-photo]"), cancel = form.querySelector("[data-cancel]");
    const busy = flag => { for (const el of form.elements) el.disabled = flag; };
    busy(true);
    cancel.disabled = false;
    cancel.onclick = () => panel.remove();
    photo.style.display = avatarUpload ? "block" : "none";
    photo.onclick = async () => {
      const link = await chooseAvatar();
      if (link) form.elements.pfp.value = link;
    };
    const fields = ["display", "bio", "url", "pfp"];
    const saved = {};
    try {
      const profile = await sdk.profile({ app: sess.app });
      if (!current()) throw Error("Account changed. Reopen your profile.");
      for (const key of fields)
        form.elements[key].value = saved[key] = profile[key === "display" ? "displayName" : key] || "";
      busy(false);
      note.textContent = "Saving requires approval from your custody wallet.";
      form.elements.display.focus();
    } catch (e) { note.textContent = e.message; return panel; }
    form.onsubmit = async e => {
      e.preventDefault();
      const values = fields.map(k => [k, form.elements[k].value.trim()]);
      if (!values[0][1]) { note.textContent = "Enter a display name."; return; }
      if (values.slice(2).some(([, v]) => v && !publicLink(v))) {
        note.textContent = "Use HTTPS links without login details."; return;
      }
      const changes = values.filter(([k,v]) => saved[k] !== v);
      if (!changes.length) { panel.remove(); return; }
      busy(true);
      try {
        const byo = await loadByo();
        if (!current()) throw Error("Account changed. Reopen your profile.");
        const updated = await byo.saveWalletProfile({ app: sess.app, fid: sess.fid,
          walletConnect: opts.walletConnect, current, saved }, byoCfg(), changes,
          (msg, key, value) => {
            note.textContent = msg;
            if (key) saved[key] = value;
          });
        storeWalletIdentity(updated);
        panel.remove();
      } catch (err) { note.textContent = err.message; busy(false); }
    };
    return panel;
  }

  function walletSettings(opts, sess) {
    document.querySelectorAll("#hp-wallet-settings")
      .forEach(el => el.remove());
    const dark = matchMedia("(prefers-color-scheme: dark)").matches;
    const overlay = document.createElement("div");
    overlay.id = "hp-wallet-settings";
    overlay.setAttribute("role", "dialog");
    overlay.setAttribute("aria-label", "Settings");
    overlay.style.cssText = "position:fixed;inset:0;z-index:2147483647;" +
      "background:rgba(0,0,0,.45);display:flex;align-items:center;" +
      "justify-content:center;padding:16px;box-sizing:border-box";
    const card = document.createElement("div");
    card.style.cssText = "width:min(440px,100%);max-height:92dvh;" +
      "overflow:auto;border-radius:16px;padding:24px;box-sizing:border-box;" +
      "font:15px system-ui;line-height:1.45;background:" +
      (dark ? "#1f1f1f" : "#fff") + ";color:" +
      (dark ? "#f2f2f2" : "#141414");
    const esc = v => { const d = document.createElement("div");
      d.textContent = v == null ? "" : String(v); return d.innerHTML; };
    const words = { "cast.publish": "Post casts for you",
      "cast.remove": "Remove your casts",
      "reaction.like": "Like posts for you",
      "reaction.recast": "Recast posts for you",
      "reaction.remove": "Remove your likes and recasts",
      "link.follow": "Follow accounts for you",
      "link.unfollow": "Unfollow accounts for you",
      "profile.update": "Update your profile" };
    const custody = sess.custody || "";
    const short = custody ? custody.slice(0, 6) + "\u2026" +
      custody.slice(-4) : "";
    const until = sess.expiresAt
      ? new Date(sess.expiresAt).toLocaleDateString(undefined,
          { year: "numeric", month: "short", day: "numeric" }) : "";
    card.innerHTML =
      "<h2 style=\"margin:0 0 4px;font-size:20px\">Settings</h2>" +
      "<p style=\"margin:0 0 2px;font-weight:600\">" +
        esc(sess.displayName || "Hypersnap ID") + "</p>" +
      "<p style=\"margin:0 0 14px;opacity:.75\">FID " + esc(sess.fid) +
        " \u00b7 Guest pass" + (short ? " \u00b7 wallet " + esc(short) : "") +
        "</p>" +
      "<p style=\"margin:0 0 8px\">" +
        esc(opts.appName || sess.app || "This app") +
        " can:</p><ul style=\"margin:0 0 12px;padding-left:20px\">" +
        (sess.scopes || []).map(x => "<li>" +
          esc(words[x] || x) + "</li>").join("") + "</ul>" +
      (until ? "<p style=\"margin:0 0 12px;opacity:.8\">Permission " +
        "until " + esc(until) + ". This browser holds a scoped " +
        "signer only: no passkey, no encrypted backup, no custody " +
        "key.</p>" : "") +
      "<p style=\"margin:0 0 8px;opacity:.8\">Backup " +
        "and recovery settings need full access for this same ID. " +
        "Switch account to use a passkey instead. No passkey is " +
        "needed for this wallet guest pass.</p>" +
      "<p style=\"margin:0 0 16px;opacity:.8\">Disconnect keeps " +
        "this guest pass on this device for one-tap reconnect. " +
        "Forget removes it here. Revoke removes the permission " +
        "on the network.</p>" +
      "<p id=\"hp-wallet-settings-status\" role=\"status\" " +
        "style=\"margin:0 0 8px\"></p>";
    const mk = (id, label, primary) => {
      const b = document.createElement("button");
      b.type = "button"; b.id = id; b.textContent = label;
      b.style.cssText = "display:block;width:100%;margin:8px 0;" +
        "padding:12px 18px;border-radius:999px;font:inherit;" +
        "font-weight:500;cursor:pointer;" + (primary
          ? "background:#1a73e8;color:#fff;border:1px solid transparent"
          : "background:transparent;color:inherit;border:1px solid #8886");
      card.appendChild(b); return b;
    };
    const close = () => overlay.remove();
    const status = card.querySelector("#hp-wallet-settings-status");
    const busy = async fn => {
      card.querySelectorAll("button").forEach(b => b.disabled = true);
      try { await fn(); }
      catch (e) {
        status.textContent = String(e.message || e);
        card.querySelectorAll("button").forEach(b => b.disabled = false);
      }
    };
    mk("hp-wallet-profile", "Edit profile").onclick = () => {
      close();
      window.Hyperpass.editProfile({ ...opts, app: sess.app });
    };
    mk("hp-wallet-renew", "Renew permission", true).onclick = () =>
      busy(async () => {
        await window.Hyperpass.renewWalletSigner({ app: sess.app,
          appName: opts.appName || null, scopes: sess.scopes,
          walletConnect: opts.walletConnect });
        close();
      });
    mk("hp-wallet-revoke", "Revoke permission").onclick = () =>
      busy(async () => {
        await window.Hyperpass.revokeWalletSigner({ app: sess.app,
          appName: opts.appName || null,
          walletConnect: opts.walletConnect });
        close();
      });
    mk("hp-wallet-switch", "Switch account").onclick = () =>
      busy(async () => {
        close();
        await window.Hyperpass.connect({ app: sess.app,
          appName: opts.appName || null, scopes: sess.scopes || [],
          walletConnect: opts.walletConnect,
          prompt: "switch_account" });
      });
    mk("hp-wallet-disconnect", "Disconnect").onclick = () =>
      busy(async () => {
        close();
        await window.Hyperpass.disconnect(sess.app);
      });
    mk("hp-wallet-forget", "Forget this account on this device")
      .onclick = () => busy(async () => {
        await window.Hyperpass.forgetWallet(sess.app,
          { session: sess });
        close();
      });
    mk("hp-wallet-close", "Close").onclick = close;
    overlay.onclick = e => { if (e.target === overlay) close(); };
    overlay.appendChild(card);
    document.body.appendChild(overlay);
    return overlay;
  }

  async function appKeyRequest(kind, opts) {
    opts = opts || {};
    const app = String(opts.app || ""), item = String(opts.item || "");
    const requestId = String(opts.requestId || "");
    let expires = Number(opts.expires);
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(app))
      throw new Error(kind + "AppKey: app required");
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(item))
      throw new Error(kind + "AppKey: item required");
    if (!/^[A-Za-z0-9_-]{8,128}$/.test(requestId))
      throw new Error(kind + "AppKey: requestId required");
    if (!Number.isFinite(expires) || expires <= 0)
      throw new Error(kind + "AppKey: expires required");
    if (expires < 1e12) expires *= 1000;
    if (expires <= Date.now()) throw new Error("expired");
    if ((kind === "release" || kind === "delegate" ||
         (kind === "anchor" || kind === "anchor-renew") || kind === "setup") &&
        !/^[A-Za-z0-9_-]{80,100}$/.test(String(opts.publicKey || "")))
      throw new Error(kind + "AppKey: publicKey must be raw P-256 base64url");
    const mode = kind === "setup"
      ? (opts.mode === undefined ? "release" : String(opts.mode)) : null;
    if (kind === "setup" &&
        !["release", "delegate", "anchor", "anchor-renew"].includes(mode))
      throw new Error("setupAppKey: mode must be release, delegate, anchor, or anchor-renew");
    const scoped = kind === "delegate" || (kind === "anchor" || kind === "anchor-renew") ||
      (kind === "setup" && (mode === "delegate" || (mode === "anchor" || mode === "anchor-renew")));
    if (scoped &&
        (!Array.isArray(opts.scopes) || !opts.scopes.length ||
         !(Number(opts.until) > 0)))
      throw new Error(kind + "AppKey: scopes + until required");
    let actingFor = null;
    if (opts.actingFor !== undefined && opts.actingFor !== null) {
      if (!scoped)
        throw new Error(kind + "AppKey: actingFor needs a scoped request");
      const a = opts.actingFor;
      const party = v => {
        if (v === undefined || v === null) return null;
        if (typeof v !== "object" || Array.isArray(v))
          throw new Error(kind + "AppKey: actingFor party invalid");
        const fid = v.fid == null || v.fid === "" ? null : String(v.fid);
        if (fid && !/^\d{1,19}$/.test(fid))
          throw new Error(kind + "AppKey: actingFor fid invalid");
        const name = String(v.name || v.displayName || "")
          .replace(/[<>"']/g, "").trim().slice(0, 80) || null;
        return fid || name ? { fid, name } : null;
      };
      const mode = a && a.mode === undefined ? "self" : a && a.mode;
      if (!a || typeof a !== "object" || Array.isArray(a) ||
          !["self", "agent"].includes(mode))
        throw new Error(kind + "AppKey: actingFor mode must be self or agent");
      const author = party(a.author), sponsor = party(a.sponsor);
      if (mode === "agent" && !author)
        throw new Error(kind + "AppKey: agent actingFor needs author");
      const operatorLabel = String(a.operator &&
        (a.operator.label || a.operator.name) || "")
        .replace(/[<>"']/g, "").trim().slice(0, 80) || null;
      actingFor = { mode, author, sponsor,
        operator: operatorLabel ? { label: operatorLabel } : null };
    }
    let initiation = null;
    if (opts.initiation !== undefined && opts.initiation !== null) {
      if (!scoped || !actingFor || actingFor.mode !== "agent")
        throw new Error(kind +
          "AppKey: initiation needs an agent scoped request");
      const i = opts.initiation;
      if (!i || typeof i !== "object" || Array.isArray(i) ||
          !["agent", "human"].includes(i.initiatedBy) ||
          !/^[0-9a-f]{64}$/.test(String(i.requestDigest || "")) ||
          (i.initiatedBy === "human" &&
            (!/^[A-Za-z0-9_-]{8,128}$/.test(String(i.inviteId || "")) ||
             !/^[0-9a-f]{64}$/.test(String(i.inviteDigest || "")))) ||
          (i.initiatedBy === "agent" &&
            (i.inviteId != null || i.inviteDigest != null)))
        throw new Error(kind + "AppKey: initiation invalid");
      initiation = { initiatedBy: i.initiatedBy,
        inviteId: i.inviteId || null,
        inviteDigest: i.inviteDigest || null,
        requestDigest: i.requestDigest };
    }
    let context = null;
    if (opts.context !== undefined && opts.context !== null) {
      const c = opts.context;
      const cleanCtx = (v, max) => String(v || "")
        .replace(/[<>\"']/g, "").trim().slice(0, max) || null;
      if (!c || typeof c !== "object" || Array.isArray(c) ||
          (c.destination != null &&
            (typeof c.destination !== "object" ||
             Array.isArray(c.destination))))
        throw new Error(kind + "AppKey: context invalid");
      context = {
        label: cleanCtx(c.label || c.title, 128),
        detail: cleanCtx(c.detail || c.summary, 280),
        destination: c.destination ? {
          label: cleanCtx(c.destination.label ||
            c.destination.name, 128),
          id: cleanCtx(c.destination.id, 128),
        } : null,
      };
      if (context.destination && !context.destination.label &&
          !context.destination.id) context.destination = null;
      if (!context.label && !context.detail &&
          !context.destination) context = null;
    }
    if (scoped && Number(opts.until) >
        Math.floor(Date.now() / 1000) + 30 * 86400)
      throw new Error(kind +
        "AppKey: delegate access ends within 30 days");
    const anchored = (kind === "anchor" || kind === "anchor-renew") ||
      (kind === "setup" && (mode === "anchor" || mode === "anchor-renew"));
    if (anchored && (!opts.targetPub && !opts.targetName ||
        !Number.isSafeInteger(Number(opts.sequence)) ||
        Number(opts.sequence) < 1))
      throw new Error(kind +
        "AppKey: targetPub or targetName + sequence required");
    if (kind === "seal" &&
        !/^[A-Za-z0-9_-]+$/.test(String(opts.payload || "")))
      throw new Error("sealAppKey: payload must be base64url bytes");
    if (kind === "setup" && opts.payload !== undefined &&
        !/^[A-Za-z0-9_-]+$/.test(String(opts.payload || "")))
      throw new Error("setupAppKey: payload must be base64url bytes");
    await verifySignerPage();
    const sdkId = "hp-appkey-" + (++seq) + Math.random()
      .toString(36).slice(2, 10);
    const bytes = new TextEncoder().encode(JSON.stringify({
      v: 1, kind, app, item, requestId, expires, sdkId,
      label: opts.label || item,
      sourceLabel: scoped ? String(opts.sourceLabel || "")
        .replace(/[<>"']/g, "").trim().slice(0, 80) || undefined
        : undefined,
      purpose: opts.purpose || "",
      displayName: opts.displayName || undefined,
      mode: kind === "setup" ? mode : undefined,
      publicKey: kind !== "seal" ? opts.publicKey : undefined,
      payload: kind === "seal" || kind === "setup"
        ? opts.payload : undefined,
      scopes: scoped ? opts.scopes : undefined,
      until: scoped ? Number(opts.until) : undefined,
      targetPub: anchored ? opts.targetPub : undefined,
      targetName: anchored ? opts.targetName : undefined,
      sequence: anchored ? Number(opts.sequence) : undefined,
      actingFor: scoped ? actingFor || undefined : undefined,
      initiation: scoped ? initiation || undefined : undefined,
      context: context || undefined,
    }));
    let bin = ""; for (const b of bytes) bin += String.fromCharCode(b);
    const payload = btoa(bin).replace(/\+/g, "-").replace(/\//g, "_")
      .replace(/=+$/, "");
    return new Promise((resolve, reject) => {
      let settled = false;
      const { overlay, frame, reveal, teardown } = modalShell(
        "modal", "Hyperpass", () => settle(null, "cancelled"), false);
      const settle = (result, error) => {
        if (settled) return; settled = true;
        window.removeEventListener("message", onMsg);
        teardown();
        if (error) reject(new Error(error)); else resolve(result);
      };
      const onMsg = e => {
        if (e.origin !== origin) return;
        if (frame.contentWindow && e.source !== frame.contentWindow)
          return;
        const d = e.data || {};
        if (d.type !== "hyperpass-app-key-result" || d.sdkId !== sdkId)
          return;
        if (d.error) settle(null, String(d.error));
        else if (d.result) {
          // Meta contract: displayName and name are the same
          // value under both spellings, on setup, delegate, and
          // release alike. Fill whichever spelling an older auth
          // page omitted so apps naming their setup from meta
          // never fall back to a default.
          const m = d.result.meta;
          if (m && typeof m === "object") {
            const nm = m.displayName || m.name ||
              (m.profile && (m.profile.display ||
                m.profile.displayName || m.profile.name)) || null;
            if (nm) {
              m.displayName = m.displayName || nm;
              m.name = m.name || nm;
              if (!m.profile) m.profile = { display: nm,
                displayName: nm, name: nm, pfp: null, url: null };
              else {
                m.profile.display = m.profile.display || nm;
                m.profile.displayName =
                  m.profile.displayName || nm;
                m.profile.name = m.profile.name || nm;
              }
            }
          }
          settle(d.result, null);
        }
        else settle(null, "app-key request failed");
      };
      window.addEventListener("message", onMsg);
      overlay.onclick = e => {
        if (e.target === overlay) settle(null, "cancelled");
      };
      frame.src = origin + "/auth.html#app-key=" + payload;
      document.body.appendChild(overlay);
      frame.addEventListener("load", () => setTimeout(reveal, 350));
    });
  }
  window.Hyperpass = {
    configure(opts) {
      if (opts && "uploadAvatar" in opts)
        avatarUpload = typeof opts.uploadAvatar === "function" ? opts.uploadAvatar : null;
      if (opts && opts.origin) origin = opts.origin.replace(/\/$/, "");
      if (opts && opts.network) network = opts.network;
      if (opts && Array.isArray(opts.hypersnapNodes) && opts.hypersnapNodes.length)
        nodes = opts.hypersnapNodes.map(n => String(n).replace(/\/$/, ""));
      else if (opts && opts.node) nodes = [opts.node.replace(/\/$/, "")];
      else if (opts && opts.network === 2) nodes = ["https://hst0.schmidtiest.xyz"];
      node = nodes[0];
      if (opts && "relayFallback" in opts) relayFallback = !!opts.relayFallback;
      if (opts && "authHash" in opts) { authHash = opts.authHash; authVerified = null; }
      if (opts && "manifestKey" in opts) { manifestKey = opts.manifestKey; authVerified = null; }
      if (opts && opts.walletConnect) walletConnectCfg = opts.walletConnect;
      if (opts && opts.ui) ui = { ...ui, ...opts.ui,
        theme: { ...ui.theme, ...(opts.ui.theme || {}) },
        size: { ...ui.size, ...(opts.ui.size || {}) } };
      watchLegacyPill();
    },
    // Public reads go straight to a Hypersnap node REST API, never
    // through the Hyperpass relay. Any node works; configure({node}).
    async node(path) {
      let last = null;
      for (const n of nodes) {
        try {
          const r = await fetch(n + (path[0] === "/" ? path : "/" + path));
          if (r.ok) return r.json();
          last = new Error("node read failed " + r.status);
          if (r.status < 500) throw last;
        } catch (e) { last = e; if (/node read failed 4/.test(e.message)) throw e; }
      }
      throw last || new Error("node read failed");
    },
    session(app) {
      return reconcileIdentity(app || null);
    },
    async casts(opts) {
      const q = new URLSearchParams({ pageSize: "50", reverse: "true" });
      if (opts && opts.parentUrl) q.set("url", opts.parentUrl);
      else if (opts && opts.parentFid) {
        q.set("fid", opts.parentFid);
        q.set("hash", String(opts.parentHash).startsWith("0x") ? opts.parentHash : "0x" + opts.parentHash);
      } else throw new Error("parentUrl or parentFid+parentHash required");
      const j = await window.Hyperpass.node("/v1/castsByParent?" + q.toString());
      return (j.messages || []).map(m => {
        const b = (m.data && m.data.castAddBody) || {};
        const parent = b.parentCastId || null;
        return { fid: String(m.data.fid), hash: String(m.hash).replace(/^0x/, ""),
          text: b.text || "", timestamp: m.data.timestamp,
          parentFid: parent ? String(parent.fid) : null,
          parentHash: parent ? String(parent.hash).replace(/^0x/, "") : null,
          parentUrl: b.parentUrl || null };
      });
    },
    button(opts) {
      opts = opts || {};
      const mount = () => {
        if (!opts.el && document.getElementById("hyperpass-btn")) return;
        const wrap = document.createElement("span");
        wrap.style.cssText = "position:relative;display:inline-flex";
        const b = document.createElement("button");
        if (!opts.el) b.id = "hyperpass-btn";
        b.type = "button";
        const th = hostTheme();
        const sysDark = matchMedia("(prefers-color-scheme: dark)").matches;
        // Default sign-in pill is lightly shaded with a stronger
        // border so it stays visible on white host pages; system
        // dark gets the dark surface. Explicit theme wins.
        const surf = cssColor(th.surface) || (sysDark ? "#28292a" : "#f8f9fa");
        const fg = (cssColor(th.fg) && contrastOk(th.fg, surf))
          ? cssColor(th.fg) : readableOn(surf);
        const bord = cssColor(th.border) || (sysDark ? "#5f6368" : "#bdc1c6");
        const menuSurf = cssColor(th.surface) || (sysDark ? "#1f1f1f" : "#ffffff");
        const menuFg = contrastOk(fg, menuSurf) ? fg : readableOn(menuSurf);
        const rad = th.radius && /^[0-9.]+(px|rem|em|%)$/.test(th.radius)
          ? th.radius : "999px";
        const font = th.font && /^[A-Za-z0-9 ,'"_-]+$/.test(th.font)
          ? th.font : "system-ui";
        b.style.cssText = (opts.el ? "" : "position:fixed;right:16px;bottom:16px;z-index:99999;") +
          "display:inline-flex;gap:10px;align-items:center;padding:10px 16px;" +
          "border:1px solid " + bord + ";cursor:pointer;" +
          "background:" + surf + ";color:" + fg + ";" +
          "font:500 15px " + font + ";border-radius:" + rad + ";" +
          "box-shadow:0 1px 3px rgba(0,0,0,.18);max-width:min(280px,calc(100vw - 24px));box-sizing:border-box;white-space:nowrap";
        const menu = document.createElement("div");
        menu.style.cssText = "display:none;position:absolute;right:0;top:calc(100% + 8px);z-index:100000;" +
          "width:min(260px,calc(100vw - 24px));box-sizing:border-box;padding:6px;background:" + menuSurf + ";color:" + menuFg + ";" +
          "border:1px solid " + bord + ";border-radius:12px;box-shadow:0 8px 28px rgba(0,0,0,.22);" +
          "font:14px " + font;
        const mark = () => {
          const m = document.createElement("span");
          m.setAttribute("aria-hidden", "true");
          m.style.cssText = "display:inline-flex;width:24px;height:24px;border-radius:6px;overflow:hidden;flex:none";
          const mode = opts.mark || ui.mark || "auto";
          const inverse = mode === "light" ||
            (mode === "auto" && matchMedia("(prefers-color-scheme: light)").matches);
          m.style.background = inverse ? "transparent" : "#111318";
          m.innerHTML = inverse ? MARK_SVG_INVERSE : MARK_SVG;
          return m;
        };
        const avatar = sess => {
          // Neutral placeholder only: initials until the user has
          // chosen a picture. Never an app/site image by default.
          const el = document.createElement("span");
          el.style.cssText = "width:26px;height:26px;border-radius:50%;flex:none;" +
            "display:inline-flex;align-items:center;justify-content:center;" +
            "background:#e8eaed;color:#5f6368;font-size:12px;font-weight:600;overflow:hidden";
          const initial = String(sess.displayName || "?").trim()
            .slice(0, 1).toUpperCase() || "?";
          const show = pfp => {
            if (!pfp) { el.textContent = initial; return; }
            const img = document.createElement("img");
            img.alt = "";
            img.style.cssText = "width:100%;height:100%;object-fit:cover";
            img.onerror = () => { el.textContent = initial; };
            img.src = pfp;
            el.textContent = ""; el.appendChild(img);
          };
          show(sess.pfp);
          if (!sess.pfp) window.Hyperpass.request(
            { type: "profile.read", fid: sess.fid })
            .then(r => { if (r.profile.pfp) show(r.profile.pfp); })
            .catch(() => {});
          return el;
        };
        const item = (label, fn) => {
          const x = document.createElement("button");
          x.type = "button"; x.textContent = label;
          x.style.cssText = "display:block;width:100%;text-align:left;padding:10px 12px;border:0;" +
            "background:transparent;color:inherit;font:inherit;border-radius:8px;cursor:pointer";
          x.onmouseenter = () => x.style.background = "rgba(127,127,127,.14)";
          x.onmouseleave = () => x.style.background = "transparent";
          x.onclick = () => { menu.style.display = "none"; fn(); };
          return x;
        };
        if (opts.className) b.className = opts.className;
        if (opts.style) b.style.cssText += opts.style;
        const connect = async () => {
          b.disabled = true;
          b.textContent = "Connecting\u2026";
          try { const idn = await window.Hyperpass.connect({ app: opts.app,
            appName: opts.appName || null, icon: opts.icon || null,
            scopes: opts.scopes || [],
            durationDays: opts.durationDays,
            walletConnect: opts.walletConnect,
            publishedUrl: opts.publishedUrl || null,
            prompt: "select_account" });
            (opts.onConnect || ui.onConnect)?.(idn);
          } catch (e) { (opts.onError || ui.onError)?.(e);
            // A tap must never look like nothing happened: a
            // non-cancel failure (signer page unreachable, hash
            // mismatch, blocked frame) names itself on the pill.
            if (!/cancel/i.test(String(e && e.message || e))) {
              b.disabled = false;
              b.textContent = "Try again";
              b.title = String(e && e.message || e).slice(0, 200);
              setTimeout(() => render(window.Hyperpass.session()), 4000);
              return;
            } }
          b.disabled = false; render(window.Hyperpass.session());
        };
        const render = sess => {
          b.innerHTML = ""; menu.innerHTML = "";
          if (!sess) {
            b.append(mark(), document.createTextNode(opts.label || ui.label || "Connect with Hypersnap"));
            b.title = "Connect with Hypersnap";
            menu.style.display = "none";
            return;
          }
          const name = document.createElement("span");
          name.style.cssText = "overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0";
          name.textContent = sess.displayName || "FID " + sess.fid;
          const chev = document.createElement("span");
          chev.textContent = "\u25be"; chev.setAttribute("aria-hidden", "true");
          b.append(avatar(sess), name, chev);
          b.title = "FID " + sess.fid;
          const head = document.createElement("div");
          head.style.cssText = "padding:10px 12px;opacity:.75;font-size:.9em";
          head.textContent = (sess.displayName || "Hypersnap ID") + " \u00b7 FID " + sess.fid;
          const connectPrompt = async prompt => {
            try { const idn = await window.Hyperpass.connect({
              app: opts.app, appName: opts.appName || null,
              icon: opts.icon || null, scopes: opts.scopes || [],
              durationDays: opts.durationDays,
              walletConnect: opts.walletConnect,
              prompt });
              (opts.onConnect || ui.onConnect)?.(idn);
            } catch (e) { (opts.onError || ui.onError)?.(e); }
            render(window.Hyperpass.session());
          };
          if (sess.byo) {
            head.textContent += " · Guest pass";
            menu.append(head,
              item("Edit profile", () => window.Hyperpass.editProfile({ app: opts.app, walletConnect: opts.walletConnect })),
              item("Settings", () => window.Hyperpass.settings(
                { app: opts.app, appName: opts.appName || null,
                  scopes: opts.scopes || sess.scopes,
                  walletConnect: opts.walletConnect })),
              item("Renew permission", async () => {
                try { const idn = await window.Hyperpass
                  .renewWalletSigner({ app: opts.app,
                    appName: opts.appName || null,
                    scopes: opts.scopes || sess.scopes,
                    durationDays: opts.durationDays,
                    walletConnect: opts.walletConnect });
                  (opts.onConnect || ui.onConnect)?.(idn);
                } catch (e) { (opts.onError || ui.onError)?.(e); }
                render(window.Hyperpass.session());
              }),
              item("Revoke permission", async () => {
                try { await window.Hyperpass.revokeWalletSigner(
                  { app: opts.app, appName: opts.appName || null,
                    walletConnect: opts.walletConnect });
                  (opts.onDisconnect || ui.onDisconnect)?.();
                } catch (e) { (opts.onError || ui.onError)?.(e); }
                render(window.Hyperpass.session());
              }),
              item("Switch account", () => connectPrompt("switch_account")),
              item("Disconnect", () => {
                // Render signed-out immediately; disconnect cleanup
                // must never gate the pill repaint.
                render(null);
                window.Hyperpass.disconnect(opts.app)
                  .catch(() => {})
                  .finally(() => {
                    (opts.onDisconnect || ui.onDisconnect)?.();
                    render(window.Hyperpass.session());
                  });
              }));
          } else menu.append(head,
              item("Edit profile", () => window.Hyperpass.editProfile({ app: opts.app, walletConnect: opts.walletConnect })),
            item("Switch account", () => connectPrompt("switch_account")),
            item("Create my Hypersnap ID", () => connectPrompt("create_account")),
            item("Settings", () => window.Hyperpass.settings({ app: opts.app, sections: opts.sections || ui.sections })),
            item("Disconnect", () => {
              render(null);
              window.Hyperpass.disconnect(opts.app).catch(() => {})
                .finally(() => {
                  (opts.onDisconnect || ui.onDisconnect)?.();
                  render(window.Hyperpass.session());
                });
            }));
        };
        b.onclick = () => {
          if (!window.Hyperpass.session()) { connect(); return; }
          const opening = menu.style.display === "none";
          menu.style.display = opening ? "block" : "none";
          if (opening) {
            // Keep the menu on screen on narrow viewports even when
            // the host mount point sits near the left edge.
            menu.style.transform = "";
            const r = menu.getBoundingClientRect();
            if (r.left < 8) menu.style.transform = "translateX(" + (8 - r.left) + "px)";
            else if (r.right > innerWidth - 8)
              menu.style.transform = "translateX(" + (innerWidth - 8 - r.right) + "px)";
          }
        };
        document.addEventListener("click", e => {
          if (!wrap.contains(e.target)) menu.style.display = "none";
        });
        document.addEventListener("keydown", e => {
          if (e.key === "Escape") menu.style.display = "none";
        });
        render(window.Hyperpass.session());
        window.Hyperpass.onChange(render);
        wrap.append(b, menu);
        (opts.el || document.body).appendChild(wrap);
        // SPA hosts rerender body and can drop the mount point. Put it
        // back rather than vanishing until reload.
        setInterval(() => {
          if (opts.el && !opts.el.isConnected) document.body.appendChild(opts.el);
          else if (!wrap.isConnected) (opts.el || document.body).appendChild(wrap);
        }, 1000);
        return wrap;
      };
      if (document.body) return mount();
      document.addEventListener("DOMContentLoaded", mount);
    },
    identityChip(el, opts) {
      opts = opts || {};
      const render = sess => {
        el.innerHTML = "";
        el.style.cssText = "display:inline-flex;gap:8px;align-items:center;font:14px var(--hyperpass-font,system-ui);color:var(--hyperpass-fg,inherit)";
        if (!sess) { el.textContent = opts.signedOut || "Not connected"; return; }
        const img = document.createElement("img");
        img.alt = "";
        img.style.cssText = "width:26px;height:26px;border-radius:50%;object-fit:cover;background:#eee";
        if (sess.pfp) img.src = sess.pfp;
        else window.Hyperpass.request({ type: "profile.read", fid: sess.fid })
          .then(r => { if (r.profile.pfp) img.src = r.profile.pfp; }).catch(() => {});
        const label = document.createElement("span");
        const fmt = opts.format || ui.chipFormat;
        const who = fmt === "fid" ? "FID " + sess.fid
          : fmt === "name" ? (sess.displayName || "FID " + sess.fid)
          : fmt === "handle" ? (sess.handle || sess.displayName || "FID " + sess.fid)
          : (sess.displayName || "FID " + sess.fid) + " \u00b7 FID " + sess.fid;
        label.textContent = (opts.prefix ? opts.prefix + " " : "") + who;
        el.append(img, label);
      };
      render(window.Hyperpass.session());
      return window.Hyperpass.onChange(render);
    },
    onChange(fn) {
      const h = e => fn(e.detail.session);
      window.addEventListener("hyperpass-change", h);
      return () => window.removeEventListener("hyperpass-change", h);
    },
    bar(opts) {
      // Standard affordance, inline. Kept for compatibility: one
      // Connect with Hypersnap button, account menu when connected.
      return window.Hyperpass.button(opts || {});
    },
    async account(opts) {
      opts = opts || {};
      const active = reconcileIdentity(opts.app || null);
      if (active && active.byo) return walletSettings(opts, active);
      await verifySignerPage();
      const theme = btoa(JSON.stringify(hostTheme())).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
      const sections = (opts && opts.sections) || ui.sections;
      const secs = (sections ? "&sections=" + sections.join(",") : "") +
        (opts && opts.view === "profile" ? "&view=profile" : "") +
        (opts.editFid ? "&editFid=" + encodeURIComponent(opts.editFid) : "");
      const placement = opaqueContext() ? "popup"
        : ((opts && opts.placement) || ui.placement);
      if (placement === "modal" || placement === "drawer") {
        // Integrated account/settings: provider page in a centered
        // in-page overlay, same shell as modal connect. No popup.
        let shellRef = null;
        const dismiss = () => { window.removeEventListener("message", onMsg);
          if (shellRef) shellRef.teardown(); };
        // In-frame Close (Settings) posts hyperpass-close; the shell
        // x, Escape, and backdrop all land in the same dismiss.
        const onMsg = e => {
          if (e.origin !== origin || !shellRef) return;
          if (e.source !== shellRef.frame.contentWindow) return;
          if (e.data?.type === "hyperpass-photo" && avatarUpload && e.ports[0]) {
            const port = e.ports[0];
            chooseAvatar().then(url => { port.postMessage(url); port.close(); });
          }
          if (e.data && e.data.type === "hyperpass-close") dismiss();
        };
        const shell = modalShell(placement, "Hyperpass", dismiss);
        shellRef = shell;
        window.__hpAccountReveal = shell.reveal;
        shell.frame.src = origin + "/auth.html#account=1&theme=" + theme + secs +
          (avatarUpload ? "&photo=1" : "");
        shell.overlay.onclick = e => { if (e.target === shell.overlay) dismiss(); };
        window.addEventListener("message", onMsg);
        document.body.appendChild(shell.overlay);
        return shell.overlay;
      }
      let features = `width=${ui.size.width},height=${ui.size.height}`;
      if (placement === "popup-centered") {
        const left = Math.max(0, Math.round((window.screenX || 0) +
          ((window.outerWidth || ui.size.width) - ui.size.width) / 2));
        const top = Math.max(0, Math.round((window.screenY || 0) +
          ((window.outerHeight || ui.size.height) - ui.size.height) / 2));
        features += `,left=${left},top=${top}`;
      }
      const w = window.open(origin + "/auth.html#account=1&theme=" + theme + secs, "hyperpass-account",
        features);
      return w;
    },
    // Profile settings: display name + picture URL, edited on the
    // Hyperpass origin. Opens the account panel at the profile
    // section; placement modal keeps it in-page. Saving updates the
    // cached session identity and fires onChange.
    //   Hyperpass.settings({ app: "my-app", placement: "modal" });
    async profile(opts = {}) {
      const sess = window.Hyperpass.session(opts.app);
      const fid = opts.fid ?? sess?.fid;
      if (!fid) throw Error("Sign in or supply a public FID.");
      const { profile: p } = await window.Hyperpass.request({ type: "profile.read", fid });
      const result = { fid, displayName: p.display?.trim() || null,
        pfp: p.pfp?.trim() || null, bio: p.bio || null, url: p.url || null };
      const missing = ["displayName", "pfp"].filter(k => !result[k]);
      return { ...result, missing, complete: !missing.length };
    },
    async editProfile(opts = {}) {
      const sess = window.Hyperpass.session();
      if (!sess || (opts.app && sess.app && opts.app !== sess.app))
        throw Error("Sign in to this app before editing.");
      if (sess.byo) return walletProfile(opts, sess);
      return window.Hyperpass.settings({ placement: "modal", ...opts,
        app: sess.app, editFid: sess.fid });
    },
    async settings(opts) {
      opts = opts || {};
      return window.Hyperpass.account({ ...opts, view: "profile" });
    },
    async disconnect(app) {
      const sess = reconcileIdentity(app || null);
      const wallets = walletCandidates(null);
      const walletApps = [...new Set(wallets.map(w => w.app)
        .concat(app || (sess && sess.app) || []))];
      // Remember wallet rows synchronously, before anything async:
      // disconnect is not forget/revoke, and the chooser must list
      // Continue via wallet even if the user reopens sign-in in the
      // same tick. Signer keys stay in IndexedDB untouched.
      for (const w of wallets) {
        try {
          const key = "hyperpass-byo-remembered:" + w.app;
          const list = JSON.parse(localStorage.getItem(key) || "[]")
            .filter(x => !(String(x.fid) === String(w.fid) &&
              String(x.custody || "").toLowerCase() ===
                String(w.custody || "").toLowerCase()));
          list.unshift({ app: w.app, fid: String(w.fid),
            custody: String(w.custody || "").toLowerCase(),
            name: w.displayName || w.name || null,
            displayName: w.displayName || w.name || null,
            handle: w.handle || null, pfp: w.pfp || null,
            scopes: w.scopes || [], expiresAt: w.expiresAt || 0,
            signerPub: w.signerPub || null, wallet: w.wallet || null,
            lastUsedAt: w.connectedAt || Date.now() });
          localStorage.setItem(key, JSON.stringify(list.slice(0, 8)));
        } catch (e) {}
      }
      // Remove every active identity jar before emitting:
      // emitChange reads session(), and arbitration would resurrect
      // a wallet session that cleanup had not reached yet. The
      // disconnect marker then suppresses silent resurrection by
      // auto-connect or a stale jar from another tab.
      memoryIdentity = null; memoryOrigin = null; memoryAt = 0;
      try {
        localStorage.removeItem(SESSION_KEY);
        for (const walletApp of walletApps) {
          localStorage.removeItem(
            "hyperpass-byo-session:" + walletApp);
          writeDisconnect(walletApp,
            (wallets.find(w => w.app === walletApp) || sess || {}).fid);
        }
        if (app && !walletApps.includes(app))
          writeDisconnect(app, sess && sess.fid);
      } catch (e) {}
      emitChange();
      // BYO cleanup (pending signer delete) runs in the background
      // and is race-guarded in the module: it must never gate the
      // pill repaint, and never delete a session/pending intent a
      // fast reconnect just created.
      for (const walletApp of walletApps)
        window.Hyperpass.disconnectWallet(walletApp,
          { silent: true,
            session: wallets.find(w => w.app === walletApp) || null })
          .catch(() => {});
    },
    // BYO custody: connect an external wallet (injected EIP-6963 or
    // WalletConnect v2) that owns an existing Hypersnap ID. The
    // wallet signs typed KeyAdd consent only; the app-local signer
    // is non-extractable in this origin's IndexedDB.
    //   await Hyperpass.connectWallet({ app: "my-game",
    //     scopes: ["cast.publish", "reaction.like"], durationDays: 30,
    //     walletConnect: { projectId: "..." } });
    //   await Hyperpass.walletRequest({ type: "cast.publish", text });
    // Generic Pako app-key release/seal. Hyperpass knows only the
    // app namespace, opaque item type/label, purpose text the app
    // supplies, recipient key and expiry — never what the item
    // means. Consent runs in an overlay iframe inside the host
    // page/sheet: account picker, passkey unlock, item picker,
    // explicit Approve. Cancel rejects Error("cancelled").
    //   const sealed = await Hyperpass.releaseAppKey({
    //     app: "example-desktop", item: "thing", requestId,
    //     publicKey, expires,
    //     purpose: "Add your thing to Example on this Mac" });
    //   // -> {publicKey, ciphertext} base64url, opaque bytes
    //   //    sealed to the recipient P-256 key.
    //   await Hyperpass.sealAppKey({ app, item, label, payload,
    //     requestId, expires, purpose }); // payload base64url bytes
    async releaseAppKey(opts) {
      return appKeyRequest("release", opts);
    },
    async sealAppKey(opts) {
      return appKeyRequest("seal", opts);
    },
    // Scoped signer delegation: Hyperpass creates a fresh scoped
    // Ed25519 signer (never the full-strength item), records a
    // consent + UCAN + audit receipt, seals the signer seed as the
    // app item, and releases a delegate grant {seed, signerPub, scopes, until, proof}
    // sealed to the recipient key. Revocable/renewable in Settings.
    //   await Hyperpass.delegateAppKey({ app, item, scopes:
    //     ["publish"], until: epochSeconds, requestId,
    //     actingFor: { mode: "agent",
    //       author: { fid: agentFid, name: "Agent name" },
    //       // sponsor omitted: human chooses/authenticates it;
    //       // optional sponsor context is never proof.
    //       operator: { label: "This device" } },
    //     publicKey, expires, purpose });
    async delegateAppKey(opts) {
      return appKeyRequest("delegate", opts);
    },
    // Anchor grant (docs/anchor-grant.md): the app holds a
    // delegate Ed25519 key; Hyperpass signs ONE anchor record
    // with the sealed main item (app/item) pointing the main
    // name at the delegate name, records the scoped consent,
    // and releases the grant document (no seed, anchor record
    // inside) sealed to the recipient. Validity is the grant
    // expiry the user chooses, capped at 90 days per record.
    //   await Hyperpass.anchorAppKey({ app, item, label,
    //     scopes: ["publish"], until, targetPub, sequence,
    //     requestId, publicKey, expires, purpose });
    async anchorAppKey(opts) {
      return appKeyRequest("anchor", opts);
    },
    // Renew existing publishing access for the same main name
    // and delegate key. The sheet shows the OG main name and
    // the existing grant first, with renew/remove there; the
    // primary action renews and returns a fresh grant + record
    // for the app to publish. Same fields as anchorAppKey, or
    // setupAppKey({mode: "anchor-renew", ...}).
    // Existing-grant panel actions are terminal status results,
    // never "cancelled": Remove resolves {status:"removed" |
    // "removal-queued", meta:{effectiveUntil, pointerUntil,
    // accessBlocked, anchor, signerId, scopes, proof}} with no
    // ciphertext; panel Renew resolves {status:"renewed", meta}
    // with the new expiry/anchor/UCAN. Check result.status
    // before treating a result as a sealed grant. On removed or
    // removal-queued the app must stop honoring/publishing with
    // that delegate; meta.anchor.record is the superseding
    // two-minute pointer record when one was signed.
    async anchorRenewAppKey(opts) {
      return appKeyRequest("anchor-renew", opts);
    },
    // Exact agent/human initiation: an agent-created request
    // (author identity, operator, scopes, expiry, opaque
    // destination) and a human invite package converge on the
    // same flat scoped request shape. Sponsor is optional
    // context only; the human chooses/authenticates the sponsor
    // and sponsor display is derived from that account. Claim
    // adds only destination keys, request id, and request
    // expiry; digests bind every grant term.
    // Pass the resulting request fields to delegate/setup/anchor.
    async createAgentInvite(terms, opts) {
      return (await loadConsent()).createAgentInvite(terms, opts);
    },
    async claimAgentInvite(invite, destination, opts) {
      return (await loadConsent()).claimAgentInvite(
        invite, destination, opts);
    },
    async createAgentRequest(request, opts) {
      return (await loadConsent()).createAgentRequest(request, opts);
    },
    async verifyExactRequest(request, opts) {
      return (await loadConsent()).verifyExactRequest(request, opts);
    },
    // World-class human -> agent handoff: the app supplies the
    // defaults it already knows once; Hyperpass returns a
    // copyable claim link/code/prompt. The agent claims with
    // destination keys only, the relay registers the exact
    // request automatically, and the human reviews the pending
    // approval. No JSON paste in either direction.
    //   const invite = await Hyperpass.createAgentInviteLink({
    //     app, item, context: { destination: { label, id } },
    //     actingFor: { mode: "agent", author, operator } });
    //   // invite.claimUrl / invite.code / invite.prompt
    //   // poll invite.status() until claimed, then open
    //   // status.approveUrl for passkey approval.
    async createAgentInviteLink(terms, opts) {
      terms = terms || {}; opts = opts || {};
      const roles = terms.actingFor || {};
      const operatorLabel = roles.operator &&
        (roles.operator.label || roles.operator.name);
      const body = {
        terms: {
          kind: terms.kind || "setup",
          mode: terms.mode || (terms.kind ? undefined : "anchor"),
          app: terms.app, item: terms.item,
          label: terms.label || terms.item,
          purpose: terms.purpose || "Publish as agent",
          sourceLabel: terms.sourceLabel || operatorLabel || "",
          displayName: terms.displayName,
          scopes: terms.scopes && terms.scopes.length
            ? terms.scopes : ["publish"],
          until: terms.until || Math.floor(Date.now() / 1000) +
            (terms.days || 7) * 86400,
          context: terms.context || opts.context,
          actingFor: roles,
        },
        claimWindowHours: opts.claimWindowHours,
      };
      const r = await fetch(origin + "/api/agent-invite", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body) });
      const j = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(j.error ||
        "agent invite could not be created");
      const self = this;
      j.status = () => self.agentInviteStatus(j.id, j.receipt);
      j.cancel = () => self.cancelAgentInvite(j.id, j.receipt);
      return j;
    },
    async agentInviteStatus(id, receipt) {
      const r = await fetch(origin + "/api/agent-invite/" +
        encodeURIComponent(id) + "/status", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ receipt }) });
      const j = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(j.error ||
        "agent invite status unavailable");
      return j;
    },
    async cancelAgentInvite(id, receipt) {
      const r = await fetch(origin + "/api/agent-invite/" +
        encodeURIComponent(id) + "/cancel", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ receipt }) });
      const j = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(j.error ||
        "agent invite could not be cancelled");
      return j;
    },
    // Agent side: claim a link/code/prompt token with
    // destination keys only. Returns approveUrl for the human,
    // plus poll/receipt for the sealed grant result.
    async claimAgentInviteLink(linkOrCode, destination) {
      const text = String(linkOrCode || "");
      const m = text.match(
        /agent-invite=([0-9a-f]{48})\.([0-9a-f]{48})/) ||
        text.match(/\b([0-9a-f]{48})\.([0-9a-f]{48})\b/);
      if (!m) throw new Error("agent invite link/code not found");
      const r = await fetch(origin + "/api/agent-invite/" + m[1] +
        "/claim", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ claim: m[2],
          requestId: destination && destination.requestId,
          publicKey: destination && destination.publicKey,
          targetPub: destination && destination.targetPub,
          targetName: destination && destination.targetName,
          sequence: destination && destination.sequence }) });
      const j = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(j.error ||
        "agent invite could not be claimed");
      return j;
    },
    async verifyAnchorRecord(name, record, opts) {
      return (await loadAnchor()).verifyAnchorRecord(name, record, opts);
    },
    async anchorNameFromPub(pub) {
      return (await loadAnchor()).nameFromPub(pub);
    },
    // Delegate grant consumption (docs/delegate-grant.md): open
    // the sealed result with your recipient private key, verify
    // signerPub/scopes/resource/expiry/proof before honoring it,
    // sign one action with the grant seed, verify a signed action
    // against the public grant. Renewal arrives as a fresh UCAN
    // for the same signerDid: pass {ucan} to verifyDelegateGrant.
    async openDelegateResult(result, opts) {
      return (await loadConsent()).openDelegateResult(result, opts);
    },
    async verifyDelegateGrant(grant, opts) {
      return (await loadConsent()).verifyDelegateGrant(grant, opts);
    },
    async signDelegateAction(seed, opts) {
      return (await loadConsent()).signDelegateAction(seed, opts);
    },
    async verifyDelegateAction(grant, signed, opts) {
      return (await loadConsent())
        .verifyDelegateAction(grant, signed, opts);
    },
    async createDelegateReplayGuard(opts) {
      return (await loadConsent())
        .createDelegateReplayGuard(opts || {});
    },
    // Open verifier (docs/verifier.md): status without throwing,
    // one-call anchor grant + signed record + action check, and
    // contributor aggregation over independently signed sources.
    // The SDK supplies the anchor record verifier; consent.js
    // stays dependency-free for Node/gateway use.
    async delegateGrantStatus(grant, opts) {
      return (await loadConsent())
        .delegateGrantStatus(grant, opts || {});
    },
    async verifyAnchorDelegate(grant, opts) {
      const [consent, anchor] = await Promise.all(
        [loadConsent(), loadAnchor()]);
      return consent.verifyAnchorDelegate(grant,
        { ...(opts || {}),
          verifyAnchorRecord: anchor.verifyAnchorRecord });
    },
    buildContributorSource(source) {
      return loadConsent().then(c =>
        c.buildContributorSource(source));
    },
    async verifyContributorSources(sources, opts) {
      const [consent, anchor] = await Promise.all(
        [loadConsent(), loadAnchor()]);
      return consent.verifyContributorSources(sources,
        { ...(opts || {}),
          verifyAnchorRecord: anchor.verifyAnchorRecord });
    },
    // FTUE setup in one request, account then app item then
    // approve. No ID on device: profile name/picture first, then
    // passkey, register, backup reminder, all in this sheet. ID
    // but no item: create + seal opaque item bytes (opts.payload
    // base64url, or random bytes Hyperpass creates). Item exists:
    // approve release (mode "release", permanent copy) or scoped
    // delegation (mode "delegate" + scopes/until, revocable).
    // Result {publicKey, ciphertext, meta}; meta carries fid,
    // profile, itemId, proof, and setup flags createdAccount /
    // createdItem / existingItem so the app finishes its own
    // setup (site, posts, theme are the app layer, never core).
    //   await Hyperpass.setupAppKey({ app, item, label, purpose,
    //     requestId, publicKey, expires });
    async setupAppKey(opts) {
      return appKeyRequest("setup", opts);
    },
    async connectWallet(opts) {
      opts = opts || {};
      const byo = await loadByo();
      const sess = await byo.connectWallet(
        { ...opts, appName: callerDisplayName(opts) }, byoCfg());
      return storeWalletIdentity(sess);
    },
    walletSession(app) {
      try { return JSON.parse(localStorage.getItem(
        "hyperpass-byo-session:" + (app || location.hostname)) || "null"); }
      catch (e) { return null; }
    },
    async walletRequest(req) {
      req = req || {};
      const app = req.app || location.hostname;
      const before = window.Hyperpass.walletSession(app);
      if (before) storeWalletIdentity(before);
      const byo = await loadByo();
      return byo.walletRequest(req, byoCfg());
    },
    async revokeWalletSigner(opts) {
      opts = opts || {};
      reconcileIdentity(opts.app || null);
      const byo = await loadByo();
      const out = await byo.revokeWalletSigner(
        { ...opts, appName: callerDisplayName(opts) }, byoCfg());
      clearWalletIdentity(opts.app);
      return out;
    },
    async renewWalletSigner(opts) {
      opts = opts || {};
      const byo = await loadByo();
      const sess = await byo.renewWalletSigner(
        { ...opts, appName: callerDisplayName(opts) }, byoCfg());
      return storeWalletIdentity(sess);
    },
    async disconnectWallet(app, opts) {
      app = app || location.hostname;
      try {
        const byo = await loadByo();
        await byo.disconnectWallet(app, opts && opts.session);
      } catch (e) {
        try { localStorage.removeItem(
          "hyperpass-byo-session:" + app); } catch (err) {}
      }
      clearWalletIdentity(app, opts && opts.silent);
    },
    rememberedWalletAccounts(app) {
      return rememberedWalletAccounts(app || location.hostname);
    },
    // Explicit delete: remembered row + local signer + session.
    // Distinct from Disconnect (session only) and Revoke (wallet
    // signs KeyRemove, row stays for re-approval).
    async forgetWallet(app, opts) {
      app = app || location.hostname;
      const sess = (opts && opts.session) ||
        window.Hyperpass.walletSession(app);
      const byo = await loadByo();
      const out = await byo.forgetWallet(app, sess);
      clearWalletIdentity(app, opts && opts.silent);
      if (!sess || (memoryIdentity &&
          String(memoryIdentity.fid) === String(sess.fid))) {
        memoryIdentity = null; memoryOrigin = null; memoryAt = 0;
        try { localStorage.removeItem(SESSION_KEY); } catch (e) {}
        if (!(opts && opts.silent)) emitChange();
      }
      return out;
    },
    // opts.prompt: "select_account" existing sign-in,
    // "switch_account" chooser (existing accounts + create
    // affordance), "create_account" always creates a new
    // FID/passkey even when this browser already has one, null
    // reuses the current account when possible.
    async connect(opts) {
      opts = opts || {};
      const app = opts.app || location.hostname;
      const scopes = opts.scopes || [];
      const prompt = opts.prompt || null;
      // Single-flight connect. A parallel ensureScopes/comment
      // retry during the KEY_ADD rate-limit wait used to open a
      // second modal and re-ask consent the user had just given.
      // Same app with covered scopes joins the in-flight promise;
      // a different pending action queues behind it and then runs
      // silently with the sealed signer. Anything else (different
      // app, wider scopes, switch/create prompt) runs after, never
      // in parallel, so two consent modals can never stack.
      if (connectInflight) {
        const cur = connectInflight;
        const covered = cur.app === app &&
          (prompt === null || prompt === cur.prompt) &&
          scopes.every(x => cur.scopes.includes(x));
        if (covered) {
          if (!opts.pendingAction ||
              JSON.stringify(opts.pendingAction) ===
                JSON.stringify(cur.pendingAction))
            return cur.promise;
          return cur.promise.then(async identity => {
            const result = await window.Hyperpass.request(
              { ...opts.pendingAction, app, scopes });
            return { ...identity, pendingResult: result };
          });
        }
        return cur.promise.catch(() => {}).then(() =>
          window.Hyperpass.connect(opts));
      }
      const entry = { app, scopes, prompt,
        pendingAction: opts.pendingAction || null, promise: null };
      entry.promise = window.Hyperpass.__connectOnce(opts)
        .finally(() => { if (connectInflight === entry)
          connectInflight = null; });
      connectInflight = entry;
      return entry.promise;
    },
    async __connectOnce(opts) {
      const app0 = (opts && opts.app) || location.hostname;
      const scopes0 = (opts && opts.scopes) || [];
      // Explicit disconnect sticks: a no-prompt connect (host
      // auto-connect on load, ensureScopes) must not silently
      // resurrect the disconnected identity. It becomes an
      // explicit chooser instead; picking a row reconnects silent
      // when its signer still covers the scopes.
      const disconnected = readDisconnect(app0) || anyDisconnect();
      const effectivePrompt = opts.prompt ||
        (disconnected ? "select_account" : null);
      // Existing wallet guest pass: silent reuse through the same
      // connect() door as passkey. Explicit switch/create prompts
      // still show the unified chooser.
      if (!effectivePrompt) {
        const w = window.Hyperpass.walletSession(app0);
        const covered = scopes0.every(x =>
          (w && w.scopes || []).includes(x) ||
          ((x === "cast.recast" || x === "reaction.like") &&
            ((w && w.scopes) || []).some(y =>
              y === "cast.recast" || y === "reaction.like")));
        if (w && w.expiresAt > Date.now() && covered) {
          // Verify the KEY_ADD signer is still live before silent
          // reuse. Revoked/expired falls through to the chooser
          // instead of resurrecting a stale wallet session.
          const live = await window.Hyperpass.connectWallet({
            app: app0, scopes: scopes0,
            silentOnly: true, walletConnect: opts.walletConnect })
            .catch(() => null);
          if (live) {
            const identity = storeWalletIdentity(live);
            if (opts.pendingAction) {
              const result = await window.Hyperpass.walletRequest(
                { ...opts.pendingAction, app: app0 });
              return { ...identity, pendingResult: result };
            }
            return identity;
          }
        }
      }
      // Vault keypair lives in the iframe partitioned jar. The popup
      // seals a signer-reference leaf (v3, no raw seed) to it; the
      // app stores that ciphertext and public metadata only. The
      // signer private key stays non-extractable in Hyperpass-origin
      // IndexedDB.
      let vaultPub = null, vaultPersistent = true;
      if (!opaqueContext()) {
        try { const v = await iframeRequest({ type: "vault.pubkey" }, 6000);
          vaultPub = v.vaultPub; vaultPersistent = v.vaultPersistent !== false; }
        catch (e) {}
      } else vaultPersistent = false;
      // Carry the sealed signer leaf from the stored session: it is
      // the consent proof that survives auth-origin partitioned
      // storage losing grants/session. Without it, reconnecting
      // re-asked every scope (permissions loop). Auth
      // validates app + proven origin + signer liveness before
      // trusting it; a leaf for another account/app is ignored
      // there, and explicit chooser/create prompts skip it.
      let sealedAppSigner = null, sealedAppSignerApp = null;
      try {
        const prevIdn = window.Hyperpass.session();
        if (prevIdn && !prevIdn.byo) {
          sealedAppSigner = prevIdn.sealedAppSigner || null;
          sealedAppSignerApp = prevIdn.app || null;
        }
      } catch (e) {}
      // Per-account sealed leaves: switching back to an earlier
      // account carries that account's consent proof, not only the
      // latest identity's. Auth opens the leaf matching the picked
      // FID and heals grants instead of re-asking granted scopes.
      const remembered = rememberedIdentities();
      const sealedAppSigners = remembered
        .filter(x => x.sealedAppSigner)
        .map(x => ({ fid: String(x.fid), custody: x.custody,
          app: x.app || null, leaf: x.sealedAppSigner }));
      const identity = await request({ type: "identity.read", vaultPub,
        sealedAppSigner, sealedAppSignerApp, sealedAppSigners,
        rememberedIdentities: remembered.map(x => ({
          fid: String(x.fid), custody: x.custody,
          name: x.displayName || x.name || null, pfp: x.pfp || null,
          scopes: x.scopes || [], expiresAt: x.expiresAt || 0,
          lastUsedAt: x.lastUsedAt || 0 })),
        sessionOnly: !vaultPersistent,
        app: (opts && opts.app) || location.hostname,
        // Display only, Google-connect style: the caller site is
        // prominent in "Continue to <site>"; the account is the
        // user's Hypersnap ID in Hyperpass, not an ID for the site.
        appName: callerDisplayName(opts),
        icon: (opts && (opts.icon || opts.logo)) || null,
        // Name the user typed in the app (e.g. app FTUE). Auth
        // uses it only to prefill the new-ID profile gate, where
        // the user confirms or edits it. Never a silent write, and
        // never the app/site name.
        displayName: (opts && typeof opts.displayName === "string")
          ? opts.displayName.slice(0, 64) : null,
        scopes: (opts && opts.scopes) || [],
        pendingAction: (opts && opts.pendingAction) || null,
        // Keep cast grants in the same storage partition as the silent
        // vault. A popup can only see first-party signer records.
        placement: opts.pendingAction?.type === "cast.publish" ? "modal" :
          opts.placement || (scopes0.includes("cast.publish") && ui.placement === "popup"
            ? "modal" : null),
        publishedUrl: (opts && opts.publishedUrl) || null,
        rememberedWalletAccounts: rememberedWalletAccounts(app0),
        activeIdentity: (() => { const a = reconcileIdentity(app0);
          return a ? { fid: String(a.fid), byo: !!a.byo,
            connectedAt: a.connectedAt || 0 } : null; })(),
        prompt: effectivePrompt });
      if (identity && identity.byoWallet) {
        const remembered = identity.rememberedWallet || null;
        const walletIdentity = await window.Hyperpass.connectWallet({
          app: app0, appName: callerDisplayName(opts),
          icon: (opts && (opts.icon || opts.logo)) || null,
          scopes: scopes0.length ? scopes0 : undefined,
          durationDays: opts.durationDays,
          // A remembered-row tap already selected the account:
          // silent reuse if its signer is live, wallet re-approval
          // only if deleted/expired/revoked. The generic wallet
          // door in a switch chooser still forces account choice.
          expectedFid: remembered && remembered.fid,
          expectedCustody: remembered && remembered.custody,
          forceSwitch: !remembered &&
            (opts.prompt === "switch_account" ||
              identity.walletIntent === "different"),
          walletConnect: opts.walletConnect });
        if (opts.pendingAction) {
          const result = await window.Hyperpass.walletRequest(
            { ...opts.pendingAction, app: app0 });
          return { ...walletIdentity, pendingResult: result };
        }
        return walletIdentity;
      }
      // Passkey/full-access supersedes the active wallet session
      // for this app. Remembered wallet identity + signer stay
      // inactive for explicit switch-back; arbitration by connect
      // time prevents stale resurrection.
      if (window.Hyperpass.walletSession(app0))
        await window.Hyperpass.disconnectWallet(app0, { silent: true });
      memoryIdentity = identity; memoryOrigin = origin;
      memoryAt = Date.now();
      clearAllDisconnects();
      rememberIdentity(identity, app0);
      try {
        // Account switch: drop the previous account's stored
        // session (sealed signer leaf) before
        // storing the new one, so no request can ever carry a
        // leaf minted for the old FID.
        const prev = JSON.parse(localStorage.getItem(SESSION_KEY) || "null");
        if (prev && prev.identity && identity &&
            String(prev.identity.fid) !== String(identity.fid))
          localStorage.removeItem(SESSION_KEY);
        localStorage.setItem(SESSION_KEY,
          JSON.stringify({ origin, identity, at: memoryAt }));
      } catch (e) {}
      emitChange();
      return identity;
    },
    async request(req) {
      // Public reads skip the popup entirely.
      if (req && req.type === "profile.read") {
        const j = await window.Hyperpass.node(
          "/v1/userDataByFid?fid=" + encodeURIComponent(req.fid));
        const names = { 1: "pfp", 2: "display", 3: "bio", 5: "url", 6: "username", USER_DATA_TYPE_PFP: "pfp", USER_DATA_TYPE_DISPLAY: "display",
          USER_DATA_TYPE_BIO: "bio", USER_DATA_TYPE_URL: "url",
          USER_DATA_TYPE_USERNAME: "username", USER_DATA_TYPE_LOCATION: "location",
          USER_DATA_TYPE_TWITTER: "twitter", USER_DATA_TYPE_GITHUB: "github",
          USER_DATA_TYPE_BANNER: "banner" };
        const profile = {};
        for (const m of j.messages || []) {
          const b = m.data && m.data.userDataBody;
          if (b) profile[names[b.type] || b.type] = b.value;
        }
        return { fid: req.fid, profile };
      }
      // Signer vault: the scoped app signer key lives on the
      // Hyperpass origin. Silent requests sign in a hidden iframe
      // there; the app page only ever receives results.
      // Dedupe identical in-flight writes for the whole flight,
      // not a fixed window: a consent + KEY_ADD rate-limit wait
      // runs past 15s, and a retry inside it must join the first
      // post, not start a second flow. Different writes serialize
      // behind the in-flight one and behind any in-flight connect,
      // then sign silently with the sealed leaf. Two request flows
      // racing to the consent modal was the double-consent bug.
      const dedupeKey = JSON.stringify(req);
      if (requestInflight.has(dedupeKey))
        return requestInflight.get(dedupeKey);
      const run = async () => {
        if (connectInflight)
          await connectInflight.promise.catch(() => {});
        return window.Hyperpass.__requestOnce(req);
      };
      const promise = requestChain.then(run, run)
        .finally(() => { if (requestInflight.get(dedupeKey) === promise)
          requestInflight.delete(dedupeKey); });
      requestInflight.set(dedupeKey, promise);
      requestChain = promise.catch(() => {});
      window.__hpInflight = { key: dedupeKey, at: Date.now(), promise };
      return promise;
    },
    async __requestOnce(req) {
      const sess = window.Hyperpass.session();
      const app = req.app || (sess && sess.app) || location.hostname;
      if (sess && sess.byo && sess.app === app) {
        const needed = Array.isArray(req.scopes) && req.scopes.length
          ? req.scopes : [req.type];
        const covered = needed.every(x =>
          (sess.scopes || []).includes(x) ||
          ((x === "cast.recast" || x === "reaction.like") &&
            (sess.scopes || []).some(y =>
              y === "cast.recast" || y === "reaction.like")));
        // Covered + unexpired signs silently, even near expiry.
        // Renewal is for expired/revoked or genuinely new scopes,
        // never a pre-emptive consent + KEY_ADD re-ask.
        if (!covered || sess.expiresAt <= Date.now()) {
          const renewOpts = { app,
            scopes: [...new Set([...(sess.scopes || []), ...needed])],
            durationDays: req.durationDays,
            walletConnect: req.walletConnect };
          if (covered) await window.Hyperpass.renewWalletSigner(renewOpts);
          else await window.Hyperpass.connectWallet(
            { ...renewOpts, forceRenew: true });
        }
        return window.Hyperpass.walletRequest({ ...req, app });
      }
      if (!opaqueContext()) {
        try { return await iframeRequest({ ...req, app, sealedAppSigner: sess && sess.sealedAppSigner,
          sealedAppSignerApp: sess && sess.app }); }
        catch (e) {
          if (!String(e.message).startsWith("consent-required")) throw e;
          console.warn("[hyperpass] silent vault unavailable:", e.message);
          window.__hpVaultReason = e.message;
        }
      }
      // A restored session may be newer than the persistent frame. Give
      // casts one fresh, hidden signer document before requesting consent.
      // Keep the original vault alive for memory-only sealed keys.
      const cast = req.type === "cast.publish";
      const retry = signer => {
        const action = { ...req, app, sealedAppSigner: signer?.sealedAppSigner,
          sealedAppSignerApp: signer?.app };
        return cast ? iframeRequest(action, 45000, true) : popupRequest(action);
      };
      if (!cast || !opaqueContext()) {
        try { return await retry(sess); }
        catch (e) {
          if (!String(e.message).startsWith("consent-required")) throw e;
          window.__hpVaultReason = e.message;
        }
      }
      const identity = await window.Hyperpass.connect({ app,
        scopes: Array.isArray(req.scopes) && req.scopes.length ? req.scopes : [req.type],
        pendingAction: req });
      if (identity && identity.pendingResult) return identity.pendingResult;
      try {
        return await retry(identity);
      } catch (e) {
        if (String(e.message).startsWith("consent-required"))
          throw new Error("This browser window cannot save your " +
            "permission (private/incognito storage). Open a normal " +
            "window, or expect to confirm with your passkey each time.");
        throw e;
      }
    },
  };
  verifySignerPage().catch(() => {});
})();
