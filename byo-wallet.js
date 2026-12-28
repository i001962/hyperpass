/* Hyperpass BYO custody: bring your own external wallet.
   The app generates a non-extractable Ed25519 signer in its own
   origin's IndexedDB. The user's wallet (injected EIP-6963 or
   WalletConnect v2) signs exactly two EIP-712 structs, KeyAdd and
   SignedKeyRequest, naming FID, signer key, scopes, ttl, nonce and
   deadline. No seed phrase is ever asked for, and there is no
   generic custody signing path: this module only ever calls
   eth_requestAccounts, wallet_switchEthereumChain and
   eth_signTypedData_v4 with those structs (KeyRemove on revoke).
   Custody never enters the app or Hyperpass. */
(function () {
  "use strict";
  const A = () => window.HSAuth, H = () => window.HSHypersnap;
  const SCOPE_NUM = { "cast.publish": 1, "cast.remove": 2,
    "reaction.like": 3, "reaction.recast": 3, "reaction.remove": 4,
    "link.follow": 5, "link.unfollow": 6, "profile.update": 11 };
  const SCOPE_WORDS = { "cast.publish": "Post casts for you",
    "cast.remove": "Remove your casts", "reaction.like": "Like posts for you",
    "reaction.recast": "Recast posts for you",
    "reaction.remove": "Remove your likes and recasts",
    "link.follow": "Follow accounts for you",
    "link.unfollow": "Unfollow accounts for you",
    "profile.update": "Update your profile" };
  const TYPE_NUM = { MESSAGE_TYPE_CAST_ADD: 1, MESSAGE_TYPE_CAST_REMOVE: 2,
    MESSAGE_TYPE_REACTION_ADD: 3, MESSAGE_TYPE_REACTION_REMOVE: 4,
    MESSAGE_TYPE_LINK_ADD: 5, MESSAGE_TYPE_LINK_REMOVE: 6,
    MESSAGE_TYPE_USER_DATA_ADD: 11 };
  const DEFAULT_SCOPES = ["cast.publish", "cast.remove", "reaction.like",
    "reaction.remove", "link.follow", "link.unfollow"];
  const sleep = ms => new Promise(r => setTimeout(r, ms));
  const hex = b => A().hex(b);
  const unhex = s => A().unhex(String(s).replace(/^0x/, ""));
  const shortAddr = a => a ? a.slice(0, 6) + "…" + a.slice(-4) : "";
  const sessionKey = app => "hyperpass-byo-session:" + app;
  const pendingKey = app => "hyperpass-byo-pending:" + app;
  const rememberedKey = app => "hyperpass-byo-remembered:" + app;

  function plainError(e, fallback) {
    const code = e && e.code, msg = String((e && e.message) || e || "");
    if (code === 4001 || /user rejected|rejected the request|denied/i.test(msg))
      return new Error("You declined in your wallet. Nothing was approved.");
    if (/signer[^.]{0,40}(limit|cap|quota|too many|max)|too many[^.]{0,40}(signer|key)|storage[^.]{0,40}(limit|quota|exceed)|quota[^.]{0,40}exceed/i.test(msg))
      return new Error("This ID has reached the network limit of " +
        "1000 permission records. Expired permissions still count " +
        "until removed. Remove expired permissions from a device " +
        "with full access (Settings, Connected apps & devices), then try again.");
    if (/nonce|replay/i.test(msg))
      return new Error("Another device or app just changed this " +
        "ID's permissions, so this approval went stale. Try again; " +
        "nothing was granted twice.");
    if (/rate_limit|rate limit|too many/i.test(msg))
      return new Error("The network allows one new permission per minute. " +
        "Wait a moment, then try again.");
    if (e && e.nodeStatus)
      return new Error("Network rejected the permission (HTTP " +
        e.nodeStatus + "): " + msg.slice(0, 400));
    return new Error(msg && msg.length < 400 ? msg : fallback);
  }

  // ---- app-local signer storage (IndexedDB, non-extractable) ----
  function idb() {
    return new Promise((resolve, reject) => {
      const req = indexedDB.open("hyperpass-byo", 1);
      req.onupgradeneeded = () => req.result.createObjectStore("signers");
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
  }
  async function idbOp(mode, fn) {
    const db = await idb();
    return new Promise((resolve, reject) => {
      const r = fn(db.transaction("signers", mode).objectStore("signers"));
      r.onsuccess = () => resolve(r.result);
      r.onerror = () => reject(r.error);
    });
  }
  const signerRef = (app, fid, pub) => app + "|" + fid + "|" + (pub || "");
  const saveSigner = rec => idbOp("readwrite",
    s => s.put(rec, signerRef(rec.app, rec.fid, rec.pub)));
  const loadSigner = (app, fid, pub) => idbOp("readonly",
    s => s.get(signerRef(app, fid, pub))).catch(() => null);
  const deleteSigner = (app, fid, pub) => idbOp("readwrite",
    s => s.delete(signerRef(app, fid, pub))).catch(() => {});
  const listSigners = () => idbOp("readonly",
    s => s.getAll()).catch(() => []);
  // reaction.like and cast.recast share onchain type 3.
  const scopeCovered = (granted, scope) =>
    (granted || []).includes(scope) ||
    (!!SCOPE_NUM[scope] && (granted || []).some(x =>
      SCOPE_NUM[x] === SCOPE_NUM[scope]));
  const scopesCovered = (granted, scopes) =>
    scopes.every(scope => scopeCovered(granted, scope));

  function readSession(app) {
    try { return JSON.parse(localStorage.getItem(sessionKey(app)) || "null"); }
    catch (e) { return null; }
  }
  function writeSession(app, sess) {
    try {
      if (sess) localStorage.setItem(sessionKey(app), JSON.stringify(sess));
      else localStorage.removeItem(sessionKey(app));
    } catch (e) {}
  }
  // Remembered wallet identity is separate from the active session.
  // Disconnect ends the session but keeps this row (and the scoped
  // signer) so the chooser can offer Continue as <name> via wallet
  // and reconnect silently while the KEY_ADD signer is live. Forget
  // deletes row + signer; Revoke deletes signer + permission on the
  // network but keeps the row, so reconnect asks the wallet again.
  // No passkey is created at any point in the wallet flow.
  function readAllRemembered() {
    const out = [], seen = new Set();
    try {
      for (let i = 0; i < localStorage.length; i++) {
        const key = localStorage.key(i) || "";
        if (!key.startsWith("hyperpass-byo-remembered:")) continue;
        const list = JSON.parse(localStorage.getItem(key) || "[]");
        if (!Array.isArray(list)) continue;
        for (const x of list) {
          if (!x || !x.fid || !x.custody) continue;
          const k = String(x.fid) + "|" +
            String(x.custody).toLowerCase();
          if (seen.has(k)) continue;
          seen.add(k); out.push(x);
        }
      }
    } catch (e) {}
    return out.sort((a, b) =>
      (b.lastUsedAt || 0) - (a.lastUsedAt || 0));
  }
  function readRemembered(app) {
    try {
      const list = JSON.parse(localStorage.getItem(
        rememberedKey(app)) || "[]");
      return Array.isArray(list) ? list.filter(x => x && x.fid &&
        x.custody) : [];
    } catch (e) { return []; }
  }
  function writeRemembered(app, list) {
    try {
      if (list && list.length) localStorage.setItem(
        rememberedKey(app), JSON.stringify(list.slice(0, 8)));
      else localStorage.removeItem(rememberedKey(app));
    } catch (e) {}
  }
  function rememberWallet(sess, patch) {
    if (!sess || !sess.app || !sess.fid || !sess.custody) return;
    const list = readRemembered(sess.app).filter(x =>
      !(String(x.fid) === String(sess.fid) &&
        String(x.custody).toLowerCase() ===
          String(sess.custody).toLowerCase()));
    list.unshift({ app: sess.app, fid: String(sess.fid),
      custody: String(sess.custody).toLowerCase(),
      name: sess.displayName || sess.name || null,
      displayName: sess.displayName || sess.name || null,
      handle: sess.handle || null, pfp: sess.pfp || null,
      scopes: sess.scopes || [], expiresAt: sess.expiresAt || 0,
      signerPub: sess.signerPub || null, wallet: sess.wallet || null,
      lastUsedAt: Date.now(), ...(patch || {}) });
    writeRemembered(sess.app, list);
  }
  function readPending(app) {
    try { return JSON.parse(sessionStorage.getItem(pendingKey(app)) || "null"); }
    catch (e) { return null; }
  }
  function writePending(app, p) {
    try {
      if (p) sessionStorage.setItem(pendingKey(app), JSON.stringify(p));
      else sessionStorage.removeItem(pendingKey(app));
    } catch (e) {}
  }

  // ---- node access ----
  function makeNode(cfg) {
    const nodes = (cfg && cfg.nodes) || ["https://hypersnap.castrater.xyz",
      "https://hypersnap.imgnai.com"];
    const network = (cfg && cfg.network) || 1;
    async function fetchAny(path, opts) {
      let last = null;
      for (const n of nodes) {
        try {
          const r = await fetch(n + path, { ...(opts || {}),
            signal: (opts && opts.signal) ||
              (AbortSignal.timeout ? AbortSignal.timeout(12000) : undefined) });
          if (r.ok || r.status < 500) return r;
          last = new Error("node " + r.status);
        } catch (e) { last = e; }
      }
      throw last || new Error("Hypersnap node unreachable");
    }
    async function json(path) {
      const r = await fetchAny(path);
      const j = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(j.error_detail || j.error ||
        j.message || ("node " + r.status));
      return j;
    }
    return {
      network,
      async fidForCustody(input) {
        const custody = String(input || "").toLowerCase();
        const errors = [];
        let associated = null;
        const getJson = async path => {
          const r = await fetch(path, { signal: AbortSignal.timeout ?
            AbortSignal.timeout(10000) : undefined });
          const j = await r.json().catch(() => null);
          return { r, j };
        };
        const userResult = (u, legacy) => ({ fid: String(u.fid),
          legacy: legacy === undefined
            ? Number(u.fid) < 4294967296 : legacy,
          username: u.username || "",
          displayName: u.display_name || "" });
        const relationFor = u => {
          const eth = ((u.verified_addresses || {}).eth_addresses || [])
            .map(x => String(x).toLowerCase());
          const auth = (u.auth_addresses || [])
            .map(x => String(x).toLowerCase());
          const verifications = (u.verifications || [])
            .map(x => String(x).toLowerCase());
          return auth.includes(custody) ? "auth"
            : eth.includes(custody) || verifications.includes(custody)
              ? "verified" : null;
        };
        const rememberAssociated = (u, relation) => {
          if (!u || !(Number(u.fid) > 0) || !u.custody_address ||
              String(u.custody_address).toLowerCase() === custody)
            return false;
          // A specific verified/auth relation beats a generic
          // association from the custody-address endpoint, which
          // also resolves linked addresses despite its name.
          if (!associated || associated.relation === "linked")
            associated = { fid: null,
              associatedFid: String(u.fid),
              associatedCustody:
                String(u.custody_address).toLowerCase(),
              username: u.username || "",
              displayName: u.display_name || "",
              relation: relation || relationFor(u) || "linked" };
          return true;
        };
        for (const n of nodes) {
          // Native Hypersnap FIDs answer here. Older Farcaster FIDs
          // registered on Optimism definitively miss this endpoint.
          try {
            const { r, j } = await getJson(n +
              "/v1/nativeAccount?custody=" + encodeURIComponent(custody));
            if (r.ok && j && Number(j.fid) > 0 &&
                (!j.custodyAddress ||
                  String(j.custodyAddress).toLowerCase() === custody))
              return { fid: String(j.fid), legacy: false };
            // A positive answer for a different custody address is
            // inconsistent node data, never a definitive miss.
            if (r.ok && j && Number(j.fid) > 0)
              errors.push(new Error("nativeAccount custody mismatch"));
            else if (!/not found/i.test(
                (j && (j.error_detail || j.error)) || ""))
              errors.push(new Error("nativeAccount " + r.status));
          } catch (e) { errors.push(e); }

          // Legacy custody lookup. This endpoint also knows native
          // FIDs, so it is a useful fallback if nativeAccount is down.
          try {
            const { r, j } = await getJson(n +
              "/v2/farcaster/user/custody-address?custody_address=" +
              encodeURIComponent(custody));
            const u = j && j.user;
            if (r.ok && u && Number(u.fid) > 0 &&
                String(u.custody_address || "").toLowerCase() === custody)
              return userResult(u);
            // Despite the endpoint name, nodes also return the user
            // for a verified/auth address. That is useful evidence:
            // the ID exists, this wallet just cannot approve for it.
            if (r.ok && rememberAssociated(u)) {
              // Association found; bulk lookup below can name the
              // exact verified/auth relation.
            } else if (r.status !== 404)
              errors.push(new Error("custody-address " + r.status));
          } catch (e) { errors.push(e); }

          // Address association lookup: custody, verified and auth
          // addresses all resolve here. Only a custody_address match
          // can approve KEY_ADD. A verified/auth match explains the
          // common "FID exists, wallet has no ID" confusion instead
          // of falsely reporting that no ID exists.
          try {
            const { r, j } = await getJson(n +
              "/v2/farcaster/user/bulk-by-address?addresses=" +
              encodeURIComponent(custody));
            const users = j && j.users;
            if (!r.ok || !Array.isArray(users)) {
              errors.push(new Error("bulk-by-address " + r.status));
            } else {
              const own = users.find(u => Number(u && u.fid) > 0 &&
                String((u && u.custody_address) || "").toLowerCase() ===
                  custody);
              if (own) return userResult(own);
              // Only claim an association when the returned user
              // actually lists this address as verified or auth.
              // An unrelated user is malformed node data, not proof
              // about this wallet either way.
              let explained = false;
              for (const u of users) {
                const relation = u && relationFor(u);
                if (relation && rememberAssociated(u, relation))
                  explained = true;
              }
              if (users.length && !explained && !associated)
                errors.push(new Error("bulk-by-address bad shape"));
            }
          } catch (e) { errors.push(e); }
        }
        if (associated) return associated;
        // "No ID" is a definitive claim. One node or endpoint being
        // unavailable, rate-limited, CORS-blocked or malformed must
        // never be reported as not-found.
        if (errors.length || !nodes.length)
          throw new Error("Could not check Hypersnap right now. " +
            "This wallet may still own an ID. Try again in a moment.");
        return { fid: null };
      },
      async signers(fid) {
        const j = await json("/v1/signersByFid?fid=" + encodeURIComponent(fid));
        return { currentUserNonce: Number(j.currentUserNonce || 0),
          signers: (j.signers || []).map(x => ({ ...x,
            key: String(x.key || "").replace(/^0x/, "").toLowerCase(),
            scopes: (x.scopes || []).map(sc =>
              typeof sc === "number" ? sc : TYPE_NUM[sc]).filter(Boolean) })) };
      },
      async custodyForFid(fid) {
        try {
          const j = await json("/v2/farcaster/user?fid=" +
            encodeURIComponent(fid));
          const c = j && j.user && j.user.custody_address;
          return c ? String(c).toLowerCase() : null;
        } catch (e) { return null; }
      },
      async profile(fid) {
        const j = await json("/v1/userDataByFid?fid=" + encodeURIComponent(fid));
        const names = { USER_DATA_TYPE_PFP: "pfp",
          USER_DATA_TYPE_DISPLAY: "display", USER_DATA_TYPE_BIO: "bio",
          USER_DATA_TYPE_URL: "url", USER_DATA_TYPE_USERNAME: "username" };
        const profile = {};
        for (const m of j.messages || []) {
          const b = m.data && m.data.userDataBody;
          if (b && names[b.type]) profile[names[b.type]] = b.value;
        }
        return profile;
      },
      async submit(message) {
        let last = null;
        for (const n of nodes) {
          let r, text;
          try {
            r = await fetch(n + "/v1/submitMessage", { method: "POST",
              headers: { "Content-Type": "application/octet-stream" },
              body: message,
              signal: AbortSignal.timeout ? AbortSignal.timeout(15000)
                : undefined });
            text = await r.text();
          } catch (e) { last = e; continue; }
          if (r.ok) return { submitted: true, node: n };
          let msg = text.slice(0, 500);
          try { const j = JSON.parse(text);
            msg = String(j.error_detail || j.error || j.message || msg);
          } catch (e) {}
          console.error("hyperpass byo submit rejected", {
            node: n, status: r.status, body: msg.slice(0, 500) });
          if (/duplicate|already exists|already submitted/i.test(msg))
            return { submitted: true, duplicate: true, node: n };
          if (r.status === 429 || /rate[_ ]?limit|too many/i.test(msg)) {
            const err = new Error("rate_limit: " + msg);
            const ra = Number(r.headers.get("retry-after"));
            if (ra > 0) err.retryAfterMs = ra * 1000;
            throw err;
          }
          last = new Error(msg || ("node " + r.status));
          last.nodeStatus = r.status; last.node = n;
          last.nodeBody = msg;
          if (r.status === 400) throw last; // same bytes fail everywhere
        }
        throw last || new Error("submit failed: no node reachable");
      },
    };
  }

  // ---- wallet discovery: EIP-6963 injected + WalletConnect v2 ----
  function discoverInjected(timeoutMs) {
    return new Promise(resolve => {
      const found = new Map();
      const onAnnounce = e => {
        const d = e.detail || {};
        if (d.info && d.provider && d.info.rdns)
          found.set(d.info.rdns, { kind: "injected", name: d.info.name,
            rdns: d.info.rdns, icon: d.info.icon || null,
            provider: d.provider });
      };
      window.addEventListener("eip6963:announceProvider", onAnnounce);
      window.dispatchEvent(new Event("eip6963:requestProvider"));
      setTimeout(() => {
        window.removeEventListener("eip6963:announceProvider", onAnnounce);
        if (!found.size && window.ethereum)
          found.set("injected", { kind: "injected", name: "Browser wallet",
            rdns: "injected", icon: null, provider: window.ethereum });
        resolve([...found.values()]);
      }, timeoutMs || 350);
    });
  }

  async function walletConnectProvider(opts, cfg, onUri) {
    const wc = { ...((cfg && cfg.walletConnect) || {}),
      ...(opts.walletConnect || {}) };
    const metadata = wc.metadata || {
      name: opts.appName || opts.app || location.hostname,
      description: "Sign into Hypersnap",
      url: location.origin, icons: [] };
    let provider = null;
    if (typeof wc.createProvider === "function") {
      provider = await wc.createProvider({ projectId: wc.projectId,
        metadata, chains: [1], optionalChains: [1],
        methods: ["eth_signTypedData_v4"], showQrModal: false });
    } else if (wc.projectId) {
      // App-supplied projectId; the WalletConnect provider library is
      // loaded from the app-configured URL (default: pinned CDN ESM).
      // Apps with a strict CSP should bundle it and pass
      // walletConnect.createProvider instead.
      const url = wc.importUrl ||
        "https://cdn.jsdelivr.net/npm/@walletconnect/ethereum-provider@2.17.0/dist/index.es.js";
      const mod = await import(/* @vite-ignore */ url);
      const EthereumProvider = mod.EthereumProvider || mod.default;
      provider = await EthereumProvider.init({ projectId: wc.projectId,
        metadata, optionalChains: [1], showQrModal: false,
        methods: ["eth_signTypedData_v4"], events: [] });
    } else {
      throw new Error("WalletConnect needs a projectId: pass " +
        "walletConnect: { projectId } (or createProvider) to connectWallet.");
    }
    if (provider && typeof provider.on === "function" && onUri)
      provider.on("display_uri", uri => onUri(uri));
    return provider;
  }

  // ---- consent sheet (one state, one primary action) ----
  function sheet() {
    const overlay = document.createElement("div");
    overlay.setAttribute("role", "dialog");
    overlay.setAttribute("aria-modal", "true");
    // Match the wallet modal so this later body child paints above it.
    overlay.style.cssText = "position:fixed;inset:0;z-index:2147483647;" +
      "background:rgba(0,0,0,.45);display:flex;align-items:center;" +
      "justify-content:center;padding:16px";
    const card = document.createElement("div");
    card.style.cssText = "background:Canvas;color:CanvasText;" +
      "color-scheme:light dark;max-width:440px;width:100%;" +
      "border-radius:20px;padding:24px;font:15px/1.5 system-ui,sans-serif;" +
      "box-shadow:0 12px 40px rgba(0,0,0,.3);max-height:90vh;overflow:auto";
    overlay.appendChild(card);
    document.body.appendChild(overlay);
    const esc = e => {
      if (e.key !== "Escape") return;
      const cancel = card.querySelector("#hp-byo-cancel");
      if (cancel) cancel.click();
      else api.close();
    };
    document.addEventListener("keydown", esc);
    const api = {
      card, overlay,
      render(html) { card.innerHTML = html; },
      close() { document.removeEventListener("keydown", esc); overlay.remove(); },
      on(sel, ev, fn) { const el = card.querySelector(sel);
        if (el) el.addEventListener(ev, fn); return el; },
    };
    return api;
  }
  const escHtml = s => String(s == null ? "" : s)
    .replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;",
      '"': "&quot;", "'": "&#39;" }[c]));
  const btn = (id, label, primary) =>
    `<button id="${id}" style="display:block;width:100%;margin:8px 0;` +
    `padding:13px 18px;border-radius:999px;font:inherit;font-weight:500;` +
    `cursor:pointer;${primary
      ? "background:#1a73e8;color:#fff;border:1px solid transparent"
      : "background:transparent;color:inherit;border:1px solid #8886"}">` +
    escHtml(label) + "</button>";
  const head = (title, sub) =>
    `<div style="font-size:13px;opacity:.65;margin-bottom:6px">` +
    `Sign into Hypersnap · Powered by Hyperpass</div>` +
    `<h2 style="font-size:21px;font-weight:600;margin:0 0 8px">` +
    escHtml(title) + "</h2>" +
    (sub ? `<p style="margin:0 0 14px;opacity:.8">${escHtml(sub)}</p>` : "");

  async function signTyped(provider, custody, td) {
    // Domain chainId is 1; most wallets require the active chain to
    // match before they will sign typed data.
    try {
      const chain = await provider.request({ method: "eth_chainId" });
      if (parseInt(chain, 16) !== 1)
        await provider.request({ method: "wallet_switchEthereumChain",
          params: [{ chainId: "0x1" }] });
    } catch (e) {
      if (e && e.code === 4001) throw plainError(e);
      // Some providers do not expose chain switching; signing below
      // is the authoritative check.
    }
    const accounts = await provider.request({ method: "eth_accounts" })
      .catch(() => []);
    if (accounts && accounts.length &&
        !accounts.some(a =>
          String(a).toLowerCase() === custody.toLowerCase()))
      throw new Error("Your wallet switched accounts. Switch back to " +
        shortAddr(custody) + " and try again.");
    return provider.request({ method: "eth_signTypedData_v4",
      params: [custody, JSON.stringify(td)] });
  }

  async function verifyLanded(node, fid, pubHex, scopeNums, onStatus) {
    const until = Date.now() + 90000;
    for (;;) {
      const { signers } = await node.signers(fid);
      const hit = signers.find(x => x.key === pubHex.toLowerCase());
      if (hit && (!hit.expiresAt || hit.expiresAt * 1000 > Date.now()) &&
          scopeNums.every(s => hit.scopes.includes(s)))
        return hit;
      if (Date.now() > until)
        throw new Error("Permission submitted but not visible on the " +
          "network yet. Reopen sign-in to finish checking; do not " +
          "approve a second time.");
      if (onStatus) onStatus("Waiting for the network to confirm…");
      await sleep(2000);
    }
  }

  async function submitWithRateWait(node, message, onStatus) {
    for (let attempt = 0; ; attempt++) {
      try { return await node.submit(message); }
      catch (e) {
        if (!/rate_limit/i.test(String(e.message || e)) || attempt >= 2 ||
            (e.retryAfterMs && e.retryAfterMs > 120000))
          throw e;
        const until = Date.now() + (e.retryAfterMs || 65000);
        while (Date.now() < until) {
          if (onStatus) onStatus("The network allows one new permission " +
            "per minute. Waiting " +
            Math.ceil((until - Date.now()) / 1000) + "s…");
          await sleep(1000);
        }
      }
    }
  }

  // Core grant: fresh app-local signer, wallet signs KeyAdd +
  // SignedKeyRequest, submit, verify on node. Pending intent is
  // persisted (sessionStorage) so a mobile wallet round-trip that
  // reloads the page resumes instead of minting a second signer.
  async function grant(opts, cfg, ui, ephemeral = false) {
    let transient;
    const persist = (app, value) => {
      if (!ephemeral) writePending(app, value);
    };
    const app = opts.app, node = makeNode(cfg);
    const scopes = opts.scopes && opts.scopes.length
      ? opts.scopes : DEFAULT_SCOPES;
    const scopeNums = scopes.map(s => {
      if (!SCOPE_NUM[s]) throw new Error("unknown scope " + s);
      return SCOPE_NUM[s];
    });
    const ttl = Math.min(90, Math.max(1, opts.durationDays || 30)) * 86400;
    if (opts.forceSwitch) {
      const oldPending = readPending(app);
      if (oldPending) await deleteSigner(app, "pending",
        oldPending.signerPub);
      writePending(app, null);
    }
    let pending = ephemeral ? null : readPending(app);
    if (!pending || pending.app !== app ||
        JSON.stringify(pending.scopes) !== JSON.stringify(scopes) ||
        Date.now() - pending.at > 30 * 60 * 1000) {
      const pair = await A().generateSignerKeyPair();
      if (pair.privateKey.extractable)
        throw new Error("This browser cannot keep a signer key safely.");
      pending = { app, scopes, ttl, at: Date.now(), step: "pick-wallet",
        signerPub: hex(pair.pub), fid: null, custody: null,
        nonce: null, deadline: null, kaSig: null, skrSig: null,
        message: null, tdVersion: 2 };
      if (ephemeral) transient = { privateKey: pair.privateKey, pub: pending.signerPub };
      else await saveSigner({ app, fid: "pending",
        privateKey: pair.privateKey, pub: pending.signerPub,
        scopes, exp: 0, createdAt: Date.now() });
      persist(app, pending);
    }
    const signerRec = transient || await loadSigner(app, "pending", pending.signerPub) ||
      await loadSigner(app, pending.fid, pending.signerPub);
    if (!signerRec || !signerRec.privateKey)
      throw new Error("The signer key for this attempt is gone. " +
        "Close this and start again.");
    const signerPub = unhex(pending.signerPub);

    // Resume a submitted-but-unverified grant without re-signing.
    if (pending.step === "verify" && pending.fid) {
      ui.status("Checking your permission on the network…");
      const hit = await verifyLanded(node, pending.fid, pending.signerPub,
        scopeNums, ui.status);
      return ephemeral ? signerRec : finishGrant(opts, cfg, pending, signerRec, hit);
    }
    // Pending bytes signed before tdVersion 2 used typed data with
    // no EIP712Domain type; MetaMask signed an empty-domain digest.
    // Never resubmit those bytes: keep the signer, re-sign fresh.
    if (pending.message && pending.tdVersion !== 2) {
      pending.step = "sign"; pending.message = null;
      pending.kaSig = pending.skrSig = null;
      persist(app, pending);
    }
    if (pending.step === "submit" && pending.message && pending.fid) {
      ui.status("Sending your permission…");
      try {
        await submitWithRateWait(node, unhex(pending.message), ui.status);
      } catch (e) {
        if (!/rate_limit/i.test(String(e.message || e))) {
          pending.step = "sign"; pending.message = null;
          pending.kaSig = pending.skrSig = null;
          persist(app, pending);
        }
        throw plainError(e, "The network rejected the permission.");
      }
      pending.step = "verify"; persist(app, pending);
      const hit = await verifyLanded(node, pending.fid, pending.signerPub,
        scopeNums, ui.status);
      return ephemeral ? signerRec : finishGrant(opts, cfg, pending, signerRec, hit);
    }

    const wallet = await ui.pickWallet(pending);
    ui.check();
    const provider = wallet.provider;
    ui.status("Connecting your wallet…");
    let accounts;
    try {
      accounts = wallet.kind === "walletconnect"
        ? await provider.enable().catch(() =>
            provider.request({ method: "eth_requestAccounts" }))
        : await provider.request({ method: "eth_requestAccounts" });
    } catch (e) { throw plainError(e, "Wallet connection failed."); }
    const shared = [...new Set((accounts || [])
      .map(a => String(a || "").toLowerCase())
      .filter(a => /^0x[0-9a-f]{40}$/.test(a)))];
    if (!shared.length)
      throw new Error("Your wallet did not share an account.");
    pending.wallet = { kind: wallet.kind, name: wallet.name,
      rdns: wallet.rdns || null };
    persist(app, pending);

    // Account select before any signing prompt. With several
    // accounts shared, look each up and let the user pick the ID;
    // only a custody wallet can approve, others are explained.
    ui.status("Looking up your Hypersnap ID…");
    const candidates = [];
    for (const address of shared) {
      try { candidates.push({ address,
        found: await node.fidForCustody(address) }); }
      catch (e) { candidates.push({ address, error: e }); }
    }
    // Label accounts whose guest pass already lives in this
    // browser for this app: picking one needs no approval at all.
    const localRecs = await listSigners();
    for (const c of candidates) {
      c.reusable = !!(c.found && c.found.fid && localRecs.some(rec =>
        rec &&
        String(rec.fid) === String(c.found.fid) && rec.privateKey &&
        rec.exp > Date.now() && scopesCovered(rec.scopes, scopes)));
    }
    let chosen = candidates.find(c => c.found && c.found.fid);
    if (opts.expectedCustody) {
      // Chooser row tap already selected the account. Never prompt
      // signing for a different shared account behind that choice.
      chosen = candidates.find(c =>
        c.address === String(opts.expectedCustody).toLowerCase() &&
        c.found && c.found.fid &&
        (!opts.expectedFid ||
          String(c.found.fid) === String(opts.expectedFid)));
      if (!chosen)
        throw new Error("Connect the custody wallet (" +
          shortAddr(String(opts.expectedCustody).toLowerCase()) +
          ") for FID " + (opts.expectedFid || "?") +
          ", or go back and tap Use my wallet to choose another " +
          "account. Nothing was approved.");
    } else if (candidates.length > 1) {
      const reusable = candidates.filter(c => c.reusable);
      // Generic wallet door + exactly one reusable guest pass:
      // no account picker, no consent, no wallet signing.
      if (reusable.length === 1 && !opts.forceSwitch)
        chosen = reusable[0];
      else chosen = await ui.pickAccount(candidates, opts.appName || app);
    }
    if (!chosen) {
      const first = candidates[0] || {};
      if (first.error) throw first.error;
      chosen = first;
    }
    const custody = chosen.address;
    const found = chosen.found || {};
    pending.custody = custody;
    persist(app, pending);
    if (!found.fid && found.associatedFid)
      throw new Error("This wallet (" + shortAddr(custody) + ") is " +
        (found.relation === "verified" ? "a verified address" :
          found.relation === "auth" ? "an auth address" :
          "linked") + " for Hypersnap FID " + found.associatedFid +
        (found.username ? " (@" + found.username + ")" : "") +
        ", but it is not that ID's custody wallet. Connect the " +
        "custody wallet (" + shortAddr(found.associatedCustody) +
        ") to approve this permission, or sign in with your passkey " +
        "or seed phrase instead.");
    if (!found.fid)
      throw new Error("Hypersnap does not list this wallet (" +
        shortAddr(custody) + ") as the custody wallet for an ID, " +
        "or as a verified or auth address for one. Nothing was " +
        "approved. Switch to the custody account in your wallet " +
        "and try again, or use your passkey or seed phrase. If " +
        "this wallet just became the custody wallet, wait a minute " +
        "and retry in case the node has not caught up.");
    pending.fid = found.fid;
    persist(app, pending);

    const existingState = ephemeral ? {} : await existingSignerState(app, found.fid,
      custody, scopes, cfg);
    // forceSwitch means "let me choose the account", never "mint a
    // new signer". A chosen account with a live covering guest
    // pass for this app/browser reconnects silently: no consent,
    // no wallet signing, no duplicate KEY_ADD. Only forceRenew
    // (explicit renew) mints fresh.
    if (existingState.covering && !opts.forceRenew) {
      await deleteSigner(app, "pending", pending.signerPub);
      writePending(app, null);
      return existingState.covering;
    }
    const consent = await ui.consent({ ephemeral, ...pending, scopes, ttl,
      appName: opts.appName || app, legacy: found.legacy,
      displayName: found.displayName, username: found.username,
      existingScopes: existingState.existingScopes,
      reason: ephemeral ? null : consentReason(app, found.fid, existingState,
        opts.appName || app) });
    if (!consent) throw new Error("cancelled");
    ui.check();
    if (consent.days) {
      pending.ttl = consent.days * 86400;
      persist(app, pending);
    }

    // Fresh nonce from the node: replayed or stale signatures fail
    // closed, and a retry after a nonce error re-signs once.
    for (let attempt = 0; attempt < 2; attempt++) {
      const { currentUserNonce, signers } = await node.signers(pending.fid);
      const already = signers.find(x =>
        x.key === pending.signerPub.toLowerCase());
      if (already && scopeNums.every(s => already.scopes.includes(s)))
        return ephemeral ? signerRec : finishGrant(opts, cfg, pending, signerRec, already);
      if (already)
        throw new Error("This signer key is already registered with " +
          "different permissions. Close this and start again.");
      // 1000 gasless signer records per FID, expired count. A
      // wallet cannot batch-remove expired records (each removal
      // is its own wallet signature), so name the cleanup path
      // before asking for signatures that cannot land.
      if (signers.length >= 1000)
        throw plainError(new Error("signer limit reached"));
      pending.nonce = Math.max(Math.floor(Date.now() / 1000),
        currentUserNonce + 1, (pending.lastSignedNonce || 0) + 1);
      pending.deadline = H().nowFc() + 86400;
      persist(app, pending);
      const td = H().keyAddTypedData({ fid: pending.fid, signerPub,
        scopes: scopeNums, ttl: pending.ttl, nonce: pending.nonce,
        deadline: pending.deadline });
      try {
        ui.status("Approve in your wallet (1 of 2): add this app's " +
          "permission…");
        pending.lastSignedNonce = pending.nonce;
        persist(app, pending);
        pending.kaSig = await signTyped(provider, custody, td.keyAdd);
        ui.status("Approve in your wallet (2 of 2): confirm the " +
          "permission request…");
        ui.check();
        pending.skrSig = await signTyped(provider, custody,
          td.signedKeyRequest);
      } catch (e) { throw plainError(e, "Wallet signing failed."); }
      ui.check();
      const built = await H().buildKeyAddExternal({ custody,
        signerKey: signerRec.privateKey, signerPub, fid: pending.fid,
        scopes: scopeNums, ttl: pending.ttl, nonce: pending.nonce,
        deadline: pending.deadline, kaSig: pending.kaSig,
        skrSig: pending.skrSig, network: node.network });
      pending.message = hex(built.message);
      pending.tdVersion = 2;
      pending.step = "submit";
      console.info("hyperpass byo submit", { fid: pending.fid,
        custody: shortAddr(custody), signerPub: pending.signerPub,
        scopes: scopeNums, ttl: pending.ttl, nonce: pending.nonce,
        deadline: pending.deadline });
      persist(app, pending);
      ui.status("Sending your permission…");
      try {
        await submitWithRateWait(node, built.message, ui.status);
      } catch (e) {
        if (attempt === 0 && /nonce|replay|already claimed/i
            .test(String(e.message || e))) {
          pending.step = "sign"; pending.message = null;
          pending.kaSig = pending.skrSig = null;
          persist(app, pending);
          continue;
        }
        // Rejected bytes must not resume on retry; re-sign fresh
        // with the same signer (it was never claimed).
        pending.step = "sign"; pending.message = null;
        pending.kaSig = pending.skrSig = null;
        persist(app, pending);
        throw plainError(e, "The network rejected the permission.");
      }
      pending.step = "verify"; persist(app, pending);
      ui.status("Waiting for the network to confirm…");
      const hit = await verifyLanded(node, pending.fid, pending.signerPub,
        scopeNums, ui.status);
      return ephemeral ? signerRec : finishGrant(opts, cfg, pending, signerRec, hit);
    }
    throw new Error("Could not add the permission. Try again.");
  }

  async function finishGrant(opts, cfg, pending, signerRec, hit) {
    const app = opts.app, node = makeNode(cfg);
    const expiresAt = hit.expiresAt ? hit.expiresAt * 1000
      : Date.now() + pending.ttl * 1000;
    await saveSigner({ app, fid: pending.fid, custody: pending.custody,
      privateKey: signerRec.privateKey, pub: pending.signerPub,
      scopes: pending.scopes, exp: expiresAt, createdAt: Date.now(),
      issuedAt: Date.now() });
    await deleteSigner(app, "pending", pending.signerPub);
    let profile = {};
    try { profile = await node.profile(pending.fid); } catch (e) {}
    const sess = { app, fid: pending.fid, custody: pending.custody,
      signerPub: pending.signerPub, scopes: pending.scopes,
      expiresAt, connectedAt: Date.now(),
      wallet: pending.wallet || null, byo: true,
      access: "guest", guestPass: true,
      name: profile.display || profile.username || null,
      displayName: profile.display || profile.username || null,
      handle: profile.username || null,
      pfp: profile.pfp || null, profile };
    const previous = readSession(app);
    writeSession(app, sess);
    writePending(app, null);
    rememberWallet(sess);
    // Wider-scope re-grant for the same ID replaces its signer.
    // Switching to a different wallet ID keeps the previous guest
    // pass remembered (inactive) so switch-back can reconnect
    // silently; only Forget/Revoke deletes that signer. Renew
    // keeps the old signer only long enough to revoke it onchain.
    if (previous && previous.signerPub !== sess.signerPub &&
        String(previous.fid) === String(sess.fid) &&
        !opts.keepOldSigner)
      await deleteSigner(app, previous.fid, previous.signerPub);
    return sess;
  }

  // Existing KEY_ADD proof lives in the app-local signer record +
  // node signer list, not only in the session row. If session
  // storage was cleared, recover the live signer silently when it
  // covers the request; when it covers only some scopes, those
  // scopes are Already allowed and only the new scope is asked.
  // Revoked/expired signers prove nothing and are removed locally.
  async function existingSignerState(app, fid, custody, scopes, cfg) {
    const node = makeNode(cfg);
    // Same browser origin, renamed app id: still this site's
    // guest pass. Signer key lives in this origin's IndexedDB and
    // KEY_ADD scopes bind it; app id is a label the same origin
    // script could always replay. Exact app matches sort first.
    const candidates = (await listSigners()).filter(rec =>
      rec && String(rec.fid) === String(fid) &&
      rec.privateKey && rec.exp > Date.now() &&
      (!scopes.length ||
        scopes.some(scope => scopeCovered(rec.scopes, scope))))
      .sort((a, b) => {
        const cover = rec => scopes.filter(scope =>
          scopeCovered(rec.scopes, scope)).length;
        return (b.app === app) - (a.app === app) ||
          cover(b) - cover(a) || (b.exp || 0) - (a.exp || 0);
      });
    let onchain = null;
    try { onchain = (await node.signers(fid)).signers; }
    catch (e) { onchain = null; } // node hiccup: local proof stands
    const existingScopes = new Set();
    let covering = null;
    for (const rec of candidates) {
      const hit = onchain && onchain.find(x =>
        x.key === String(rec.pub).toLowerCase());
      const fresh = rec.issuedAt &&
        Date.now() - rec.issuedAt < 300000;
      if (onchain && !fresh &&
          (!hit || (hit.expiresAt &&
            hit.expiresAt * 1000 <= Date.now()))) {
        await deleteSigner(rec.app || app, rec.fid, rec.pub);
        const rem = readRemembered(app).find(x =>
          String(x.fid) === String(rec.fid));
        if (rem && rem.signerPub === rec.pub)
          rememberWallet({ ...rem, app }, { signerPub: null,
            expiresAt: 0, lastUsedAt: rem.lastUsedAt || Date.now() });
        continue;
      }
      const effective = scopes.filter(scope =>
        hit && Array.isArray(hit.scopes) && hit.scopes.length
          ? hit.scopes.includes(SCOPE_NUM[scope])
          : scopeCovered(rec.scopes, scope));
      effective.forEach(scope => existingScopes.add(scope));
      if (!covering && scopesCovered(effective, scopes)) {
        const expiresAt = hit && hit.expiresAt
          ? hit.expiresAt * 1000 : rec.exp;
        let profile = {};
        try { profile = await node.profile(fid); } catch (e) {}
        const previous = readSession(app);
        const resolvedCustody = custody || rec.custody ||
          await node.custodyForFid(fid);
        covering = { app, fid: String(fid),
          custody: resolvedCustody ||
            (previous && String(previous.fid) === String(fid)
              ? previous.custody : null),
          signerPub: rec.pub,
          scopes: [...new Set([...(rec.scopes || []), ...scopes])],
          expiresAt,
          connectedAt: previous && previous.signerPub === rec.pub
            ? previous.connectedAt || Date.now() : Date.now(),
          wallet: previous && previous.signerPub === rec.pub
            ? previous.wallet || null : null,
          byo: true, access: "guest", guestPass: true,
          name: profile.display || profile.username || null,
          displayName: profile.display || profile.username || null,
          handle: profile.username || null,
          pfp: profile.pfp || null, profile };
        writeSession(app, covering);
        rememberWallet(covering);
        // Heal older signer records that predate custody/scopes
        // metadata so future silent reuse finds them directly.
        if (!rec.custody || rec.exp !== expiresAt)
          await saveSigner({ ...rec, custody: covering.custody,
            scopes: covering.scopes, exp: expiresAt });
      }
    }
    return { covering, existingScopes: [...existingScopes] };
  }

  // Why approval is being asked again, in plain words. A guest
  // pass is bound to one app id in one browser origin: the signer
  // private key lives in that origin's IndexedDB, so a permission
  // approved in another app/browser cannot be reused here, and an
  // older disconnect (before remembered rows) deleted the signer.
  function consentReason(app, fid, existingState, appName) {
    if (existingState.existingScopes.length)
      return "Some of these are already allowed in this browser. " +
        "Only the new permission needs approval.";
    const rem = readRemembered(app).find(x =>
      String(x.fid) === String(fid));
    if (rem && (!rem.signerPub || !rem.expiresAt ||
        rem.expiresAt <= Date.now()))
      return "Your saved guest pass for " + appName + " in this " +
        "browser is no longer reusable (it expired, was revoked, " +
        "or an older disconnect removed it). Approve once and " +
        "reconnects here stay silent.";
    return "This browser has no reusable guest pass for " + appName +
      " yet. Permissions are per app and per browser, so one you " +
      "approved in another app or browser cannot be reused here. " +
      "Approve once and reconnects here stay silent.";
  }

  function makeUi(opts, cfg) {
    const sh = sheet();
    let cancelled = false;
    const ui = {
      close: () => sh.close(),
      get cancelled() { return cancelled; },
      check() { if (cancelled) throw new Error("cancelled"); },
      status(msg) {
        sh.render(head("Continue to " + (opts.appName || opts.app),
          msg) + btn("hp-byo-cancel", "Cancel", false));
        sh.on("#hp-byo-cancel", "click", () => {
          cancelled = true; sh.close();
        });
      },
      async pickWallet(pending) {
        const injected = await discoverInjected();
        const wc = { ...((cfg && cfg.walletConnect) || {}),
          ...(opts.walletConnect || {}) };
        const hasWc = !!(wc.projectId || wc.createProvider);
        return new Promise((resolve, reject) => {
          const rows = injected.map((w, i) =>
            btn("hp-byo-w" + i, w.name, i === 0)).join("");
          sh.render(head("Use your own wallet",
            "Your wallet approves a scoped, expiring permission for " +
            (opts.appName || opts.app) + ". It never shares your seed " +
            "phrase or custody key.") + rows +
            (hasWc ? btn("hp-byo-wc", "WalletConnect", !injected.length)
              : "") +
            (!injected.length && !hasWc
              ? `<p style="opacity:.8">No browser wallet found. Install ` +
                `one, or open this page in your wallet's browser.</p>`
              : "") +
            btn("hp-byo-cancel", "Cancel", false));
          injected.forEach((w, i) =>
            sh.on("#hp-byo-w" + i, "click", () => resolve(w)));
          sh.on("#hp-byo-cancel", "click", () => {
            cancelled = true; sh.close(); reject(new Error("cancelled"));
          });
          if (hasWc) sh.on("#hp-byo-wc", "click", async () => {
            ui.status("Preparing WalletConnect…");
            try {
              const provider = await walletConnectProvider(opts, cfg,
                uri => {
                  // Mobile return: the pairing URI opens the wallet
                  // app; pending intent survives the round-trip in
                  // sessionStorage and the sheet resumes on return.
                  sh.render(head("Continue in your wallet",
                    "Open your wallet app to approve the connection, " +
                    "then come back here.") +
                    `<a href="${escHtml(uri)}" style="display:block;` +
                    `text-align:center;margin:8px 0;padding:13px 18px;` +
                    `border-radius:999px;background:#1a73e8;color:#fff;` +
                    `text-decoration:none;font-weight:500">` +
                    `Open wallet app</a>` +
                    (window.qrcode ? `<div id="hp-byo-qr" style="background:#fff;padding:12px;border-radius:12px;max-width:240px;margin:12px auto"></div>` : "") +
                    `<p style="word-break:break-all;font-size:12px;` +
                    `opacity:.65">${escHtml(uri)}</p>` +
                    btn("hp-byo-copy-uri", "Copy WalletConnect link", false) +
                    btn("hp-byo-cancel", "Cancel", false));
                  try {
                    const qrEl = sh.card.querySelector("#hp-byo-qr");
                    if (qrEl && window.qrcode) {
                      const qr = window.qrcode(0, "M");
                      qr.addData(uri); qr.make();
                      qrEl.innerHTML = qr.createSvgTag(
                        { cellSize: 4, margin: 8, scalable: true });
                    }
                  } catch (e) {}
                  sh.on("#hp-byo-copy-uri", "click", async e => {
                    try { await navigator.clipboard.writeText(uri);
                      e.target.textContent = "Copied"; } catch (err) {}
                  });
                  sh.on("#hp-byo-cancel", "click", () => {
                    cancelled = true; sh.close();
                    reject(new Error("cancelled"));
                  });
                });
              resolve({ kind: "walletconnect", name: "WalletConnect",
                rdns: null, provider });
            } catch (e) { reject(plainError(e,
              "WalletConnect could not start.")); }
          });
        });
      },
      pickAccount(candidates, appName) {
        return new Promise((resolve, reject) => {
          const rows = candidates.map((c, i) => {
            const f = c.found || {};
            const label = f.fid
              ? (f.displayName || f.username || "Hypersnap ID") +
                " · FID " + f.fid + " · " + shortAddr(c.address) +
                (c.reusable
                  ? " · already allowed here, no approval needed" : "")
              : c.error
              ? shortAddr(c.address) +
                " · could not check this account, try again"
              : f.associatedFid
              ? shortAddr(c.address) + " · linked to FID " +
                f.associatedFid + ", not its custody wallet"
              : shortAddr(c.address) +
                " · not listed as a custody wallet";
            return btn("hp-byo-acct" + i, label, !!f.fid && i ===
              candidates.findIndex(x => x.found && x.found.fid))
              .replace("<button", "<button" +
                (f.fid ? "" : " disabled aria-disabled=\"true\""));
          }).join("");
          sh.render(head("Choose an account",
            "Your wallet shared more than one account. Pick the ID " +
            "to continue to " + appName + ". Nothing is signed yet.") +
            rows + btn("hp-byo-cancel", "Cancel", false));
          candidates.forEach((c, i) => {
            if (c.found && c.found.fid)
              sh.on("#hp-byo-acct" + i, "click", () => resolve(c));
          });
          sh.on("#hp-byo-cancel", "click", () => {
            cancelled = true; sh.close(); reject(new Error("cancelled"));
          });
        });
      },
      confirmRevoke(sess) {
        return new Promise(resolve => {
          sh.render(head("Revoke permission?",
            (sess.displayName || sess.name || "Hypersnap ID") +
            " · FID " + sess.fid + " · wallet " +
            shortAddr(sess.custody)) +
            `<p style="margin:0 0 8px">` +
            escHtml(opts.appName || opts.app) +
            ` will no longer be able to:</p>` +
            `<ul style="margin:0 0 12px;padding-left:20px">` +
            (sess.scopes || []).map(s => "<li>" +
              escHtml(SCOPE_WORDS[s] || s) + "</li>").join("") +
            `</ul><p style="opacity:.8;margin:0 0 14px">` +
            `Your wallet signs one typed KeyRemove message. ` +
            `This does not move custody or ask for a seed phrase.</p>` +
            btn("hp-byo-revoke", "Revoke permission", true) +
            btn("hp-byo-cancel", "Cancel", false));
          sh.on("#hp-byo-revoke", "click", () => resolve(true));
          sh.on("#hp-byo-cancel", "click", () => {
            cancelled = true; sh.close(); resolve(false);
          });
        });
      },
      consent(p) {
        return new Promise(resolve => {
          if (p.ephemeral) {
            sh.render(head("Edit public profile", "FID " + p.fid + " · " + shortAddr(p.custody)) +
              "<p>Approve a separate profile-only key for this save on " +
              escHtml(location.host) + ". The network records a one-day permission. " +
              "Hyperpass keeps the key in memory for this save only. Your posting permission stays unchanged.</p>" +
              btn("hp-byo-allow", "Approve with wallet", true) +
              btn("hp-byo-cancel", "Cancel", false));
            sh.on("#hp-byo-allow", "click", () => resolve({ days: 1 }));
            sh.on("#hp-byo-cancel", "click", () => resolve(false));
            return;
          }
          let days = [1, 7, 30].includes(Math.round(p.ttl / 86400))
            ? Math.round(p.ttl / 86400) : 30;
          const already = new Set(p.existingScopes || []);
          const render = () => {
            sh.render(head("Continue to " + p.appName,
              (p.displayName || p.username
                ? "Signed in as " + (p.displayName || p.username) + " · "
                : "") + "FID " + p.fid + " · wallet " +
              shortAddr(p.custody)) +
              (p.reason ? `<p style="opacity:.8;margin:0 0 10px">` +
                escHtml(p.reason) + `</p>` : "") +
              `<p style="margin:0 0 8px">` + escHtml(p.appName) +
              ` is asking for a guest pass to:</p>` +
              `<ul style="margin:0 0 12px;padding-left:20px">` +
              p.scopes.map(s => "<li>" +
                escHtml(SCOPE_WORDS[s] || s) +
                (already.has(s)
                  ? ` <span style="opacity:.65">· Already allowed</span>`
                  : "") + "</li>").join("") + "</ul>" +
              `<p style="margin:0 0 8px;font-weight:500">Allow for</p>` +
              `<div role="group" aria-label="Permission duration" ` +
              `style="display:flex;gap:8px;margin:0 0 14px">` +
              [1, 7, 30].map(d =>
                `<button id="hp-byo-days${d}" aria-pressed="${d === days}" ` +
                `style="flex:1;padding:10px 6px;border-radius:999px;` +
                `font:inherit;font-weight:500;cursor:pointer;` +
                (d === days
                  ? "background:#1a73e8;color:#fff;border:1px solid transparent"
                  : "background:transparent;color:inherit;border:1px solid #8886") +
                `">${d} day${d === 1 ? "" : "s"}</button>`).join("") +
              `</div>` +
              `<p style="opacity:.8;margin:0 0 14px">` + days +
              ` day${days === 1 ? "" : "s"}, without asking again. ` +
              `This browser gets a scoped signer only: no passkey, ` +
              `no encrypted backup, no custody key. Your wallet signs ` +
              `two typed messages naming exactly this permission. ` +
              `No seed phrase. Revoke anytime.</p>` +
              btn("hp-byo-allow", "Allow", true) +
              btn("hp-byo-cancel", "Cancel", false));
            [1, 7, 30].forEach(d => sh.on("#hp-byo-days" + d,
              "click", () => { days = d; render(); }));
            sh.on("#hp-byo-allow", "click", () => resolve({ days }));
            sh.on("#hp-byo-cancel", "click", () => {
              cancelled = true; sh.close(); resolve(false);
            });
          };
          render();
        });
      },
    };
    return ui;
  }

  async function connectWallet(opts, cfg) {
    opts = { ...opts, app: opts.app || location.hostname };
    const initialSess = readSession(opts.app);
    const scopes = opts.scopes && opts.scopes.length ? opts.scopes
      : Array.isArray(opts.scopes) && initialSess &&
          (initialSess.scopes || []).length ? initialSess.scopes
      : DEFAULT_SCOPES;
    // Silent reuse: a live KEY_ADD signer covering the scopes is
    // enough, even near expiry and even if session storage was
    // cleared. No consent sheet, no wallet prompt, no second
    // KEY_ADD. A stale pending attempt never blocks reuse.
    if (!opts.forceRenew && !opts.forceSwitch) {
      const sess = initialSess;
      let state = null;
      if (opts.expectedFid && opts.expectedCustody)
        state = await existingSignerState(opts.app, opts.expectedFid,
          opts.expectedCustody, scopes, cfg);
      else if (sess && sess.expiresAt > Date.now() &&
          scopesCovered(sess.scopes, scopes))
        state = await existingSignerState(opts.app, sess.fid,
          sess.custody, scopes, cfg);
      else {
        // Remembered wallet rows for this app, most recent first,
        // then any covering signer record in this origin. A live
        // covering guest pass reconnects silently even when a
        // different identity is active or several FIDs have signer
        // records here; account choice was already made when the
        // row was remembered, and Switch remains explicit.
        const remembered = readAllRemembered().filter(x =>
          scopesCovered(x.scopes, scopes) &&
          (!x.expiresAt || x.expiresAt > Date.now()));
        for (const rem of remembered) {
          state = await existingSignerState(opts.app, rem.fid,
            rem.custody, scopes, cfg);
          if (state.covering) break;
        }
        if (!state || !state.covering) {
          const records = (await listSigners()).filter(rec =>
            rec &&
            String(rec.fid) !== "pending" && rec.privateKey &&
            rec.exp > Date.now() && scopesCovered(rec.scopes, scopes))
            .sort((a, b) => (b.issuedAt || b.createdAt || 0) -
              (a.issuedAt || a.createdAt || 0));
          for (const rec of records) {
            state = await existingSignerState(opts.app, rec.fid,
              rec.custody, scopes, cfg);
            if (state.covering) break;
          }
        }
      }
      if (state && state.covering) {
        const pending = readPending(opts.app);
        if (pending && pending.signerPub !== state.covering.signerPub)
          await deleteSigner(opts.app, "pending", pending.signerPub);
        writePending(opts.app, null);
        return state.covering;
      }
      if (opts.silentOnly) return null;
    } else if (opts.silentOnly) return null;
    const ui = makeUi(opts, cfg);
    try {
      const out = await grant(opts, cfg, ui);
      ui.close();
      return out;
    } catch (e) {
      ui.close();
      if (String(e.message) === "cancelled")
        throw new Error("cancelled");
      throw e;
    }
  }

  async function revokeWalletSigner(opts, cfg) {
    opts = { ...opts, app: opts.app || location.hostname };
    const sess = readSession(opts.app);
    if (!sess) throw new Error("No wallet permission to revoke.");
    const rec = await loadSigner(opts.app, sess.fid, sess.signerPub);
    if (!rec || !rec.privateKey)
      throw new Error("Signer key not found in this browser.");
    const ui = makeUi({ ...opts, appName: opts.appName || opts.app }, cfg);
    try {
      const confirmed = await ui.confirmRevoke(sess);
      if (!confirmed) throw new Error("cancelled");
      const wallet = await ui.pickWallet(null);
      ui.check();
      ui.status("Connecting your wallet…");
      const accounts = wallet.kind === "walletconnect"
        ? await wallet.provider.enable().catch(() =>
            wallet.provider.request({ method: "eth_requestAccounts" }))
        : await wallet.provider.request({ method: "eth_requestAccounts" });
      const shared = [...new Set((accounts || [])
        .map(a => String(a || "").toLowerCase()))];
      let custody = shared.find(a =>
        a === String(sess.custody).toLowerCase());
      if (!custody && shared.length > 1) {
        const node0 = makeNode(cfg);
        const candidates = [];
        for (const address of shared) {
          try { candidates.push({ address,
            found: await node0.fidForCustody(address) }); }
          catch (e) { candidates.push({ address, error: e }); }
        }
        const chosen = await ui.pickAccount(candidates,
          opts.appName || opts.app);
        custody = chosen.address;
      }
      if (custody !== String(sess.custody).toLowerCase())
        throw new Error("Connect the wallet that owns this ID (" +
          shortAddr(sess.custody) + ") to revoke.");
      const node = makeNode(cfg);
      const key = unhex(sess.signerPub);
      // KEY_REMOVE shares the per-FID nonce with KEY_ADD and is
      // unlimited itself. A stale nonce (another client moved it)
      // re-signs once with a fresh one instead of failing.
      let lastNonce = 0;
      for (let attempt = 0; ; attempt++) {
        const { currentUserNonce } = await node.signers(sess.fid);
        const nonce = Math.max(Math.floor(Date.now() / 1000),
          currentUserNonce + 1, lastNonce + 1);
        lastNonce = nonce;
        const deadline = H().nowFc() + 86400;
        ui.status("Approve in your wallet: remove this app's permission…");
        const sig = await signTyped(wallet.provider, custody,
          H().keyRemoveTypedData({ fid: sess.fid, key, nonce, deadline }));
        const built = await H().buildKeyRemoveExternal({
          signerKey: rec.privateKey, signerPub: key, fid: sess.fid, key,
          nonce, deadline, sig, network: node.network });
        ui.status("Sending the removal…");
        try {
          await submitWithRateWait(node, built.message, ui.status);
          break;
        } catch (e) {
          if (attempt < 1 && /nonce|replay/i.test(
              String(e.message || e))) continue;
          throw e;
        }
      }
      // Verify from the node: the signer must be gone or expired.
      const until = Date.now() + 60000;
      for (;;) {
        const { signers } = await node.signers(sess.fid);
        const hit = signers.find(x =>
          x.key === sess.signerPub.toLowerCase());
        if (!hit || (hit.expiresAt && hit.expiresAt * 1000 <= Date.now()))
          break;
        if (Date.now() > until)
          throw new Error("Removal submitted but the network still " +
            "shows the permission. Check again in a minute.");
        ui.status("Waiting for the network to confirm removal…");
        await sleep(2000);
      }
      await deleteSigner(opts.app, sess.fid, sess.signerPub);
      writeSession(opts.app, null);
      writePending(opts.app, null);
      rememberWallet(sess, { signerPub: null, expiresAt: 0,
        lastUsedAt: Date.now() });
      ui.close();
      return { revoked: true, fid: sess.fid };
    } catch (e) { ui.close(); throw plainError(e, "Revoke failed."); }
  }

  async function renewWalletSigner(opts, cfg) {
    // Renewal is a fresh signer + KEY_ADD (a claimed key can never be
    // re-added), then revoke of the old signer so two live
    // permissions do not pile up. Old-key revoke failure is reported,
    // not hidden: the old permission then expires on its ttl.
    const app = opts.app || location.hostname;
    const old = readSession(app);
    const sess = await connectWallet(
      { ...opts, app, forceRenew: true, keepOldSigner: true }, cfg);
    if (old && old.signerPub !== sess.signerPub) {
      try {
        writeSession(app, old);
        await revokeWalletSigner({ ...opts, app }, cfg);
        writeSession(app, sess);
        return { ...sess, oldRevoked: true };
      } catch (e) {
        writeSession(app, sess);
        return { ...sess, oldRevoked: false,
          oldRevokeError: String(e.message || e),
          oldExpiresAt: old.expiresAt };
      }
    }
    return sess;
  }

  // Silent actions with the app-local signer. Scope-checked locally;
  // the node is authoritative.
  async function walletRequest(req, cfg) {
    const app = req.app || location.hostname;
    const sess = readSession(app);
    if (!sess) throw new Error("Not connected with a wallet. " +
      "Call Hyperpass.connectWallet first.");
    if (!scopeCovered(sess.scopes, req.type))
      throw new Error("This permission does not cover " + req.type + ".");
    if (sess.expiresAt <= Date.now())
      throw new Error("This permission expired. Reconnect your wallet.");
    const rec = await loadSigner(app, sess.fid, sess.signerPub);
    if (!rec || !rec.privateKey)
      throw new Error("Signer key not found in this browser.");
    const node = makeNode(cfg);
    const base = { signerSeed: rec.privateKey,
      signerPub: unhex(sess.signerPub), fid: sess.fid,
      network: node.network };
    let built;
    if (req.type === "cast.publish")
      built = await H().buildCast({ ...base, text: req.text,
        parentFid: req.parentFid, parentHash: req.parentHash,
        parentUrl: req.parentUrl, embedUrl: req.embedUrl,
        quoteFid: req.quoteFid, quoteHash: req.quoteHash });
    else if (req.type === "cast.remove")
      built = await H().buildCastRemove({ ...base,
        targetHash: req.targetHash });
    else if (req.type === "reaction.like" || req.type === "reaction.recast")
      built = await H().buildReaction({ ...base,
        reactionType: req.type === "reaction.recast" ? 2 : 1,
        targetFid: req.targetFid, targetHash: req.targetHash });
    else if (req.type === "reaction.remove")
      built = await H().buildReaction({ ...base,
        reactionType: req.reactionType || 1,
        targetFid: req.targetFid, targetHash: req.targetHash,
        remove: true });
    else if (req.type === "link.follow" || req.type === "link.unfollow")
      built = await H().buildLink({ ...base, targetFid: req.targetFid,
        remove: req.type === "link.unfollow" });
    else if (req.type === "profile.update") {
      const types = { pfp: 1, display: 2, bio: 3, url: 5, username: 6 };
      built = await H().buildUserData({ ...base,
        userDataType: types[req.field] || req.userDataType,
        value: req.value });
    } else throw new Error("unsupported wallet request " + req.type);
    const out = await node.submit(built.message);
    return { ...out, hash: hex(built.hash), fid: sess.fid };
  }

  // The key for one edit never enters the app signer store or pending queue.
  async function saveWalletProfile(opts, cfg, changes, progress) {
    const app = opts.app, active = readSession(app);
    const types = { display: 2, pfp: 1, bio: 3, url: 5 };
    if (!active || !active.custody || String(active.fid) !== String(opts.fid))
      throw new Error("Reconnect the same wallet account before editing.");
    const checkActive = () => {
      const now = readSession(app);
      if (!now || now.signerPub !== active.signerPub ||
          String(now.fid) !== String(active.fid) || now.custody !== active.custody ||
          !opts.current()) throw new Error("Account changed. Reopen your profile.");
    };
    const request = { app, appName: "Edit public profile", forceRenew: true,
      expectedCustody: active.custody, expectedFid: active.fid,
      scopes: ["profile.update"], durationDays: 1, walletConnect: opts.walletConnect };
    const ui = makeUi(request, cfg);
    const node = makeNode(cfg);
    try {
      const signer = await grant(request, cfg, ui, true);
      ui.check();
      ui.close();
      for (const [field, value] of changes) {
        if (!Object.hasOwn(types, field)) throw new Error("Unsupported profile field.");
        checkActive();
        const built = await H().buildUserData({ network: node.network,
          signerSeed: signer.privateKey, signerPub: unhex(signer.pub),
          fid: active.fid, userDataType: types[field], value });
        await submitWithRateWait({ submit(message) {
          checkActive();
          return node.submit(message);
        } }, built.message, msg => progress(msg));
        progress("Saved " + field + "…", field, value);
      }
      checkActive();
      const profile = { ...active.profile, ...opts.saved, ...Object.fromEntries(changes) };
      const updated = { ...active, profile, name: profile.display,
        displayName: profile.display, pfp: profile.pfp || null };
      writeSession(app, updated);
      rememberWallet(updated);
      return updated;
    } finally { ui.close(); }
  }

  window.HyperpassBYO = { saveWalletProfile, connectWallet, revokeWalletSigner,
    renewWalletSigner, walletRequest,
    walletSession: app => readSession(app || location.hostname),
    rememberedWalletAccounts: app =>
      readRemembered(app || location.hostname),
    // Disconnect = end active session only. Remembered identity +
    // scoped signer stay for one-tap silent reconnect from the
    // chooser. Forget (below) and Revoke are the explicit deletes.
    disconnectWallet: async (app, knownSess) => {
      app = app || location.hostname;
      // Pill Disconnect clears jars synchronously and runs this
      // cleanup in the background with the disconnected session.
      // If a fast reconnect stored a new session/pending intent,
      // deleting it would disconnect the user again; only clear
      // state that is still the old one.
      const current = readSession(app);
      const stale = knownSess && current &&
        (current.signerPub !== knownSess.signerPub ||
         (current.connectedAt || 0) > (knownSess.connectedAt || 0));
      const sess = stale ? knownSess : (current || knownSess);
      if (sess) rememberWallet({ ...sess, app });
      const pending = readPending(app);
      if (pending && (!knownSess ||
          pending.signerPub === knownSess.signerPub ||
          (pending.at || 0) <= (knownSess.connectedAt || 0))) {
        await deleteSigner(app, "pending", pending.signerPub);
        const nowPending = readPending(app);
        if (nowPending &&
            nowPending.signerPub === pending.signerPub)
          writePending(app, null);
      }
      const now = readSession(app);
      if (!stale && (!now || !knownSess ||
          now.signerPub === knownSess.signerPub))
        writeSession(app, null);
    },
    forgetWallet: async (app, knownSess) => {
      app = app || location.hostname;
      const sess = readSession(app) || knownSess;
      const fid = sess && sess.fid;
      // Forget means this device, every app-id label on this
      // origin: signer keys + remembered rows for the account.
      const records = (await listSigners()).filter(rec => rec &&
        fid && String(rec.fid) === String(fid));
      for (const rec of records)
        await deleteSigner(rec.app || app, rec.fid, rec.pub);
      if (sess && sess.signerPub)
        await deleteSigner(sess.app || app, sess.fid, sess.signerPub);
      try {
        for (let i = localStorage.length - 1; i >= 0; i--) {
          const key = localStorage.key(i) || "";
          if (!key.startsWith("hyperpass-byo-remembered:")) continue;
          const list = JSON.parse(localStorage.getItem(key) || "[]")
            .filter(x => !fid || String(x.fid) !== String(fid));
          if (list.length) localStorage.setItem(key,
            JSON.stringify(list));
          else localStorage.removeItem(key);
        }
      } catch (e) {}
      if (!sess || !readSession(app) ||
          String(readSession(app).fid) === String(fid))
        writeSession(app, null);
      writePending(app, null);
      return { forgotten: true, fid: fid || null };
    },
    discoverInjected, _internals: { readPending, loadSigner, listSigners, makeNode } };
})();
