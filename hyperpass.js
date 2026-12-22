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
  // Code-delivery trust: SHA-256 of the signer page this SDK release
  // expects. SRI pins this SDK in the app page; this pins the signer
  // page the SDK opens. A host serving tampered signer code fails
  // verification and the popup never opens. Self-hosters set their
  // own via configure({ authHash }); null disables for local dev.
  let authHash = "bc2469df1ad5d992a5c69cab6c3bbf92ee028f74eaf4291592760e2c30fbf610";
  let authVerified = null;
  // Signed release manifest, off by default on the dev channel.
  // configure({ manifestKey: "<base64 raw Ed25519 public key>" })
  // turns on enforcement: SDK fetches
  // /.well-known/hyperpass-manifest.json from the signer origin,
  // verifies the Ed25519 signature, and requires the signer page
  // hash to match the manifest. Release key never lives on server.
  let manifestKey = null;
  async function verifySignerPage() {
    if (!authHash) return true;
    if (authVerified === origin) return true;
    let expected = authHash;
    if (manifestKey) {
      const mr = await fetch(origin + "/.well-known/hyperpass-manifest.json",
        { cache: "no-store" });
      if (!mr.ok) throw new Error("release manifest unreachable");
      const m = await mr.json();
      if (!m.sig) throw new Error("release manifest unsigned");
      const canonical = JSON.stringify(
        { version: m.version, files: m.files, issued: m.issued },
        ["files", "issued", "version"]);
      const pub = await crypto.subtle.importKey("raw",
        Uint8Array.from(atob(manifestKey), c => c.charCodeAt(0)),
        { name: "Ed25519" }, false, ["verify"]);
      const ok = await crypto.subtle.verify("Ed25519", pub,
        Uint8Array.from(atob(m.sig), c => c.charCodeAt(0)),
        new TextEncoder().encode(canonical));
      if (!ok) throw new Error("release manifest signature invalid");
      expected = (m.files["auth.html"] || "").replace("sha256:", "");
    }
    // Code assets are no-store, but a stale edge/browser copy can
    // still answer once after a deploy. On mismatch, retry once
    // cache-busted before refusing: stale-cache mismatch must not
    // strand the user until a hard refresh. A real tamper still
    // fails both fetches and refuses.
    let hex = "";
    for (let attempt = 0; attempt < 2; attempt++) {
      const r = await fetch(origin + "/auth" +
        (attempt ? "?v=" + Date.now() : ""), { cache: "no-store" });
      if (!r.ok) throw new Error("signer page unreachable");
      const buf = await r.arrayBuffer();
      const digest = await crypto.subtle.digest("SHA-256", buf);
      hex = [...new Uint8Array(digest)]
        .map(b => b.toString(16).padStart(2, "0")).join("");
      if (hex === expected) break;
    }
    if (hex !== expected)
      throw new Error("signer page hash mismatch, refusing to open. " +
        "Reload the page to get the current version.");
    authVerified = origin;
    return true;
  }
  const MARK_SVG = "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 1024 1024\" width=\"24\" height=\"24\" aria-hidden=\"true\" focusable=\"false\">\n  <path d=\"M 254 161 L 247 167 L 241 175 L 236 187 L 235 202 L 237 212 L 244 225 L 253 234 L 267 241 L 267 313 L 270 321 L 339 389 L 345 391 L 371 392 L 372 394 L 373 408 L 376 421 L 387 451 L 384 452 L 376 451 L 360 452 L 303 451 L 285 452 L 220 386 L 225 373 L 225 357 L 221 345 L 213 334 L 207 329 L 198 324 L 188 321 L 174 321 L 169 322 L 156 328 L 146 337 L 139 349 L 136 364 L 138 378 L 143 389 L 154 401 L 167 408 L 183 410 L 197 407 L 200 405 L 203 405 L 272 474 L 276 476 L 406 476 L 419 489 L 435 501 L 432 509 L 432 513 L 425 537 L 277 537 L 272 539 L 202 609 L 190 604 L 172 604 L 168 605 L 159 609 L 153 613 L 143 624 L 139 632 L 137 639 L 137 657 L 139 664 L 143 672 L 153 683 L 165 690 L 172 692 L 189 692 L 199 689 L 210 682 L 218 673 L 223 663 L 225 656 L 225 640 L 220 626 L 284 562 L 419 564 L 404 621 L 346 622 L 339 624 L 277 685 L 269 694 L 267 700 L 266 783 L 264 783 L 253 789 L 243 799 L 237 811 L 235 821 L 235 829 L 237 839 L 243 851 L 253 861 L 264 867 L 271 869 L 288 869 L 298 866 L 306 861 L 318 848 L 321 842 L 324 831 L 324 819 L 321 808 L 318 802 L 311 793 L 303 787 L 292 782 L 292 706 L 351 647 L 397 648 L 393 667 L 388 683 L 387 691 L 371 750 L 372 763 L 375 769 L 382 776 L 387 779 L 396 781 L 498 781 L 498 615 L 500 609 L 504 605 L 508 603 L 515 603 L 519 605 L 523 609 L 525 614 L 525 781 L 626 781 L 633 780 L 641 776 L 647 770 L 650 765 L 652 759 L 652 751 L 626 651 L 627 647 L 672 647 L 731 706 L 731 781 L 729 783 L 721 786 L 714 791 L 709 796 L 703 805 L 699 817 L 699 833 L 701 840 L 709 854 L 714 859 L 725 866 L 735 869 L 752 869 L 759 867 L 767 863 L 771 860 L 781 849 L 787 835 L 788 821 L 786 811 L 779 798 L 770 789 L 756 782 L 756 699 L 752 691 L 684 624 L 677 622 L 620 622 L 618 620 L 617 612 L 615 608 L 614 600 L 605 568 L 605 562 L 739 562 L 803 627 L 798 640 L 798 657 L 801 666 L 808 677 L 814 683 L 820 687 L 829 691 L 833 692 L 851 692 L 855 691 L 864 687 L 870 683 L 877 676 L 884 664 L 886 657 L 886 639 L 884 632 L 877 620 L 870 613 L 855 605 L 851 604 L 834 604 L 821 609 L 751 539 L 747 537 L 597 536 L 588 501 L 604 489 L 617 476 L 747 476 L 750 475 L 820 405 L 823 405 L 829 408 L 840 410 L 855 408 L 866 403 L 870 400 L 880 389 L 885 378 L 887 365 L 885 352 L 881 343 L 871 331 L 862 325 L 849 321 L 835 321 L 827 323 L 813 331 L 808 336 L 801 347 L 798 357 L 798 373 L 803 387 L 789 402 L 737 452 L 672 451 L 671 452 L 647 451 L 636 452 L 634 450 L 639 442 L 646 424 L 650 407 L 652 391 L 677 391 L 684 389 L 739 335 L 754 319 L 756 313 L 757 240 L 767 236 L 778 226 L 781 222 L 787 208 L 788 201 L 787 188 L 785 182 L 779 171 L 770 162 L 759 156 L 753 154 L 741 153 L 730 155 L 721 159 L 709 169 L 703 178 L 699 191 L 699 205 L 701 213 L 705 221 L 713 231 L 718 235 L 731 241 L 731 307 L 730 309 L 672 366 L 651 365 L 647 344 L 641 327 L 634 313 L 621 294 L 615 287 L 600 273 L 579 259 L 559 250 L 536 244 L 516 242 L 493 243 L 470 248 L 456 253 L 444 259 L 428 269 L 417 278 L 406 289 L 390 311 L 379 334 L 373 356 L 373 361 L 371 366 L 351 366 L 292 308 L 293 240 L 295 240 L 306 234 L 316 224 L 321 215 L 324 204 L 324 192 L 321 181 L 316 172 L 310 165 L 300 158 L 293 155 L 281 153 L 270 154 L 261 157 Z M 741 805 L 749 806 L 755 809 L 759 813 L 763 821 L 763 828 L 760 836 L 752 843 L 746 845 L 740 845 L 733 842 L 726 835 L 724 830 L 724 820 L 726 815 L 733 808 Z M 278 805 L 286 806 L 290 808 L 296 814 L 299 820 L 299 830 L 296 836 L 290 842 L 282 845 L 277 845 L 269 842 L 263 836 L 260 829 L 260 821 L 263 814 L 271 807 Z M 840 628 L 848 629 L 854 632 L 859 638 L 862 646 L 861 654 L 857 661 L 852 665 L 844 668 L 836 667 L 829 663 L 823 654 L 822 648 L 823 642 L 825 638 L 832 631 Z M 179 628 L 187 629 L 191 631 L 198 638 L 200 643 L 200 654 L 198 658 L 191 665 L 183 668 L 175 667 L 169 664 L 163 657 L 161 651 L 161 645 L 165 636 L 169 632 Z M 836 346 L 847 346 L 852 348 L 859 355 L 861 359 L 862 367 L 859 375 L 854 381 L 846 385 L 838 385 L 833 383 L 827 378 L 823 371 L 822 364 L 825 355 L 832 348 Z M 187 346 L 191 348 L 198 355 L 200 360 L 200 371 L 196 378 L 191 382 L 184 385 L 177 385 L 172 383 L 165 377 L 161 369 L 161 362 L 164 355 L 169 349 L 175 346 L 181 345 Z M 740 178 L 746 178 L 754 181 L 760 187 L 763 194 L 763 202 L 759 210 L 752 216 L 745 218 L 737 217 L 733 215 L 726 208 L 724 203 L 724 193 L 726 188 L 733 181 Z M 277 178 L 282 178 L 290 181 L 296 187 L 299 193 L 299 203 L 296 209 L 288 216 L 281 218 L 274 217 L 268 214 L 263 209 L 260 202 L 260 194 L 263 187 L 269 181 Z\" fill=\"#ffffff\" fill-rule=\"evenodd\"/>\n</svg>";
  const MARK_SVG_INVERSE = "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 1024 1024\" width=\"24\" height=\"24\" aria-hidden=\"true\" focusable=\"false\">\n  <path d=\"M 254 161 L 247 167 L 241 175 L 236 187 L 235 202 L 237 212 L 244 225 L 253 234 L 267 241 L 267 313 L 270 321 L 339 389 L 345 391 L 371 392 L 372 394 L 373 408 L 376 421 L 387 451 L 384 452 L 376 451 L 360 452 L 303 451 L 285 452 L 220 386 L 225 373 L 225 357 L 221 345 L 213 334 L 207 329 L 198 324 L 188 321 L 174 321 L 169 322 L 156 328 L 146 337 L 139 349 L 136 364 L 138 378 L 143 389 L 154 401 L 167 408 L 183 410 L 197 407 L 200 405 L 203 405 L 272 474 L 276 476 L 406 476 L 419 489 L 435 501 L 432 509 L 432 513 L 425 537 L 277 537 L 272 539 L 202 609 L 190 604 L 172 604 L 168 605 L 159 609 L 153 613 L 143 624 L 139 632 L 137 639 L 137 657 L 139 664 L 143 672 L 153 683 L 165 690 L 172 692 L 189 692 L 199 689 L 210 682 L 218 673 L 223 663 L 225 656 L 225 640 L 220 626 L 284 562 L 419 564 L 404 621 L 346 622 L 339 624 L 277 685 L 269 694 L 267 700 L 266 783 L 264 783 L 253 789 L 243 799 L 237 811 L 235 821 L 235 829 L 237 839 L 243 851 L 253 861 L 264 867 L 271 869 L 288 869 L 298 866 L 306 861 L 318 848 L 321 842 L 324 831 L 324 819 L 321 808 L 318 802 L 311 793 L 303 787 L 292 782 L 292 706 L 351 647 L 397 648 L 393 667 L 388 683 L 387 691 L 371 750 L 372 763 L 375 769 L 382 776 L 387 779 L 396 781 L 498 781 L 498 615 L 500 609 L 504 605 L 508 603 L 515 603 L 519 605 L 523 609 L 525 614 L 525 781 L 626 781 L 633 780 L 641 776 L 647 770 L 650 765 L 652 759 L 652 751 L 626 651 L 627 647 L 672 647 L 731 706 L 731 781 L 729 783 L 721 786 L 714 791 L 709 796 L 703 805 L 699 817 L 699 833 L 701 840 L 709 854 L 714 859 L 725 866 L 735 869 L 752 869 L 759 867 L 767 863 L 771 860 L 781 849 L 787 835 L 788 821 L 786 811 L 779 798 L 770 789 L 756 782 L 756 699 L 752 691 L 684 624 L 677 622 L 620 622 L 618 620 L 617 612 L 615 608 L 614 600 L 605 568 L 605 562 L 739 562 L 803 627 L 798 640 L 798 657 L 801 666 L 808 677 L 814 683 L 820 687 L 829 691 L 833 692 L 851 692 L 855 691 L 864 687 L 870 683 L 877 676 L 884 664 L 886 657 L 886 639 L 884 632 L 877 620 L 870 613 L 855 605 L 851 604 L 834 604 L 821 609 L 751 539 L 747 537 L 597 536 L 588 501 L 604 489 L 617 476 L 747 476 L 750 475 L 820 405 L 823 405 L 829 408 L 840 410 L 855 408 L 866 403 L 870 400 L 880 389 L 885 378 L 887 365 L 885 352 L 881 343 L 871 331 L 862 325 L 849 321 L 835 321 L 827 323 L 813 331 L 808 336 L 801 347 L 798 357 L 798 373 L 803 387 L 789 402 L 737 452 L 672 451 L 671 452 L 647 451 L 636 452 L 634 450 L 639 442 L 646 424 L 650 407 L 652 391 L 677 391 L 684 389 L 739 335 L 754 319 L 756 313 L 757 240 L 767 236 L 778 226 L 781 222 L 787 208 L 788 201 L 787 188 L 785 182 L 779 171 L 770 162 L 759 156 L 753 154 L 741 153 L 730 155 L 721 159 L 709 169 L 703 178 L 699 191 L 699 205 L 701 213 L 705 221 L 713 231 L 718 235 L 731 241 L 731 307 L 730 309 L 672 366 L 651 365 L 647 344 L 641 327 L 634 313 L 621 294 L 615 287 L 600 273 L 579 259 L 559 250 L 536 244 L 516 242 L 493 243 L 470 248 L 456 253 L 444 259 L 428 269 L 417 278 L 406 289 L 390 311 L 379 334 L 373 356 L 373 361 L 371 366 L 351 366 L 292 308 L 293 240 L 295 240 L 306 234 L 316 224 L 321 215 L 324 204 L 324 192 L 321 181 L 316 172 L 310 165 L 300 158 L 293 155 L 281 153 L 270 154 L 261 157 Z M 741 805 L 749 806 L 755 809 L 759 813 L 763 821 L 763 828 L 760 836 L 752 843 L 746 845 L 740 845 L 733 842 L 726 835 L 724 830 L 724 820 L 726 815 L 733 808 Z M 278 805 L 286 806 L 290 808 L 296 814 L 299 820 L 299 830 L 296 836 L 290 842 L 282 845 L 277 845 L 269 842 L 263 836 L 260 829 L 260 821 L 263 814 L 271 807 Z M 840 628 L 848 629 L 854 632 L 859 638 L 862 646 L 861 654 L 857 661 L 852 665 L 844 668 L 836 667 L 829 663 L 823 654 L 822 648 L 823 642 L 825 638 L 832 631 Z M 179 628 L 187 629 L 191 631 L 198 638 L 200 643 L 200 654 L 198 658 L 191 665 L 183 668 L 175 667 L 169 664 L 163 657 L 161 651 L 161 645 L 165 636 L 169 632 Z M 836 346 L 847 346 L 852 348 L 859 355 L 861 359 L 862 367 L 859 375 L 854 381 L 846 385 L 838 385 L 833 383 L 827 378 L 823 371 L 822 364 L 825 355 L 832 348 Z M 187 346 L 191 348 L 198 355 L 200 360 L 200 371 L 196 378 L 191 382 L 184 385 L 177 385 L 172 383 L 165 377 L 161 369 L 161 362 L 164 355 L 169 349 L 175 346 L 181 345 Z M 740 178 L 746 178 L 754 181 L 760 187 L 763 194 L 763 202 L 759 210 L 752 216 L 745 218 L 737 217 L 733 215 L 726 208 L 724 203 L 724 193 L 726 188 L 733 181 Z M 277 178 L 282 178 L 290 181 L 296 187 L 299 193 L 299 203 L 296 209 L 288 216 L 281 218 L 274 217 L 268 214 L 263 209 L 260 202 L 260 194 L 263 187 L 269 181 Z\" fill=\"#121417\" fill-rule=\"evenodd\"/>\n</svg>";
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
  function payloadFor(req, id) {
    req = { ...req, node: nodes[0], nodes, network, relayFallback, appUrl: location.href, theme: req.theme || hostTheme() };
    return btoa(JSON.stringify({ ...req, id }))
      .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  // One stable dialog shell: loading state at final size, provider
  // frame hidden until auth signals its first complete UI is ready
  // (hyperpass-ready). No blank frame, no intermediate stage flash.
  function modalShell(placement, title, onClose, delayReveal) {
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
      "; publickey-credentials-create " + origin;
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
    frame.addEventListener("load", () => setTimeout(reveal, 2500));
    const teardown = () => { document.removeEventListener("keydown", onKey);
      overlay.remove(); };
    return { overlay, frame, reveal, showLoading, teardown };
  }
  async function popupRequest(req) {
    await verifySignerPage();
    const placement = req.placement || ui.placement;
    if (placement === "modal" || placement === "drawer") {
      return new Promise((resolve, reject) => {
        const id = "hp" + (++seq) + Math.random().toString(36).slice(2, 8);
        let shellRef = null;
        const cancel = () => { if (!pending.has(id)) return;
          pending.delete(id); if (shellRef) shellRef.teardown();
          reject(new Error("cancelled")); };
        const { overlay, frame, reveal, showLoading, teardown } =
          modalShell(placement, "Hyperpass", cancel, true);
        // Grace period: silent signing usually settles well inside
        // this. Only a request still pending after it earns a
        // visible loading shell.
        const grace = setTimeout(() => {
          if (pending.has(id)) showLoading();
        }, 1500);
        shellRef = { teardown };
        const cleanup = teardown;
        pending.set(id, { resolve: v => { clearTimeout(grace); cleanup(); resolve(v); },
          reject: e => { clearTimeout(grace); cleanup(); reject(e); }, reveal });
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
  async function iframeRequest(req, timeoutMs) {
    await verifySignerPage();
    return new Promise((resolve, reject) => {
      const id = "hp" + (++seq) + Math.random().toString(36).slice(2, 8);
      const reuse = vaultFrame && vaultFrame.isConnected;
      const frame = reuse ? vaultFrame : document.createElement("iframe");
      if (!reuse) { vaultFrame = frame; vaultFrameReady = null; }
      frame.style.display = "none";
      // Consent/unlock replies come back immediately; this timeout only
      // guards a hung frame. It must outlast a slow submit, or the popup
      // fallback would repeat an action that already landed.
      const timer = setTimeout(() => { cleanup(); reject(new Error("consent-required")); }, timeoutMs || 45000);
      function cleanup() { clearTimeout(timer); clearTimeout(hangTimer); pending.delete(id); }
      // A hung vault frame is torn down so the next request rebuilds it.
      const hangTimer = setTimeout(() => {
        if (vaultFrame === frame) { vaultFrame = null; frame.remove(); }
      }, (timeoutMs || 45000) + 5000);
      pending.set(id, {
        resolve: v => { cleanup(); resolve(v); },
        reject: e => { cleanup(); reject(e); },
      });
      if (reuse && vaultFrameReady) {
        frame.contentWindow.postMessage(
          { type: "hyperpass-vault-request", id, req }, origin);
      } else if (reuse) {
        vaultFrameReady.then(() => {
          if (pending.has(id)) frame.contentWindow.postMessage(
            { type: "hyperpass-vault-request", id, req }, origin);
        });
      } else {
        vaultFrameReady = new Promise(r =>
          frame.addEventListener("load", () => r(), { once: true }));
        frame.src = origin + "/auth.html#sdk=" + payloadFor(req, id);
        document.body.appendChild(frame);
        frame.addEventListener("load", () =>
          sendHello(frame.contentWindow, id, () => !pending.has(id)));
      }
    });
  }
  async function request(req) {
    try { return await iframeRequest(req); }
    catch (e) {
      if (String(e.message).startsWith("consent-required")) return popupRequest(req);
      throw e;
    }
  }
  const SESSION_KEY = "hyperpass-session";
  // In-memory identity from the latest connect in this page. Grant
  // propagation must not depend on app-origin storage surviving
  // (private/partitioned jars): comment right after consent uses
  // this sealed leaf even if the storage write was dropped.
  let memoryIdentity = null, memoryOrigin = null;
  let connectInflight = null;
  const requestInflight = new Map();
  let requestChain = Promise.resolve();
  // Profile saved in Settings (modal iframe or popup): refresh the
  // cached identity so chips show the new name/picture immediately.
  window.addEventListener("message", e => {
    if (e.origin !== origin) return;
    const d = e.data || {};
    if (d.type !== "hyperpass-profile-updated") return;
    try {
      const s = JSON.parse(localStorage.getItem(SESSION_KEY) || "null");
      const idn = (s && s.identity) || memoryIdentity;
      if (!idn || String(idn.fid) !== String(d.fid)) return;
      idn.displayName = d.displayName || null;
      idn.pfp = d.pfp || null;
      if (s && s.identity)
        localStorage.setItem(SESSION_KEY, JSON.stringify(s));
      emitChange();
    } catch (err) {}
  });
  window.Hyperpass = {
    configure(opts) {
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
      if (opts && opts.ui) ui = { ...ui, ...opts.ui,
        theme: { ...ui.theme, ...(opts.ui.theme || {}) },
        size: { ...ui.size, ...(opts.ui.size || {}) } };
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
    session() {
      try {
        const s = JSON.parse(localStorage.getItem(SESSION_KEY) || "null");
        if (s && s.origin === origin && s.identity) {
          // Migration: pre-vault sessions stored the app signer seed in
          // app-origin storage. Strip it; the seed stays on the
          // Hyperpass origin and signing goes through the vault iframe.
          if (s.identity.appSigner && s.identity.appSigner.seed) {
            delete s.identity.appSigner.seed;
            try { localStorage.setItem(SESSION_KEY, JSON.stringify(s)); } catch (e) {}
          }
          // A stored identity for a different account than the
          // in-memory one is stale (switch in another tab/frame);
          // the latest connect in this page wins.
          if (memoryIdentity && memoryOrigin === origin &&
              String(memoryIdentity.fid) !== String(s.identity.fid))
            return memoryIdentity;
          memoryIdentity = s.identity; memoryOrigin = origin;
          return s.identity;
        }
      } catch (e) {}
      return memoryOrigin === origin ? memoryIdentity : null;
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
          const img = document.createElement("img");
          img.alt = "";
          img.style.cssText = "width:26px;height:26px;border-radius:50%;object-fit:cover;flex:none;background:#eee";
          if (sess.pfp) img.src = sess.pfp;
          else window.Hyperpass.request({ type: "profile.read", fid: sess.fid })
            .then(r => { if (r.profile.pfp) img.src = r.profile.pfp; }).catch(() => {});
          return img;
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
          try { const idn = await window.Hyperpass.connect({ app: opts.app,
            appName: opts.appName || null, icon: opts.icon || null,
            scopes: opts.scopes || [],
            sitePublish: opts.sitePublish || null,
            prompt: "select_account" });
            (opts.onConnect || ui.onConnect)?.(idn);
          } catch (e) { (opts.onError || ui.onError)?.(e); }
          b.disabled = false; render(window.Hyperpass.session());
        };
        const render = sess => {
          b.innerHTML = ""; menu.innerHTML = "";
          if (!sess) {
            b.append(mark(), document.createTextNode(opts.label || ui.label || "Sign into Hypersnap"));
            b.title = "Sign in with your Hypersnap ID";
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
              sitePublish: opts.sitePublish || null, prompt });
              (opts.onConnect || ui.onConnect)?.(idn);
            } catch (e) { (opts.onError || ui.onError)?.(e); }
            render(window.Hyperpass.session());
          };
          menu.append(head,
            item("Switch account", () => connectPrompt("switch_account")),
            item("Create my Hypersnap ID", () => connectPrompt("create_account")),
            item("Settings", () => window.Hyperpass.settings({ app: opts.app, sections: opts.sections || ui.sections })),
            item("Disconnect", () => { window.Hyperpass.disconnect(); (opts.onDisconnect || ui.onDisconnect)?.(); }));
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
      // Sign into Hypersnap button, account menu when connected.
      return window.Hyperpass.button(opts || {});
    },
    async account(opts) {
      await verifySignerPage();
      const theme = btoa(JSON.stringify(hostTheme())).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
      const sections = (opts && opts.sections) || ui.sections;
      const secs = (sections ? "&sections=" + sections.join(",") : "") +
        (opts && opts.view === "profile" ? "&view=profile" : "");
      const placement = (opts && opts.placement) || ui.placement;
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
          if (e.data && e.data.type === "hyperpass-close") dismiss();
        };
        const shell = modalShell(placement, "Hyperpass", dismiss);
        shellRef = shell;
        window.__hpAccountReveal = shell.reveal;
        shell.frame.src = origin + "/auth.html#account=1&theme=" + theme + secs;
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
    async settings(opts) {
      opts = opts || {};
      return window.Hyperpass.account({ ...opts, view: "profile" });
    },
    disconnect() { memoryIdentity = null; memoryOrigin = null;
      try { localStorage.removeItem(SESSION_KEY); } catch (e) {} emitChange(); },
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
          scopes.every(x => cur.scopes.includes(x)) &&
          (!scopes.includes("site.publish") ||
            (opts.sitePublish && cur.sitePublish &&
              opts.sitePublish.incrementorPub ===
                cur.sitePublish.incrementorPub));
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
        sitePublish: opts.sitePublish || null,
        pendingAction: opts.pendingAction || null, promise: null };
      entry.promise = window.Hyperpass.__connectOnce(opts)
        .finally(() => { if (connectInflight === entry)
          connectInflight = null; });
      connectInflight = entry;
      return entry.promise;
    },
    async __connectOnce(opts) {
      // Vault keypair lives in the iframe partitioned jar. The popup
      // seals a signer-reference leaf (v3, no raw seed) to it; the
      // app stores that ciphertext and public metadata only. The
      // signer private key stays non-extractable in Hyperpass-origin
      // IndexedDB.
      let vaultPub = null, vaultPersistent = true;
      try { const v = await iframeRequest({ type: "vault.pubkey" }, 6000);
        vaultPub = v.vaultPub; vaultPersistent = v.vaultPersistent !== false; }
      catch (e) {}
      // Carry the sealed signer leaf from the stored session: it is
      // the consent proof that survives auth-origin partitioned
      // storage losing grants/session. Without it, reconnecting
      // re-asked every scope (your-site permissions loop). Auth
      // validates app + proven origin + signer liveness before
      // trusting it; a leaf for another account/app is ignored
      // there, and explicit chooser/create prompts skip it.
      let sealedAppSigner = null;
      try {
        const prevIdn = window.Hyperpass.session();
        if (prevIdn &&
            prevIdn.app === ((opts && opts.app) || location.hostname))
          sealedAppSigner = prevIdn.sealedAppSigner || null;
      } catch (e) {}
      const identity = await request({ type: "identity.read", vaultPub,
        sealedAppSigner,
        sessionOnly: !vaultPersistent,
        app: (opts && opts.app) || location.hostname,
        // Display only, Google-connect style: the caller site is
        // prominent in "Continue to <site>"; the account is the
        // user's Hypersnap ID in Hyperpass, not an ID for the site.
        appName: (opts && (opts.appName || opts.appDisplayName)) || null,
        icon: (opts && (opts.icon || opts.logo)) || null,
        scopes: (opts && opts.scopes) || [],
        sitePublish: (opts && opts.sitePublish) || null,
        pendingAction: (opts && opts.pendingAction) || null,
        prompt: (opts && opts.prompt) || null });
      memoryIdentity = identity; memoryOrigin = origin;
      try {
        // Account switch: drop the previous account's stored
        // session (sealed signer leaf, site delegation) before
        // storing the new one, so no request can ever carry a
        // leaf minted for the old FID.
        const prev = JSON.parse(localStorage.getItem(SESSION_KEY) || "null");
        if (prev && prev.identity && identity &&
            String(prev.identity.fid) !== String(identity.fid))
          localStorage.removeItem(SESSION_KEY);
        localStorage.setItem(SESSION_KEY,
          JSON.stringify({ origin, identity, at: Date.now() }));
      } catch (e) {}
      emitChange();
      return identity;
    },
    async request(req) {
      // Public reads skip the popup entirely.
      if (req && req.type === "profile.read") {
        const j = await window.Hyperpass.node(
          "/v1/userDataByFid?fid=" + encodeURIComponent(req.fid));
        const names = { USER_DATA_TYPE_PFP: "pfp", USER_DATA_TYPE_DISPLAY: "display",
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
      // Site-publish leaf + cert ride along from the cached
      // identity, like the sealed app signer. The app page holds
      // ciphertext only; the oracle opens it on the auth origin.
      const siteFields = identity => ({
        sealedSiteLeaf: identity && identity.sitePublish &&
          identity.sitePublish.sealedLeaf,
        siteDelegation: identity && identity.sitePublish &&
          identity.sitePublish.delegation });
      if (req.type === "site.publish.revoke") {
        const result = await popupRequest({ ...req, app, ...siteFields(sess) });
        if (memoryIdentity) delete memoryIdentity.sitePublish;
        try {
          const stored = JSON.parse(localStorage.getItem(SESSION_KEY) || "null");
          if (stored && stored.identity) {
            delete stored.identity.sitePublish;
            localStorage.setItem(SESSION_KEY, JSON.stringify(stored));
            emitChange();
          }
        } catch (e) {}
        return result;
      }
      try { return await iframeRequest({ ...req, app, ...siteFields(sess),
        sealedAppSigner: sess && sess.sealedAppSigner }); }
      catch (e) {
        if (!String(e.message).startsWith("consent-required")) throw e;
        console.warn("[hyperpass] silent vault unavailable:", e.message);
        window.__hpVaultReason = e.message;
      }
      // The vault iframe may not see popup-written storage: browsers
      // partition third-party iframe storage by top-level site. Fall
      // back to the popup, which signs with the same scoped vault
      // signer in first-party storage and closes itself.
      try { return await popupRequest({ ...req, app, ...siteFields(sess),
        sealedAppSigner: sess && sess.sealedAppSigner }); }
      catch (e) {
        if (!String(e.message).startsWith("consent-required")) throw e;
        console.warn("[hyperpass] silent vault unavailable:", e.message);
        window.__hpVaultReason = e.message;
      }
      const identity = await window.Hyperpass.connect({ app,
        scopes: Array.isArray(req.scopes) && req.scopes.length ? req.scopes : [req.type],
        sitePublish: req.sitePublish || (sess && sess.sitePublish &&
          sess.sitePublish.delegation && sess.sitePublish.delegation.cert
          ? { incrementorPub:
              sess.sitePublish.delegation.cert.incrementorPub } : null),
        pendingAction: req });
      if (identity && identity.pendingResult) return identity.pendingResult;
      try {
        return await popupRequest({ ...req, app, ...siteFields(identity),
          sealedAppSigner: identity && identity.sealedAppSigner });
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
