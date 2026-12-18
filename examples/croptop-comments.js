/* Example app code, not part of the Hyperpass SDK.
   Croptop-style comments: Hyperpass handles identity and signing,
   reads go straight to a Hypersnap node REST API, and the app owns
   presentation. Paste into a page that already loads hyperpass.js
   and has <div id="comments"></div> plus a composer of your own. */
async function loadComments(parentUrl) {
  const casts = await Hyperpass.casts({ parentUrl });
  const seen = new Set(casts.map(c => c.hash));
  let frontier = casts.slice();
  for (let depth = 0; depth < 5 && frontier.length; depth++) {
    const next = [];
    for (const parent of frontier) {
      const replies = await Hyperpass.casts(
        { parentFid: parent.fid, parentHash: parent.hash }).catch(() => []);
      for (const r of replies) if (!seen.has(r.hash)) {
        seen.add(r.hash); casts.push(r); next.push(r);
      }
    }
    frontier = next;
  }
  return casts.sort((a, b) => a.timestamp - b.timestamp);
}

async function postComment(app, parentUrl, text) {
  if (!Hyperpass.session())
    await Hyperpass.connect({ app, scopes: ["cast.publish"] });
  const existing = await Hyperpass.casts({ parentUrl }).catch(() => []);
  const root = existing.length ? existing[existing.length - 1] : null;
  return Hyperpass.request({ type: "cast.publish", app, text,
    ...(root ? { parentFid: root.fid, parentHash: root.hash } : { parentUrl }),
    ...(root ? {} : { embedUrl: location.href }) });
}
