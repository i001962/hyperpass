// Pure sliding-window rate-limit decisions, kept separate from the
// Durable Object so they can be unit-tested with plain node --test.

export function pruneHits(hits, now, windowMs) {
  if (!Array.isArray(hits)) return [];
  return hits.filter((t) => Number.isFinite(t) && t > now - windowMs && t <= now);
}

export function rateDecision(hits, limit, now, windowMs) {
  const live = pruneHits(hits, now, windowMs);
  if (live.length < limit) return { ok: true, hits: live, retryAfterMs: 0 };
  const oldest = Math.min(...live);
  return {
    ok: false,
    hits: live,
    retryAfterMs: Math.max(1, oldest + windowMs - now),
  };
}
