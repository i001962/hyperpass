import { test } from "node:test";
import assert from "node:assert/strict";
import { pruneHits, rateDecision } from "../src/ratelimit.js";

const WINDOW = 300000;
const NOW = 10000000;

test("under the limit is allowed", () => {
  const d = rateDecision([NOW - 1000, NOW - 2000], 3, NOW, WINDOW);
  assert.equal(d.ok, true);
  assert.equal(d.retryAfterMs, 0);
});

test("at the limit is refused with a retry delay", () => {
  const d = rateDecision([NOW - 60000, NOW - 30000, NOW - 1000], 3, NOW, WINDOW);
  assert.equal(d.ok, false);
  assert.equal(d.retryAfterMs, WINDOW - 60000);
});

test("hits older than the window do not count", () => {
  const d = rateDecision([NOW - WINDOW - 1, NOW - WINDOW, NOW - 1000], 3, NOW, WINDOW);
  assert.equal(d.ok, true);
  assert.deepEqual(d.hits, [NOW - 1000]);
});

test("garbage stored values are pruned, not trusted", () => {
  assert.deepEqual(pruneHits([NaN, "x", null, NOW + 5000, NOW - 5], NOW, WINDOW), [NOW - 5]);
  assert.deepEqual(pruneHits(undefined, NOW, WINDOW), []);
});
