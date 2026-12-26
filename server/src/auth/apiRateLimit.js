/**
 * Minimal in-memory sliding-window rate limiter for general API endpoints
 * (complements the login-specific failure limiter in rateLimit.js).
 * Suitable for a single-process deployment; swap for a Redis-backed
 * implementation when running multiple API instances.
 */
export function createApiRateLimiter({ windowMs = 60_000, max = 30 } = {}) {
  const hits = new Map();

  function prune(nowMs) {
    for (const [key, entry] of hits) {
      if (entry.expiresAt <= nowMs) hits.delete(key);
    }
  }

  return {
    check(key) {
      const nowMs = Date.now();
      if (hits.size > 10_000) prune(nowMs);
      const entry = hits.get(key);
      if (!entry || entry.expiresAt <= nowMs) {
        hits.set(key, { count: 1, expiresAt: nowMs + windowMs });
        return { allowed: true, retryAfterMs: 0 };
      }
      entry.count += 1;
      if (entry.count > max) {
        return { allowed: false, retryAfterMs: entry.expiresAt - nowMs };
      }
      return { allowed: true, retryAfterMs: 0 };
    },
    stop() {
      hits.clear();
    },
  };
}

/** Express middleware bound to a limiter instance. */
export function rateLimitMiddleware(limiter, keyFrom = (req) => req.user?.id || req.ip) {
  return (req, res, next) => {
    const result = limiter.check(keyFrom(req));
    if (!result.allowed) {
      res.set("Retry-After", String(Math.ceil(result.retryAfterMs / 1000)));
      res.status(429).json({ error: "Too many requests. Please wait a moment and try again." });
      return;
    }
    next();
  };
}
