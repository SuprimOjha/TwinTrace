import { Router } from "express";
import { requireString } from "../lib/validate.js";
import { assessUrl } from "../oauth/risk.js";
import { sanitizeUrl } from "../oauth/parser.js";
import { ValidationError } from "../lib/validate.js";

/**
 * OAuth URL scan endpoints. Analysis is performed by the local engine -
 * the URL is never fetched, opened, or sent to any external service.
 * Only sanitized data (secrets stripped) is ever persisted.
 */
export function createScanRoutes({ repos, auth, entitlements, scanRateLimiter }) {
  const router = Router();

  router.use(auth.requireAuth);

  function validateScanBody(body) {
    const url = requireString(body?.url, "url", { max: 8192 });
    if (!/^https?:\/\//i.test(url)) {
      throw new ValidationError("Enter a valid URL starting with https:// or http://.", "url");
    }
    return url;
  }

  function persistScan(userId, url, assessment, source, entitlementsForUser) {
    const { sanitized, wasCallback } = sanitizeUrl(url);
    const saved = repos.scans.save({
      userId,
      sanitized: wasCallback ? "(callback URL - secrets removed)" : sanitized,
      assessment,
      source,
    });
    // Enforce the plan's saved-report cap server-side.
    if (entitlementsForUser.limits.savedScanReports) {
      repos.scans.trimTo(userId, entitlementsForUser.limits.savedScanReports);
    }
    return saved;
  }

  // Analyze only - nothing is stored. Used for quick checks and by the extension.
  router.post(
    "/analyze",
    auth.withValidation(async (req, res) => {
      const url = validateScanBody(req.body);
      const { error, assessment } = assessUrl(url, { parsedAt: Date.now() });
      if (error) throw new ValidationError(error, "url");
      res.json({ assessment });
    })
  );

  // Analyze and store a sanitized report.
  router.post(
    "/",
    auth.withValidation(async (req, res) => {
      const url = validateScanBody(req.body);
      const { error, assessment } = assessUrl(url, { parsedAt: Date.now() });
      if (error) throw new ValidationError(error, "url");
      const userEntitlements = entitlements.forUser(req.user.id);
      const saved = persistScan(req.user.id, url, assessment, "web", userEntitlements);
      res.status(201).json({ id: saved.id, createdAt: saved.createdAt, assessment });
    })
  );

  router.get("/", auth.withValidation(async (req, res) => {
    const scans = repos.scans.list(req.user.id, { limit: 100 });
    res.json({ scans, counts: repos.scans.counts(req.user.id) });
  }));

  router.get("/:id", auth.withValidation(async (req, res) => {
    const scan = repos.scans.byId(req.params.id, req.user.id);
    if (!scan) {
      res.status(404).json({ error: "Scan not found." });
      return;
    }
    res.json({ scan });
  }));

  router.delete("/:id", auth.withValidation(async (req, res) => {
    repos.scans.remove(req.params.id, req.user.id);
    res.json({ ok: true });
  }));

  return router;
}
