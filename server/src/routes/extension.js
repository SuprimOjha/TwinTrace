import { Router } from "express";
import { requireString } from "../lib/validate.js";
import { assessUrl } from "../oauth/risk.js";
import { sanitizeUrl } from "../oauth/parser.js";
import { ValidationError } from "../lib/validate.js";

/**
 * Premium extension API.
 * Authentication uses per-user API keys (X-TwinTrace-Key) created in Settings,
 * so the extension never receives the user's session cookie or password.
 */
export function createExtensionRoutes({ repos, auth, entitlements }) {
  const router = Router();

  function resolveKeyUser(req, res) {
    const rawKey = req.get("x-twintrace-key");
    if (!rawKey) {
      res.status(401).json({ error: "Missing X-TwinTrace-Key header. Create an extension key in TwinTrace Settings." });
      return null;
    }
    const keyRow = repos.keys.findActiveByKey(rawKey);
    if (!keyRow) {
      res.status(401).json({ error: "This extension key is invalid or has been revoked." });
      return null;
    }
    const user = repos.users.byId(keyRow.user_id);
    if (!user) {
      res.status(401).json({ error: "Account no longer exists." });
      return null;
    }
    req.user = user;
    return user;
  }

  // Premium gate: the extension is a paid feature. The free website remains
  // fully usable without it (spec section 10).
  router.use((req, res, next) => {
    const user = resolveKeyUser(req, res);
    if (!user) return;
    const userEntitlements = entitlements.forUser(user.id);
    if (!userEntitlements.premium) {
      res.status(403).json({
        error: "TwinTrace Premium is required for the browser extension.",
        upgradeRequired: true,
      });
      return;
    }
    req.entitlements = userEntitlements;
    next();
  });

  // Classify an OAuth/sign-in URL with the shared local engine.
  router.post("/assess", auth.withValidation(async (req, res) => {
    const url = requireString(req.body?.url, "url", { max: 8192 });
    const { error, assessment } = assessUrl(url, { parsedAt: Date.now() });
    if (error) throw new ValidationError(error, "url");
    res.json({ assessment });
  }));

  // Sync an OAuth detection into the account's security history (premium).
  router.post("/events", auth.withValidation(async (req, res) => {
    const type = req.body?.type;
    if (type === "oauth_detected") {
      const url = requireString(req.body?.url, "url", { max: 8192 });
      const { error, assessment } = assessUrl(url, { parsedAt: Date.now() });
      if (error) throw new ValidationError(error, "url");
      const { sanitized, wasCallback } = sanitizeUrl(url);
      const saved = repos.scans.save({
        userId: req.user.id,
        sanitized: wasCallback ? "(callback URL - secrets removed)" : sanitized,
        assessment,
        source: "extension",
      });
      const userEntitlements = entitlements.forUser(req.user.id);
      repos.scans.trimTo(req.user.id, userEntitlements.limits.savedScanReports);
      res.status(201).json({ id: saved.id, accepted: true, overallLevel: assessment.overall.level });
      return;
    }
    // Local-only event types (warnings, blocks, decisions) stay in the
    // extension's own history; the server records nothing about them.
    res.json({ accepted: true, stored: false });
  }));

  return router;
}
