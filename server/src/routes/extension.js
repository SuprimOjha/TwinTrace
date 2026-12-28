import { Router } from "express";
import { requireString } from "../lib/validate.js";
import { assessUrl } from "../oauth/risk.js";
import { sanitizeUrl } from "../oauth/parser.js";
import { ValidationError } from "../lib/validate.js";
import { classifyScope } from "../oauth/scopes.js";
import { randomUUID } from "node:crypto";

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
    if (type === "oauth_detected" || type === "oauth_authorization_observed" || type === "oauth_authorization_decision") {
      if (type === "oauth_authorization_decision" && typeof req.body?.eventKey !== "string") {
        throw new ValidationError("A valid eventKey is required.", "eventKey");
      }
      if (type === "oauth_detected" && req.body?.url) {
      const url = requireString(req.body?.url, "url", { max: 8192 });
      const { error, assessment } = assessUrl(url, { parsedAt: Date.now() });
      if (error) throw new ValidationError(error, "url");
      const { sanitized, wasCallback } = sanitizeUrl(url);
      const eventKey = requireString(req.body?.eventKey || `legacy:${url}`, "eventKey", { max: 300 });
      const saved = repos.scans.save({
        userId: req.user.id,
        sanitized: wasCallback ? "(callback URL - secrets removed)" : sanitized,
        assessment,
        source: "extension",
        evidence: {
          eventKey,
          eventId: req.body?.eventId || `evt_${randomUUID().replace(/-/g, "").slice(0, 16)}`,
          protectionMode: req.body?.mode || "unknown",
          interactionStatus: "detected",
        },
      });
      const userEntitlements = entitlements.forUser(req.user.id);
      repos.scans.trimTo(req.user.id, userEntitlements.limits.savedScanReports);
      res.status(saved.duplicate ? 200 : 201).json({ id: saved.id, accepted: true, duplicate: Boolean(saved.duplicate), overallLevel: assessment.overall.level });
      return;
      }

      const clientId = typeof req.body?.clientId === "string" ? req.body.clientId.trim().slice(0, 300) : null;
      const redirectHost = typeof req.body?.redirectHost === "string"
        ? req.body.redirectHost.trim().slice(0, 253)
        : "(unspecified)";
      const responseType = typeof req.body?.responseType === "string"
        ? req.body.responseType.trim().slice(0, 100)
        : null;
      const rawScopes = Array.isArray(req.body?.scopes) ? req.body.scopes : [];
      if (rawScopes.length > 100) throw new ValidationError("Too many scopes in this event.", "scopes");
      const scopeIds = [...new Set(rawScopes
        .map((scope) => typeof scope === "string" ? scope : scope?.id)
        .filter((scope) => typeof scope === "string")
        .map((scope) => scope.trim())
        .filter(Boolean))]
        .slice(0, 100);
      const scopeEntries = scopeIds.map((id) => {
        const entry = classifyScope(id);
        return {
          id,
          known: entry.known,
          service: entry.service,
          category: entry.category,
          sensitivity: entry.sensitivity,
          summary: entry.summary,
          detail: entry.detail,
          necessaryForPurpose: null,
        };
      });
      const validatedClientId = clientId || "(not provided)";
      const risky = scopeEntries.some((entry) =>
        !entry.known || ["high", "critical"].includes(entry.sensitivity)
      );
      const worst = scopeEntries.reduce((level, entry) => {
        const rank = { informational: 0, low: 1, medium: 2, high: 3, critical: 4 };
        const normalized = entry.known ? entry.sensitivity : "medium";
        return (rank[normalized] ?? 2) > (rank[level] ?? 0) ? normalized : level;
      }, "informational");
      const overallLevel = ({ informational: "Informational", low: "Low", medium: "Medium", high: "High", critical: "Critical" })[worst] || "Medium";
      const protectionMode = ["monitoring", "warning", "protection"].includes(req.body?.mode)
        ? req.body.mode
        : "unknown";
      const decision = ["cancelled", "continued_once", "detected", "insufficient_evidence"].includes(req.body?.userDecision)
        ? req.body.userDecision
        : null;
      const paused = Boolean(req.body?.paused);
      const interactionStatus = decision === "cancelled"
        ? "cancelled"
        : decision === "continued_once"
          ? "user_approved"
          : paused
            ? "blocked_paused"
            : scopeIds.length === 0
              ? "insufficient_evidence"
              : "detected";
      const eventKey = requireString(req.body?.eventKey || `${req.body?.eventId || randomUUID()}`, "eventKey", { max: 300 });
      const eventId = typeof req.body?.eventId === "string"
        ? req.body.eventId.slice(0, 100)
        : `evt_${randomUUID().replace(/-/g, "").slice(0, 16)}`;
      const assessment = {
        engineVersion: "1.0.0",
        parsedAt: req.body?.timestamp || Date.now(),
        endpoint: { host: "accounts.google.com", path: req.body?.path || "/o/oauth2/v2/auth" },
        provider: { provider: "Google", isGoogle: true, endpointKnown: true },
        isHttps: true,
        isCallbackUrl: false,
        callbackParamNames: [],
        params: {
          clientId: validatedClientId,
          redirectUri: redirectHost === "(unspecified)" ? null : `https://${redirectHost}`,
          responseType,
          scopePresent: scopeIds.length > 0,
          scopes: scopeEntries,
        },
        findings: scopeEntries.map((scope) => ({
          id: `scope-${scope.id}`,
          level: ({ informational: "Informational", low: "Low", medium: "Medium", high: "High", critical: "Critical" })[scope.sensitivity] || "Medium",
          title: scope.summary,
          permission: scope.id,
          reason: scope.known ? `The authorization request includes this permission.` : "This scope is not in the TwinTrace catalogue.",
          impact: scope.detail,
          evidence: `Verified as present in the browser authorization request scope parameter.`,
          action: scope.known ? "Compare this permission with the application purpose." : "Look up this scope in Google's OAuth documentation.",
          source: "verified",
        })),
        counts: {},
        overall: {
          level: overallLevel,
          summary: risky
            ? "The request includes sensitive or unrecognized Google permissions."
            : "The request is limited to basic identity permissions.",
        },
        warnings: [],
        limitations: [
          "This is an authorization-request observation, not proof of what the application does after consent.",
          "TwinTrace cannot establish application purpose from the OAuth request alone.",
        ],
      };
      const saved = repos.scans.save({
        userId: req.user.id,
        sanitized: "(Google OAuth authorization observation - secrets excluded)",
        assessment,
        source: "extension",
        evidence: {
          eventId,
          eventKey,
          clientId: validatedClientId,
          redirectHost,
          responseType,
          scopes: scopeEntries,
          riskAssessment: {
            overallLevel,
            risky,
            summary: assessment.overall.summary,
          },
          protectionMode,
          paused,
          interactionStatus,
          userDecision: decision,
          detectionExplanation: typeof req.body?.detectionExplanation === "string"
            ? req.body.detectionExplanation.slice(0, 1000)
            : "Recognized accounts.google.com Google OAuth authorization endpoint.",
          destinationExternal: typeof req.body?.destinationExternal === "boolean" ? req.body.destinationExternal : false,
        },
      });
      if (type === "oauth_authorization_decision" && saved.duplicate) {
        repos.scans.updateEvidenceByKey(req.user.id, eventKey, {
          paused,
          interactionStatus,
          userDecision: decision,
          detectionExplanation: typeof req.body?.detectionExplanation === "string"
            ? req.body.detectionExplanation.slice(0, 1000)
            : "User decision recorded for the observed Google OAuth authorization.",
          protectionMode,
        });
      }
      const userEntitlements = entitlements.forUser(req.user.id);
      repos.scans.trimTo(req.user.id, userEntitlements.limits.savedScanReports);
      if (validatedClientId !== "(not provided)") {
        repos.apps.upsertObserved({
          userId: req.user.id,
          clientId: validatedClientId,
          redirectHost,
          grantedScopes: scopeIds,
        });
      }
      res.status(saved.duplicate ? 200 : 201).json({
        id: saved.id,
        accepted: true,
        duplicate: Boolean(saved.duplicate),
        overallLevel,
      });
      return;
    }
    // Local-only event types (warnings, blocks, decisions) stay in the
    // extension's own history; the server records nothing about them.
    res.json({ accepted: true, stored: false });
  }));

  return router;
}
