import { Router } from "express";
import { requireString, requireEnum, ValidationError } from "../lib/validate.js";
import { computeAppRisk } from "../repos/oauthRepos.js";
import { classifyScope } from "../oauth/scopes.js";

const CONNECTION_TYPES = ["sign_in_only", "data_access", "unknown"];
const STATUSES = ["unreviewed", "reviewed", "flagged", "revoked"];
const SOURCES = ["manual", "extension", "google_connections"];

function validateScopeList(value, field = "grantedScopes") {
  if (value === undefined || value === null) return [];
  if (!Array.isArray(value)) throw new ValidationError(`${field} must be a list of scope strings.`, field);
  if (value.length > 100) throw new ValidationError(`${field} is too long.`, field);
  const out = [];
  for (const item of value) {
    if (typeof item !== "string" || item.length > 300) {
      throw new ValidationError(`${field} contains an invalid scope.`, field);
    }
    out.push(item.trim());
  }
  return [...new Set(out)];
}

/**
 * Connected-application records.
 * TwinTrace does not claim to read your real Google account connections from
 * here - records are created manually, imported by the premium extension
 * (clearly marked), or (when configured) through a minimal Google identity
 * connection. See docs/ARCHITECTURE.md for verified capabilities.
 */
export function createAppRoutes({ repos, auth }) {
  const router = Router();

  router.use(auth.requireAuth);

  router.get("/", auth.withValidation(async (req, res) => {
    const apps = repos.apps.list(req.user.id);
    res.json({ apps, counts: repos.apps.counts(req.user.id) });
  }));

  router.post("/", auth.withValidation(async (req, res) => {
    const name = requireString(req.body?.name, "name", { max: 200 });
    const developer = req.body?.developer ? requireString(req.body.developer, "developer", { max: 200 }) : null;
    const homepage = req.body?.homepage ? requireString(req.body.homepage, "homepage", { max: 500 }) : null;
    const connectionType = req.body?.connectionType
      ? requireEnum(req.body.connectionType, "connectionType", CONNECTION_TYPES)
      : "unknown";
    const source = req.body?.source ? requireEnum(req.body.source, "source", SOURCES) : "manual";
    const notes = req.body?.notes ? requireString(req.body.notes, "notes", { max: 2000 }) : null;
    const grantedScopes = validateScopeList(req.body?.grantedScopes);

    const risk = computeAppRisk(grantedScopes, classifyScope);
    const app = repos.apps.create({
      userId: req.user.id,
      name,
      developer,
      homepage,
      connectionType,
      grantedScopes,
      source,
      notes,
      riskLevel: risk.level,
    });
    res.status(201).json({ app });
  }));

  router.patch("/:id", auth.withValidation(async (req, res) => {
    const existing = repos.apps.byId(req.params.id, req.user.id);
    if (!existing) {
      res.status(404).json({ error: "Application record not found." });
      return;
    }
    const fields = {};
    if (req.body?.name !== undefined) fields.name = requireString(req.body.name, "name", { max: 200 });
    if (req.body?.developer !== undefined) fields.developer = req.body.developer ? requireString(req.body.developer, "developer", { max: 200 }) : null;
    if (req.body?.homepage !== undefined) fields.homepage = req.body.homepage ? requireString(req.body.homepage, "homepage", { max: 500 }) : null;
    if (req.body?.notes !== undefined) fields.notes = req.body.notes ? requireString(req.body.notes, "notes", { max: 2000 }) : null;
    if (req.body?.connectionType !== undefined) fields.connection_type = requireEnum(req.body.connectionType, "connectionType", CONNECTION_TYPES);
    if (req.body?.status !== undefined) fields.status = requireEnum(req.body.status, "status", STATUSES);
    if (req.body?.grantedScopes !== undefined) {
      const grantedScopes = validateScopeList(req.body.grantedScopes);
      fields.granted_scopes_json = JSON.stringify(grantedScopes);
      fields.risk_level = computeAppRisk(grantedScopes, classifyScope).level;
    }
    const app = repos.apps.update(req.params.id, req.user.id, fields);
    res.json({ app });
  }));

  router.post("/:id/review", auth.withValidation(async (req, res) => {
    const existing = repos.apps.byId(req.params.id, req.user.id);
    if (!existing) {
      res.status(404).json({ error: "Application record not found." });
      return;
    }
    const status = req.body?.status
      ? requireEnum(req.body.status, "status", ["reviewed", "flagged", "revoked", "unreviewed"])
      : "reviewed";
    const app = repos.apps.update(req.params.id, req.user.id, {
      status,
      last_reviewed_at: status === "unreviewed" ? null : Date.now(),
    });
    res.json({ app });
  }));

  router.delete("/:id", auth.withValidation(async (req, res) => {
    repos.apps.remove(req.params.id, req.user.id);
    res.json({ ok: true });
  }));

  return router;
}
