import { Router } from "express";
import { evaluatePrivacyGuard, PROTECTION_MODES } from "../engine/privacyGuard.js";
import { newId, now } from "../lib/util.js";

export function createPrivacyGuardRoutes({ database, auth }) {
  const router = Router();
  router.use(auth.requireAuth);

  router.get("/settings", (req, res) => {
    const row = database.get(
      "SELECT mode, block_high_risk, warn_medium_risk, updated_at FROM privacy_guard_settings WHERE user_id = ?",
      req.user.id
    );
    res.json({
      settings: row
        ? {
            mode: row.mode,
            blockHighRisk: Boolean(row.block_high_risk),
            warnMediumRisk: Boolean(row.warn_medium_risk),
            updatedAt: row.updated_at
          }
        : { mode: "warning", blockHighRisk: true, warnMediumRisk: true, updatedAt: null }
    });
  });

  router.put("/settings", (req, res) => {
    const mode = PROTECTION_MODES.includes(req.body?.mode) ? req.body.mode : "warning";
    const blockHighRisk = req.body?.blockHighRisk === false ? 0 : 1;
    const warnMediumRisk = req.body?.warnMediumRisk === false ? 0 : 1;
    const ts = now();

    database.run(
      `INSERT INTO privacy_guard_settings (user_id, mode, block_high_risk, warn_medium_risk, updated_at)
       VALUES (?, ?, ?, ?, ?)
       ON CONFLICT(user_id) DO UPDATE SET
         mode = excluded.mode,
         block_high_risk = excluded.block_high_risk,
         warn_medium_risk = excluded.warn_medium_risk,
         updated_at = excluded.updated_at`,
      req.user.id,
      mode,
      blockHighRisk,
      warnMediumRisk,
      ts
    );

    res.json({
      settings: {
        mode,
        blockHighRisk: Boolean(blockHighRisk),
        warnMediumRisk: Boolean(warnMediumRisk),
        updatedAt: ts
      }
    });
  });

  router.get("/scans", (req, res) => {
    const rows = database.all(
      `SELECT id, target, mode, risk_level, decision, summary, findings_json, destinations_json, created_at
       FROM privacy_guard_scans WHERE user_id = ? ORDER BY created_at DESC LIMIT 30`,
      req.user.id
    );
    res.json({
      scans: rows.map((r) => ({
        id: r.id,
        target: r.target,
        mode: r.mode,
        overallRisk: r.risk_level,
        decision: r.decision,
        decisionSummary: r.summary,
        findings: JSON.parse(r.findings_json || "[]"),
        destinations: JSON.parse(r.destinations_json || "[]"),
        createdAt: r.created_at
      }))
    });
  });

  router.post("/analyze", (req, res) => {
    const targetUrl = String(req.body?.targetUrl || "").trim();
    if (!targetUrl) {
      res.status(400).json({ error: "Target URL is required." });
      return;
    }

    const row = database.get(
      "SELECT mode FROM privacy_guard_settings WHERE user_id = ?",
      req.user.id
    );
    const mode = PROTECTION_MODES.includes(req.body?.mode)
      ? req.body.mode
      : row?.mode || "warning";

    const assessment = evaluatePrivacyGuard({
      targetUrl,
      requests: Array.isArray(req.body?.requests) ? req.body.requests : [],
      formFields: Array.isArray(req.body?.formFields) ? req.body.formFields : [],
      disclosedServices: Array.isArray(req.body?.disclosedServices) ? req.body.disclosedServices : [],
      mode
    });

    const scanId = newId();
    const ts = now();
    database.run(
      `INSERT INTO privacy_guard_scans (id, user_id, target, mode, risk_level, decision, summary, findings_json, destinations_json, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      scanId,
      req.user.id,
      assessment.targetUrl,
      assessment.mode,
      assessment.overallRisk,
      assessment.decision,
      assessment.decisionSummary,
      JSON.stringify(assessment.risks),
      JSON.stringify(assessment.destinations),
      ts
    );

    res.status(201).json({ id: scanId, createdAt: ts, assessment });
  });

  return router;
}
