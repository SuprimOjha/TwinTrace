import { Router } from "express";
import {
  DEFAULT_RULES,
  PROTECTION_MODES,
  evaluatePrivacyGuard,
  normalizeRules
} from "../engine/privacyGuard.js";
import { runControlledPrivacyGateScan } from "../engine/privacyGateScanner.js";
import { newId, now } from "../lib/util.js";

function parseJson(raw, fallback) {
  try {
    return raw ? JSON.parse(raw) : fallback;
  } catch {
    return fallback;
  }
}

function formatScanRow(r) {
  return {
    id: r.id,
    target: r.target,
    mode: r.mode,
    overallRisk: r.risk_level,
    decision: r.decision,
    decisionCode: r.decision_code || (r.decision === "Block" ? "BLOCK" : r.decision === "Allow" ? "ALLOW" : "WARN"),
    analysisSource: r.analysis_source || "submitted_evidence",
    decisionSummary: r.summary,
    explanation: r.summary,
    unverified: Boolean(r.unverified),
    findings: parseJson(r.findings_json, []),
    evidence: parseJson(r.evidence_json, []),
    destinations: parseJson(r.destinations_json, []),
    matchedRules: parseJson(r.matched_rules_json, []),
    scanLimitations: parseJson(r.limitations_json, []),
    userAcknowledgement: r.user_acknowledgement || null,
    acknowledgedAt: r.acknowledged_at || null,
    createdAt: r.created_at
  };
}

function loadSettings(database, userId) {
  const row = database.get(
    "SELECT mode, block_high_risk, warn_medium_risk, rules_json, updated_at FROM privacy_guard_settings WHERE user_id = ?",
    userId
  );
  if (!row) {
    return {
      mode: "warning",
      blockHighRisk: true,
      warnMediumRisk: true,
      rules: { ...DEFAULT_RULES },
      updatedAt: null
    };
  }
  const storedRules = parseJson(row.rules_json, {});
  return {
    mode: row.mode,
    blockHighRisk: Boolean(row.block_high_risk),
    warnMediumRisk: Boolean(row.warn_medium_risk),
    rules: normalizeRules({
      ...DEFAULT_RULES,
      blockThirdPartySecrets: Boolean(row.block_high_risk),
      warnOnUnknownThirdParty: Boolean(row.warn_medium_risk),
      ...storedRules
    }),
    updatedAt: row.updated_at
  };
}

function saveScan(database, userId, assessment) {
  const scanId = newId();
  const ts = now();
  database.run(
    `INSERT INTO privacy_guard_scans (
       id, user_id, target, mode, risk_level, decision, decision_code, analysis_source,
       summary, findings_json, evidence_json, destinations_json, limitations_json,
       matched_rules_json, unverified, created_at
     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    scanId,
    userId,
    assessment.targetUrl,
    assessment.mode,
    assessment.overallRisk,
    assessment.decision,
    assessment.decisionCode,
    assessment.analysisSource || "submitted_evidence",
    assessment.decisionSummary,
    JSON.stringify(assessment.risks || []),
    JSON.stringify(assessment.detections || []),
    JSON.stringify(assessment.destinations || []),
    JSON.stringify(assessment.scanLimitations || []),
    JSON.stringify(assessment.matchedRules || []),
    assessment.unverified ? 1 : 0,
    ts
  );
  return { scanId, createdAt: ts };
}

export function createPrivacyGuardRoutes({ database, auth, config = {} }) {
  const router = Router();
  router.use(auth.requireAuth);

  router.get("/settings", (req, res) => {
    res.json({
      settings: loadSettings(database, req.user.id),
      fixtureOrigin: config.fixtureOrigin || null,
      supportedFixtures: config.fixtureOrigin
        ? [
            { id: "safe", label: "Safe first-party login (ALLOW)", url: `${config.fixtureOrigin}/fixture/privacy-gate?variant=safe` },
            { id: "uncertain", label: "Unknown third-party tracker (WARN)", url: `${config.fixtureOrigin}/fixture/privacy-gate?variant=uncertain` },
            { id: "leaky", label: "Leaky checkout sending password & card (BLOCK)", url: `${config.fixtureOrigin}/fixture/privacy-gate?variant=leaky` },
            { id: "signup", label: "Built-in signup fixture", url: `${config.fixtureOrigin}/fixture/signup?variant=leaky` }
          ]
        : []
    });
  });

  router.put("/settings", (req, res) => {
    const existing = loadSettings(database, req.user.id);
    const mode = PROTECTION_MODES.includes(req.body?.mode) ? req.body.mode : existing.mode;
    const incomingRules = req.body?.rules ? normalizeRules({ ...existing.rules, ...req.body.rules }) : existing.rules;
    const blockHighRisk =
      req.body?.blockHighRisk !== undefined
        ? req.body.blockHighRisk ? 1 : 0
        : incomingRules.blockThirdPartySecrets ? 1 : 0;
    const warnMediumRisk =
      req.body?.warnMediumRisk !== undefined
        ? req.body.warnMediumRisk ? 1 : 0
        : incomingRules.warnOnUnknownThirdParty ? 1 : 0;

    incomingRules.blockThirdPartySecrets = Boolean(blockHighRisk);
    incomingRules.warnOnUnknownThirdParty = Boolean(warnMediumRisk);

    const ts = now();
    database.run(
      `INSERT INTO privacy_guard_settings (user_id, mode, block_high_risk, warn_medium_risk, rules_json, updated_at)
       VALUES (?, ?, ?, ?, ?, ?)
       ON CONFLICT(user_id) DO UPDATE SET
         mode = excluded.mode,
         block_high_risk = excluded.block_high_risk,
         warn_medium_risk = excluded.warn_medium_risk,
         rules_json = excluded.rules_json,
         updated_at = excluded.updated_at`,
      req.user.id,
      mode,
      blockHighRisk,
      warnMediumRisk,
      JSON.stringify(incomingRules),
      ts
    );

    res.json({
      settings: {
        mode,
        blockHighRisk: Boolean(blockHighRisk),
        warnMediumRisk: Boolean(warnMediumRisk),
        rules: incomingRules,
        updatedAt: ts
      }
    });
  });

  router.get("/rules", (req, res) => {
    const settings = loadSettings(database, req.user.id);
    res.json({ rules: settings.rules, mode: settings.mode });
  });

  router.put("/rules", (req, res) => {
    const existing = loadSettings(database, req.user.id);
    const rules = normalizeRules({ ...existing.rules, ...(req.body?.rules || req.body || {}) });
    const ts = now();
    database.run(
      `INSERT INTO privacy_guard_settings (user_id, mode, block_high_risk, warn_medium_risk, rules_json, updated_at)
       VALUES (?, ?, ?, ?, ?, ?)
       ON CONFLICT(user_id) DO UPDATE SET
         block_high_risk = excluded.block_high_risk,
         warn_medium_risk = excluded.warn_medium_risk,
         rules_json = excluded.rules_json,
         updated_at = excluded.updated_at`,
      req.user.id,
      existing.mode,
      rules.blockThirdPartySecrets ? 1 : 0,
      rules.warnOnUnknownThirdParty ? 1 : 0,
      JSON.stringify(rules),
      ts
    );
    res.json({ rules, updatedAt: ts });
  });

  router.get("/scans", (req, res) => {
    const decisionFilter = String(req.query?.decision || "").toUpperCase();
    let rows;
    if (["ALLOW", "WARN", "BLOCK"].includes(decisionFilter)) {
      rows = database.all(
        `SELECT * FROM privacy_guard_scans
         WHERE user_id = ? AND decision_code = ?
         ORDER BY created_at DESC LIMIT 50`,
        req.user.id,
        decisionFilter
      );
    } else {
      rows = database.all(
        `SELECT * FROM privacy_guard_scans
         WHERE user_id = ?
         ORDER BY created_at DESC LIMIT 50`,
        req.user.id
      );
    }
    res.json({ scans: rows.map(formatScanRow) });
  });

  router.get("/history", (req, res) => {
    const rows = database.all(
      `SELECT * FROM privacy_guard_scans
       WHERE user_id = ?
       ORDER BY created_at DESC LIMIT 100`,
      req.user.id
    );
    const all = rows.map(formatScanRow);
    const warnings = all.filter((s) => s.decisionCode === "WARN");
    const blocks = all.filter((s) => s.decisionCode === "BLOCK");
    const allows = all.filter((s) => s.decisionCode === "ALLOW");
    res.json({
      all,
      warnings,
      blocks,
      allows,
      counts: { total: all.length, allow: allows.length, warn: warnings.length, block: blocks.length }
    });
  });

  router.post("/scans/:id/acknowledge", (req, res) => {
    const action = req.body?.action === "proceed" ? "proceed" : "abort";
    const ts = now();
    const existing = database.get(
      "SELECT id, decision_code FROM privacy_guard_scans WHERE id = ? AND user_id = ?",
      req.params.id,
      req.user.id
    );
    if (!existing) {
      res.status(404).json({ error: "Scan not found." });
      return;
    }
    if (existing.decision_code === "BLOCK" && action === "proceed") {
      res.status(409).json({ error: "Blocked high-confidence violations cannot be bypassed via warning acknowledgement." });
      return;
    }
    database.run(
      "UPDATE privacy_guard_scans SET user_acknowledgement = ?, acknowledged_at = ? WHERE id = ? AND user_id = ?",
      action,
      ts,
      req.params.id,
      req.user.id
    );
    res.json({ ok: true, id: req.params.id, action, acknowledgedAt: ts });
  });

  // Real controlled Playwright scan for supported URLs
  router.post("/scan", async (req, res) => {
    const targetUrl = String(req.body?.targetUrl || "").trim();
    if (!targetUrl) {
      res.status(400).json({ error: "Target URL is required." });
      return;
    }
    const settings = loadSettings(database, req.user.id);
    const mode = PROTECTION_MODES.includes(req.body?.mode) ? req.body.mode : settings.mode;
    const rules = req.body?.rules ? normalizeRules({ ...settings.rules, ...req.body.rules }) : settings.rules;
    const allowlist = (process.env.PRIVACY_GATE_ALLOWLIST || "").split(",").filter(Boolean);

    const assessment = await runControlledPrivacyGateScan({
      targetUrl,
      fixtureOrigin: config.fixtureOrigin || null,
      mode,
      rules,
      disclosedServices: Array.isArray(req.body?.disclosedServices) ? req.body.disclosedServices : [],
      allowlist
    });

    const { scanId, createdAt } = saveScan(database, req.user.id, assessment);
    res.status(201).json({ id: scanId, createdAt, assessment });
  });

  // Structured evidence evaluation (submitted observations or imported extension logs)
  router.post("/analyze", (req, res) => {
    const targetUrl = String(req.body?.targetUrl || "").trim();
    if (!targetUrl) {
      res.status(400).json({ error: "Target URL is required." });
      return;
    }

    const settings = loadSettings(database, req.user.id);
    const mode = PROTECTION_MODES.includes(req.body?.mode) ? req.body.mode : settings.mode;
    const rules = req.body?.rules ? normalizeRules({ ...settings.rules, ...req.body.rules }) : settings.rules;
    const allowedSources = ["submitted_evidence", "browser_extension", "controlled_playwright"];
    const analysisSource = allowedSources.includes(req.body?.analysisSource)
      ? req.body.analysisSource
      : "submitted_evidence";

    const assessment = evaluatePrivacyGuard({
      targetUrl,
      requests: Array.isArray(req.body?.requests) ? req.body.requests : [],
      formFields: Array.isArray(req.body?.formFields) ? req.body.formFields : [],
      disclosedServices: Array.isArray(req.body?.disclosedServices) ? req.body.disclosedServices : [],
      mode,
      rules,
      analysisSource,
      scanCompleted: req.body?.scanCompleted !== false
    });

    const { scanId, createdAt } = saveScan(database, req.user.id, assessment);
    res.status(201).json({ id: scanId, createdAt, assessment });
  });

  return router;
}
