import { Router } from "express";
import { newId, now } from "../lib/util.js";

const VALID_KINDS = new Set([
  "problem",
  "interview",
  "competitor",
  "sprint",
  "hypothesis",
  "decision",
  "pricing_experiment",
  "demand_metric",
  "retention_metric",
  "conversion_metric",
  "ai_suggestion"
]);

const VALID_EVIDENCE_CLASSES = new Set(["verified_data", "hypothesis", "ai_suggestion"]);

function normalizeEvidenceClass(kind, requestedClass, payload = {}) {
  if (kind === "ai_suggestion") return "ai_suggestion";
  if (kind === "hypothesis") return "hypothesis";
  if (requestedClass === "verified_data") {
    // Require either a source URL or explicit measurement/interview date before labeling verified_data
    const hasEvidence =
      Boolean(String(payload.sourceUrl || "").trim()) ||
      Boolean(String(payload.measuredAt || payload.interviewDate || payload.cohort || "").trim()) ||
      Boolean(payload.verified === true);
    return hasEvidence ? "verified_data" : "hypothesis";
  }
  if (VALID_EVIDENCE_CLASSES.has(requestedClass)) return requestedClass;
  if (payload.sourceUrl && String(payload.sourceUrl).trim()) return "verified_data";
  return "hypothesis";
}

function formatEntry(r) {
  const payload = JSON.parse(r.payload_json || "{}");
  const evidenceClass = r.evidence_class || normalizeEvidenceClass(r.kind, payload.evidenceClass, payload);
  return {
    id: r.id,
    kind: r.kind,
    title: r.title,
    evidenceClass,
    payload: { ...payload, evidenceClass },
    createdAt: r.created_at,
    updatedAt: r.updated_at
  };
}

function computeSummary(entries = []) {
  const verified = entries.filter((e) => e.evidenceClass === "verified_data");
  const hypotheses = entries.filter((e) => e.evidenceClass === "hypothesis");
  const aiSuggestions = entries.filter((e) => e.evidenceClass === "ai_suggestion");

  const interviews = entries.filter((e) => e.kind === "interview");
  const verifiedInterviews = interviews.filter((e) => e.evidenceClass === "verified_data");
  const competitors = entries.filter((e) => e.kind === "competitor");
  const verifiedCompetitors = competitors.filter((e) => e.evidenceClass === "verified_data");
  const demandEntries = verified.filter((e) => e.kind === "demand_metric");
  const conversionEntries = verified.filter((e) => e.kind === "conversion_metric");
  const retentionEntries = verified.filter((e) => e.kind === "retention_metric");
  const pricingExperiments = entries.filter((e) => e.kind === "pricing_experiment");
  const decisions = entries.filter((e) => e.kind === "decision");

  // Real demand totals (only from verified_data demand_metric entries)
  const totalWaitlist = demandEntries.reduce((acc, e) => acc + (Number(e.payload.waitlistCount) || 0), 0);
  const totalPilotRequests = demandEntries.reduce((acc, e) => acc + (Number(e.payload.pilotRequests) || 0), 0);

  // Real conversion funnel (only from verified_data conversion_metric entries)
  const totalVisitors = conversionEntries.reduce((acc, e) => acc + (Number(e.payload.visitors) || 0), 0);
  const totalSignups = conversionEntries.reduce((acc, e) => acc + (Number(e.payload.signups) || 0), 0);
  const totalPaid = conversionEntries.reduce((acc, e) => acc + (Number(e.payload.paidConversions) || 0), 0);
  const visitorToSignupPct = totalVisitors > 0 ? Number(((totalSignups / totalVisitors) * 100).toFixed(2)) : null;
  const signupToPaidPct = totalSignups > 0 ? Number(((totalPaid / totalSignups) * 100).toFixed(2)) : null;

  // Real retention average (only from verified_data retention_metric entries)
  const retValues = retentionEntries
    .map((e) => Number(e.payload.retentionRatePct))
    .filter((n) => Number.isFinite(n) && n >= 0 && n <= 100);
  const avgRetentionPct =
    retValues.length > 0
      ? Number((retValues.reduce((a, b) => a + b, 0) / retValues.length).toFixed(1))
      : null;

  // Pricing experiment conversion rates (computed strictly from actual visitors & conversions)
  const experimentStats = pricingExperiments.map((e) => {
    const visitors = Number(e.payload.visitors) || 0;
    const conversions = Number(e.payload.conversions) || 0;
    const revenue = Number(e.payload.revenue) || 0;
    return {
      id: e.id,
      title: e.title,
      tier: e.payload.tier || "unspecified",
      price: e.payload.price ?? null,
      currency: e.payload.currency || "USD",
      billingPeriod: e.payload.billingPeriod || "monthly",
      visitors,
      conversions,
      revenue,
      conversionRatePct: visitors > 0 ? Number(((conversions / visitors) * 100).toFixed(2)) : null,
      status: visitors > 0 ? "measured" : "insufficient_data",
      evidenceClass: e.evidenceClass
    };
  });

  // Check decision backing quality
  const decisionChecks = decisions.map((d) => {
    const linkedIds = Array.isArray(d.payload.linkedEvidenceIds) ? d.payload.linkedEvidenceIds : [];
    const linkedEntries = linkedIds.map((id) => entries.find((e) => e.id === id)).filter(Boolean);
    const verifiedLinks = linkedEntries.filter((e) => e.evidenceClass === "verified_data").length;
    const choice = String(d.payload.decision || "HOLD").toUpperCase();
    return {
      id: d.id,
      title: d.title,
      decision: choice,
      verifiedEvidenceCount: verifiedLinks,
      totalLinked: linkedEntries.length,
      weakEvidenceWarning: choice === "GO" && verifiedLinks === 0
    };
  });

  return {
    counts: {
      total: entries.length,
      verifiedData: verified.length,
      hypotheses: hypotheses.length,
      aiSuggestions: aiSuggestions.length,
      interviews: interviews.length,
      verifiedInterviews: verifiedInterviews.length,
      competitors: competitors.length,
      verifiedCompetitors: verifiedCompetitors.length,
      pricingExperiments: pricingExperiments.length,
      decisions: decisions.length
    },
    demand: {
      hasVerifiedData: demandEntries.length > 0,
      waitlistTotal: demandEntries.length > 0 ? totalWaitlist : null,
      pilotRequestsTotal: demandEntries.length > 0 ? totalPilotRequests : null,
      recordCount: demandEntries.length
    },
    conversion: {
      hasVerifiedData: conversionEntries.length > 0 && totalVisitors > 0,
      visitors: conversionEntries.length > 0 ? totalVisitors : null,
      signups: conversionEntries.length > 0 ? totalSignups : null,
      paidConversions: conversionEntries.length > 0 ? totalPaid : null,
      visitorToSignupPct,
      signupToPaidPct,
      recordCount: conversionEntries.length
    },
    retention: {
      hasVerifiedData: retValues.length > 0,
      avgRetentionPct,
      cohortsMeasured: retValues.length
    },
    experimentStats,
    decisionChecks
  };
}

export function createValidationRoutes({ database, auth }) {
  const router = Router();
  router.use(auth.requireAuth);

  router.get("/", (req, res) => {
    const rows = database.all(
      `SELECT id, kind, title, evidence_class, payload_json, created_at, updated_at
       FROM validation_entries WHERE user_id = ? ORDER BY updated_at DESC`,
      req.user.id
    );
    const entries = rows.map(formatEntry);
    res.json({ entries, summary: computeSummary(entries) });
  });

  router.get("/summary", (req, res) => {
    const rows = database.all(
      `SELECT id, kind, title, evidence_class, payload_json, created_at, updated_at
       FROM validation_entries WHERE user_id = ? ORDER BY updated_at DESC`,
      req.user.id
    );
    res.json({ summary: computeSummary(rows.map(formatEntry)) });
  });

  router.post("/", (req, res) => {
    const kind = String(req.body?.kind || "");
    const title = String(req.body?.title || "").trim();
    if (!VALID_KINDS.has(kind) || !title) {
      res.status(400).json({ error: "Valid kind and title are required." });
      return;
    }

    const id = newId();
    const ts = now();
    const rawPayload = req.body?.payload && typeof req.body.payload === "object" ? req.body.payload : {};
    const evidenceClass = normalizeEvidenceClass(kind, req.body?.evidenceClass || rawPayload.evidenceClass, rawPayload);
    const payload = {
      ...rawPayload,
      evidenceClass,
      verified: evidenceClass === "verified_data"
    };

    database.run(
      `INSERT INTO validation_entries (id, user_id, kind, title, evidence_class, payload_json, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      id,
      req.user.id,
      kind,
      title,
      evidenceClass,
      JSON.stringify(payload),
      ts,
      ts
    );

    res.status(201).json({
      entry: { id, kind, title, evidenceClass, payload, createdAt: ts, updatedAt: ts }
    });
  });

  router.patch("/:id", (req, res) => {
    const existing = database.get(
      "SELECT id, kind, title, evidence_class, payload_json, created_at FROM validation_entries WHERE id = ? AND user_id = ?",
      req.params.id,
      req.user.id
    );
    if (!existing) {
      res.status(404).json({ error: "Validation entry not found." });
      return;
    }

    const title = req.body?.title !== undefined ? String(req.body.title).trim() : existing.title;
    if (!title) {
      res.status(400).json({ error: "Title cannot be empty." });
      return;
    }
    const prevPayload = JSON.parse(existing.payload_json || "{}");
    const mergedPayload =
      req.body?.payload && typeof req.body.payload === "object"
        ? { ...prevPayload, ...req.body.payload }
        : prevPayload;
    const evidenceClass = normalizeEvidenceClass(
      existing.kind,
      req.body?.evidenceClass || mergedPayload.evidenceClass || existing.evidence_class,
      mergedPayload
    );
    const finalPayload = {
      ...mergedPayload,
      evidenceClass,
      verified: evidenceClass === "verified_data"
    };
    const ts = now();

    database.run(
      "UPDATE validation_entries SET title = ?, evidence_class = ?, payload_json = ?, updated_at = ? WHERE id = ? AND user_id = ?",
      title,
      evidenceClass,
      JSON.stringify(finalPayload),
      ts,
      req.params.id,
      req.user.id
    );

    res.json({
      entry: {
        id: existing.id,
        kind: existing.kind,
        title,
        evidenceClass,
        payload: finalPayload,
        createdAt: existing.created_at,
        updatedAt: ts
      }
    });
  });

  router.delete("/:id", (req, res) => {
    database.run(
      "DELETE FROM validation_entries WHERE id = ? AND user_id = ?",
      req.params.id,
      req.user.id
    );
    res.json({ ok: true });
  });

  return router;
}
