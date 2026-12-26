import test from "node:test";
import assert from "node:assert/strict";
import { bootTestServer } from "./helpers.js";

test("Pricing Intelligence API extracts conflicts and calculates verified totals only", async () => {
  const srv = await bootTestServer("pricing-api");
  try {
    const user = await srv.registerAndLogin("pricing@example.test");

    const extract = await srv.api("/api/intelligence/pricing/extract", {
      method: "POST",
      cookie: user.cookie,
      body: {
        sourceUrl: "https://vendor.example/pricing",
        text: "Pro $19/month billed monthly.\nPro $25/month."
      }
    });
    srv.assertOk(extract, 200);
    assert.equal(extract.data.extraction.status, "conflicting");

    const analyze = await srv.api("/api/intelligence/pricing/analyze", {
      method: "POST",
      cookie: user.cookie,
      body: {
        targetName: "Vendor",
        sourceUrl: "https://vendor.example/pricing",
        currency: "USD",
        teamSeats: 4,
        plans: [
          {
            name: "Pro",
            sourceType: "official_page",
            monthlyPrice: 20,
            annualPrice: 192,
            seatModel: "included_plus_extra",
            includedSeats: 1,
            extraSeatPriceMonthly: 10,
            optionalAddOns: [{ label: "SLA", amount: 50, period: "monthly" }]
          },
          {
            name: "Enterprise",
            monthlyPrice: null,
            annualPrice: null
          }
        ]
      }
    });
    srv.assertOk(analyze, 200);
    assert.equal(analyze.data.analysis.plans[0].teamMonthlyTotal, 50); // 20 + 3*10
    assert.equal(analyze.data.analysis.plans[1].verificationStatus, "not_verified");
    assert.equal(analyze.data.analysis.plans[1].monthlyTotal, null);
  } finally {
    await srv.close();
  }
});

test("Privacy Gate runs real Chromium controlled scans for safe, uncertain, leaky, and unsupported URLs", async () => {
  const srv = await bootTestServer("privacy-gate-api");
  try {
    const user = await srv.registerAndLogin("gate@example.test");

    // Set protection mode + custom rules
    const rulesRes = await srv.api("/api/privacy-guard/rules", {
      method: "PUT",
      cookie: user.cookie,
      body: {
        rules: {
          blockThirdPartySecrets: true,
          warnOnUnknownThirdParty: true,
          warnOnUnverifiedSite: true,
          blockedDomains: ["blocked-by-user.test"]
        }
      }
    });
    srv.assertOk(rulesRes, 200);

    const modeRes = await srv.api("/api/privacy-guard/settings", {
      method: "PUT",
      cookie: user.cookie,
      body: { mode: "protection" }
    });
    srv.assertOk(modeRes, 200);

    const fxOrigin = srv.config.fixtureOrigin;

    // 1. Safe first-party login -> ALLOW (must NOT block email/password first-party!)
    const safeScan = await srv.api("/api/privacy-guard/scan", {
      method: "POST",
      cookie: user.cookie,
      body: { targetUrl: `${fxOrigin}/fixture/privacy-gate?variant=safe` }
    });
    srv.assertOk(safeScan, 201);
    assert.equal(safeScan.data.assessment.analysisSource, "controlled_playwright");
    assert.equal(safeScan.data.assessment.decisionCode, "ALLOW");

    // 2. Uncertain third-party beacon -> WARN
    const warnScan = await srv.api("/api/privacy-guard/scan", {
      method: "POST",
      cookie: user.cookie,
      body: { targetUrl: `${fxOrigin}/fixture/privacy-gate?variant=uncertain` }
    });
    srv.assertOk(warnScan, 201);
    assert.equal(warnScan.data.assessment.decisionCode, "WARN");

    // Acknowledge the WARN scan
    const ackRes = await srv.api(`/api/privacy-guard/scans/${warnScan.data.id}/acknowledge`, {
      method: "POST",
      cookie: user.cookie,
      body: { action: "proceed" }
    });
    srv.assertOk(ackRes, 200);

    // 3. Leaky checkout sending password & card_number to ads.test -> BLOCK
    const blockScan = await srv.api("/api/privacy-guard/scan", {
      method: "POST",
      cookie: user.cookie,
      body: { targetUrl: `${fxOrigin}/fixture/privacy-gate?variant=leaky` }
    });
    srv.assertOk(blockScan, 201);
    assert.equal(blockScan.data.assessment.decisionCode, "BLOCK");
    assert.equal(blockScan.data.assessment.overallRisk, "Critical");
    const pwEvidence = blockScan.data.assessment.detections.find((d) => d.field === "password" && d.thirdParty);
    assert.ok(pwEvidence, "Should detect password sent to third party");
    assert.equal(pwEvidence.redactedSample, "[REDACTED]");

    // Blocked scan must NOT allow proceed bypass
    const bypass = await srv.api(`/api/privacy-guard/scans/${blockScan.data.id}/acknowledge`, {
      method: "POST",
      cookie: user.cookie,
      body: { action: "proceed" }
    });
    assert.equal(bypass.status, 409);

    // 4. Unsupported external website -> WARN (never auto-approved)
    const extScan = await srv.api("/api/privacy-guard/scan", {
      method: "POST",
      cookie: user.cookie,
      body: { targetUrl: "https://example.com/login" }
    });
    srv.assertOk(extScan, 201);
    assert.equal(extScan.data.assessment.unverified, true);
    assert.equal(extScan.data.assessment.decisionCode, "WARN");

    // 5. History endpoints separate ALLOW / WARN / BLOCK
    const hist = await srv.api("/api/privacy-guard/history", { cookie: user.cookie });
    srv.assertOk(hist, 200);
    assert.equal(hist.data.counts.allow, 1);
    assert.equal(hist.data.counts.warn, 2);
    assert.equal(hist.data.counts.block, 1);
    assert.equal(hist.data.warnings[0].userAcknowledgement !== undefined, true);
  } finally {
    await srv.close();
  }
});

test("Startup Validation API enforces evidenceClass separation and computes real-only summaries", async () => {
  const srv = await bootTestServer("validation-api");
  try {
    const user = await srv.registerAndLogin("founder@example.test");

    // AI suggestion can never masquerade as verified_data
    const aiRes = await srv.api("/api/validation", {
      method: "POST",
      cookie: user.cookie,
      body: {
        kind: "ai_suggestion",
        title: "AI idea review",
        evidenceClass: "verified_data",
        payload: { sourceUrl: "https://example.test", notes: "Brainstorm" }
      }
    });
    srv.assertOk(aiRes, 201);
    assert.equal(aiRes.data.entry.evidenceClass, "ai_suggestion");

    // Verified demand metric
    const demandRes = await srv.api("/api/validation", {
      method: "POST",
      cookie: user.cookie,
      body: {
        kind: "demand_metric",
        title: "Launch Waitlist",
        evidenceClass: "verified_data",
        payload: { waitlistCount: 42, pilotRequests: 5, measuredAt: "2026-12-20" }
      }
    });
    srv.assertOk(demandRes, 201);
    assert.equal(demandRes.data.entry.evidenceClass, "verified_data");

    // Pricing experiment
    const expRes = await srv.api("/api/validation", {
      method: "POST",
      cookie: user.cookie,
      body: {
        kind: "pricing_experiment",
        title: "Pro $19 vs $29",
        evidenceClass: "verified_data",
        payload: { tier: "pro", price: 19, currency: "USD", billingPeriod: "monthly", visitors: 200, conversions: 10, revenue: 190, measuredAt: "2026-12-22" }
      }
    });
    srv.assertOk(expRes, 201);

    // PATCH update
    const patchRes = await srv.api(`/api/validation/${expRes.data.entry.id}`, {
      method: "PATCH",
      cookie: user.cookie,
      body: { payload: { conversions: 12, revenue: 228 } }
    });
    srv.assertOk(patchRes, 200);
    assert.equal(patchRes.data.entry.payload.conversions, 12);

    // Weak-evidence GO decision (no verified links)
    const decRes = await srv.api("/api/validation", {
      method: "POST",
      cookie: user.cookie,
      body: {
        kind: "decision",
        title: "Launch Pro tier",
        evidenceClass: "hypothesis",
        payload: { decision: "GO", linkedEvidenceIds: [] }
      }
    });
    srv.assertOk(decRes, 201);

    const sumRes = await srv.api("/api/validation/summary", { cookie: user.cookie });
    srv.assertOk(sumRes, 200);
    assert.equal(sumRes.data.summary.counts.verifiedData, 2);
    assert.equal(sumRes.data.summary.counts.aiSuggestions, 1);
    assert.equal(sumRes.data.summary.demand.waitlistTotal, 42);
    assert.equal(sumRes.data.summary.conversion.hasVerifiedData, false); // never fabricated!
    assert.equal(sumRes.data.summary.retention.hasVerifiedData, false);
    assert.equal(sumRes.data.summary.experimentStats[0].conversionRatePct, 6); // 12 / 200 = 6%
    assert.equal(sumRes.data.summary.decisionChecks[0].weakEvidenceWarning, true);
  } finally {
    await srv.close();
  }
});
