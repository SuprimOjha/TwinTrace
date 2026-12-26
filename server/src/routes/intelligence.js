import { Router } from "express";
import { analyzePricingPlans, extractPricingFromText } from "../engine/pricingAnalyzer.js";
import { analyzePoliciesAndBehavior } from "../engine/policyAnalyzer.js";

export function createIntelligenceRoutes({ auth }) {
  const router = Router();
  router.use(auth.requireAuth);

  router.post("/pricing/analyze", (req, res) => {
    const result = analyzePricingPlans({
      targetName: req.body?.targetName || "Unspecified Product",
      sourceUrl: req.body?.sourceUrl || "",
      currency: req.body?.currency || null,
      checkedAt: req.body?.checkedAt || Date.now(),
      teamSeats: req.body?.teamSeats ?? 1,
      sourceText: req.body?.sourceText || "",
      plans: Array.isArray(req.body?.plans) ? req.body.plans : []
    });
    res.json({ analysis: result });
  });

  router.post("/pricing/extract", (req, res) => {
    const result = extractPricingFromText({
      text: req.body?.text || "",
      sourceUrl: req.body?.sourceUrl || "",
      checkedAt: Date.now()
    });
    res.json({ extraction: result });
  });

  router.post("/policy/analyze", (req, res) => {
    const result = analyzePoliciesAndBehavior({
      website: req.body?.website || "",
      privacyPolicyText: req.body?.privacyPolicyText || "",
      privacyPolicyUrl: req.body?.privacyPolicyUrl || "",
      termsText: req.body?.termsText || "",
      termsUrl: req.body?.termsUrl || "",
      observedDestinations: Array.isArray(req.body?.observedDestinations)
        ? req.body.observedDestinations
        : []
    });
    res.json({ analysis: result });
  });

  return router;
}
