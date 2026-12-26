import { Router } from "express";
import { analyzePricingPlans } from "../engine/pricingAnalyzer.js";
import { analyzePoliciesAndBehavior } from "../engine/policyAnalyzer.js";

export function createIntelligenceRoutes({ auth }) {
  const router = Router();
  router.use(auth.requireAuth);

  router.post("/pricing/analyze", (req, res) => {
    const result = analyzePricingPlans({
      targetName: req.body?.targetName || "Website",
      sourceUrl: req.body?.sourceUrl || "",
      teamSeats: Number(req.body?.teamSeats) || 5,
      plans: Array.isArray(req.body?.plans) ? req.body.plans : []
    });
    res.json({ analysis: result });
  });

  router.post("/policy/analyze", (req, res) => {
    const result = analyzePoliciesAndBehavior({
      privacyPolicyText: req.body?.privacyPolicyText || "",
      termsText: req.body?.termsText || "",
      observedDestinations: Array.isArray(req.body?.observedDestinations)
        ? req.body.observedDestinations
        : []
    });
    res.json({ analysis: result });
  });

  return router;
}
