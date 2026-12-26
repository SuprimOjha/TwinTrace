import test from "node:test";
import assert from "node:assert/strict";
import { evaluatePrivacyGuard, classifyDestination } from "../../src/engine/privacyGuard.js";
import { analyzePricingPlans } from "../../src/engine/pricingAnalyzer.js";
import { analyzePoliciesAndBehavior } from "../../src/engine/policyAnalyzer.js";

test("Privacy Guard classifies sensitive data A-E, redacts secrets, and never blocks first-party login", () => {
  const safeLogin = evaluatePrivacyGuard({
    targetUrl: "https://app.example.test/login",
    formFields: [
      { name: "email", value: "alex@example.test" },
      { name: "password", value: "super-secret-password" }
    ],
    requests: [
      {
        url: "https://app.example.test/api/login",
        method: "POST",
        body: { email: "alex@example.test", password: "super-secret-password" }
      }
    ],
    mode: "protection"
  });

  assert.equal(safeLogin.overallRisk, "Low");
  assert.equal(safeLogin.decision, "Allow");
  assert.ok(safeLogin.detections.some((d) => d.category === "Category A" && d.observationType === "direct"));
  const pwDetection = safeLogin.detections.find((d) => d.field === "password");
  assert.equal(pwDetection.redactedSample, "[REDACTED]");
});

test("Privacy Guard blocks third-party secret transmission in protection mode and warns in warning mode", () => {
  const payload = {
    targetUrl: "https://shop.example.test/checkout",
    requests: [
      {
        url: "https://ads.test/collect?email=alex@example.test",
        method: "POST",
        body: { password: "secret-password", card_number: "4111111111111111" }
      }
    ]
  };

  const blocked = evaluatePrivacyGuard({ ...payload, mode: "protection" });
  assert.equal(blocked.overallRisk, "Critical");
  assert.equal(blocked.decision, "Block");

  const warned = evaluatePrivacyGuard({ ...payload, mode: "warning" });
  assert.equal(warned.decision, "Warn and Require Review");

  const monitored = evaluatePrivacyGuard({ ...payload, mode: "monitoring" });
  assert.equal(monitored.decision, "Allow");
});

test("Destination classifier distinguishes first-party, Google services, and unknown third parties", () => {
  assert.equal(classifyDestination("app.example.test", "app.example.test").thirdParty, false);
  const ga = classifyDestination("www.google-analytics.com", "app.example.test");
  assert.equal(ga.service, "Google Analytics");
  assert.equal(ga.recognized, true);
  assert.equal(classifyDestination("tracker.unknown.test", "app.example.test").recognized, false);
});

test("Pricing Analyzer calculates monthly, annual, team costs, and hidden-cost warnings without fabricating fees", () => {
  const result = analyzePricingPlans({
    targetName: "Example SaaS",
    teamSeats: 5,
    plans: [
      {
        name: "Pro",
        tier: "pro",
        monthlyPrice: 20,
        annualPrice: 180,
        includedSeats: 1,
        extraSeatPrice: 15,
        annualPresentedAsMonthly: true,
        autoRenewTrial: true
      },
      {
        name: "Premium",
        tier: "premium",
        monthlyPrice: 50,
        annualPrice: 480,
        includedSeats: 5,
        usageLimit: "100,000 events/mo",
        renewalConditions: "Renews annually",
        cancellationTerms: "Cancel anytime in settings",
        extraChargesNote: "No extra fees"
      }
    ]
  });

  assert.equal(result.plans[0].annualTotal12Mo, 180);
  assert.equal(result.plans[0].monthlyEquivalentFromAnnual, 15);
  assert.equal(result.plans[0].annualDiscountPct, 25);
  assert.equal(result.plans[0].teamMonthlyTotal, 80); // 20 + 4*15
  assert.equal(result.plans[0].storageLimit, "Not disclosed");
  assert.ok(result.hiddenCostWarnings.some((w) => w.indicator.includes("Annual billing")));
  assert.ok(result.hiddenCostWarnings.some((w) => w.indicator.includes("Trial period")));
});

test("Policy Analyzer separates Privacy Policy & Terms and compares against observed Google services", () => {
  const result = analyzePoliciesAndBehavior({
    privacyPolicyText: "We collect your email and use Google Analytics to measure traffic.",
    termsText: "These terms govern your use of the service.",
    observedDestinations: [
      { domain: "www.google-analytics.com", service: "Google Analytics", thirdParty: true, requestCount: 3, categories: ["Category D"] },
      { domain: "connect.facebook.net", service: "Meta Pixel", thirdParty: true, requestCount: 2, categories: ["Category D"] }
    ]
  });

  assert.equal(result.privacyPolicy.provided, true);
  assert.equal(result.termsAndConditions.provided, true);
  assert.equal(result.googleServices.length, 1);
  assert.equal(result.googleServices[0].disclosureStatus, "Clear");

  const gaComp = result.comparisons.find((c) => c.destination === "www.google-analytics.com");
  const fbComp = result.comparisons.find((c) => c.destination === "connect.facebook.net");
  assert.equal(gaComp.result, "Consistent with disclosed behavior");
  assert.equal(fbComp.result, "Potentially inconsistent");
});
