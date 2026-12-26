import test from "node:test";
import assert from "node:assert/strict";
import {
  analyzePricingPlans,
  calculatePlanTotals,
  extractPricingFromText,
  parseStrictPrice
} from "../../src/engine/pricingAnalyzer.js";

test("parseStrictPrice rejects empty, negative, ambiguous, and malformed values", () => {
  assert.equal(parseStrictPrice(""), null);
  assert.equal(parseStrictPrice(null), null);
  assert.equal(parseStrictPrice(undefined), null);
  assert.equal(parseStrictPrice(-10), null);
  assert.equal(parseStrictPrice("-$10"), null);
  assert.equal(parseStrictPrice("$10-20"), null);
  assert.equal(parseStrictPrice("10/20"), null);
  assert.equal(parseStrictPrice("Contact sales"), null);
  assert.equal(parseStrictPrice("19.99.00"), null);
  assert.equal(parseStrictPrice(0), 0);
  assert.equal(parseStrictPrice("$1,250.50"), 1250.5);
  assert.equal(parseStrictPrice("NPR 1500"), 1500);
});

test("Pricing handles monthly-only and annual-only billing distinctly", () => {
  const monthlyOnly = calculatePlanTotals(
    {
      name: "Monthly Plan",
      currency: "USD",
      sourceUrl: "https://vendor.example/pricing",
      sourceType: "official_page",
      monthlyPrice: 25,
      seatModel: "flat",
      includedSeats: 5
    },
    5
  );
  assert.equal(monthlyOnly.verificationStatus, "verified");
  assert.equal(monthlyOnly.billingPeriod, "monthly");
  assert.equal(monthlyOnly.monthlyTotal, 25);
  assert.equal(monthlyOnly.annualTotalVerified, null); // no verified annual plan!
  assert.equal(monthlyOnly.annualCostAtMonthlyRate, 300); // 12 × 25
  assert.equal(monthlyOnly.annualBasis, "monthly_rate_times_12");
  assert.equal(monthlyOnly.annualDiscountPct, null);

  const annualOnly = calculatePlanTotals(
    {
      name: "Annual Plan",
      currency: "EUR",
      sourceUrl: "https://vendor.example/pricing",
      sourceType: "official_page",
      annualPrice: 240,
      seatModel: "flat",
      includedSeats: 5
    },
    5
  );
  assert.equal(annualOnly.billingPeriod, "annual");
  assert.equal(annualOnly.baseMonthlyPrice, null);
  assert.equal(annualOnly.monthlyTotal, null);
  assert.equal(annualOnly.annualTotalVerified, 240);
  assert.equal(annualOnly.monthlyEquivalentFromAnnual, 20);
  assert.equal(annualOnly.annualBasis, "verified_annual_billing");
});

test("Pricing calculates per-seat and included-plus-extra seats accurately", () => {
  const perSeat = calculatePlanTotals(
    {
      name: "Team Per-Seat",
      currency: "USD",
      sourceUrl: "https://vendor.example/pricing",
      sourceType: "official_page",
      monthlyPrice: 12,
      annualPrice: 120,
      seatModel: "per_seat"
    },
    8
  );
  assert.equal(perSeat.teamMonthlyTotal, 96); // 8 * 12
  assert.equal(perSeat.teamAnnualTotal, 960); // 8 * 120
  assert.equal(perSeat.teamAnnualBasis, "verified_annual_billing");
  assert.ok(perSeat.calculationBreakdown.some((b) => b.label.includes("8 seats")));

  const missingExtra = calculatePlanTotals(
    {
      name: "Unclear Extra Seat",
      currency: "USD",
      sourceUrl: "https://vendor.example/pricing",
      sourceType: "official_page",
      monthlyPrice: 40,
      seatModel: "included_plus_extra",
      includedSeats: 3
      // extraSeatPrice omitted!
    },
    6
  );
  assert.equal(missingExtra.teamMonthlyTotal, null);
  assert.ok(missingExtra.priceIssues.some((i) => i.type === "missing_extra_seat_price"));
});

test("Mandatory charges enter total while optional add-ons and usage-based charges remain separate", () => {
  const calc = calculatePlanTotals(
    {
      name: "Pro",
      currency: "USD",
      sourceUrl: "https://vendor.example/pricing",
      sourceType: "official_page",
      monthlyPrice: 30,
      annualPrice: 300,
      seatModel: "flat",
      includedSeats: 5,
      mandatoryCharges: [
        { label: "Platform fee", amount: 10, period: "monthly", verified: true },
        { label: "Onboarding fee", amount: 50, period: "one_time", verified: true }
      ],
      optionalAddOns: [{ label: "Priority SLA", amount: 25, period: "monthly", verified: true }],
      usageBasedCharges: [{ label: "API overage", amount: 5, period: "per_unit", unit: "10k calls", verified: true }]
    },
    3
  );
  assert.equal(calc.monthlyTotal, 40); // 30 + 10 mandatory (NOT +25 optional, NOT +5 usage)
  assert.equal(calc.annualTotalVerified, 420); // 300 + 10*12 mandatory
  assert.equal(calc.mandatoryOneTimeSum, 50);
  assert.equal(calc.optionalAddOns.length, 1);
  assert.equal(calc.usageBasedCharges.length, 1);
});

test("Missing, conflicting, and illustrative prices never produce misleading totals", () => {
  const missing = calculatePlanTotals({ name: "Empty Plan" }, 5);
  assert.equal(missing.verificationStatus, "not_verified");
  assert.equal(missing.monthlyTotal, null);
  assert.equal(missing.annualTotal12Mo, null);
  assert.equal(missing.teamMonthlyTotal, null);

  const conflicting = calculatePlanTotals(
    {
      name: "Conflicting Plan",
      currency: "USD",
      sourceUrl: "https://vendor.example/pricing",
      monthlyPrice: 20,
      annualPrice: 300, // > 12 × 20!
      conflictingPrices: [{ amount: 20 }, { amount: 29 }]
    },
    2
  );
  assert.equal(conflicting.verificationStatus, "conflicting");
  assert.equal(conflicting.monthlyTotal, null);
  assert.equal(conflicting.teamMonthlyTotal, null);

  const illustrative = calculatePlanTotals(
    {
      name: "Demo Plan",
      currency: "USD",
      monthlyPrice: 20,
      annualPrice: 180,
      illustrative: true
    },
    5
  );
  assert.equal(illustrative.verificationStatus, "illustrative");
  assert.equal(illustrative.monthlyTotal, null);
  assert.equal(illustrative.teamMonthlyTotal, null);
});

test("extractPricingFromText detects candidates and flags conflicting prices", () => {
  const extraction = extractPricingFromText({
    sourceUrl: "https://vendor.example/pricing",
    text: "Pro $20/month billed monthly.\nPro $29/month on legacy page.\nPremium $49/user/month."
  });
  assert.equal(extraction.currency, "USD");
  assert.equal(extraction.status, "conflicting");
  assert.ok(extraction.conflicts.length >= 1);
  assert.ok(extraction.candidates.some((c) => c.perSeat && c.amount === 49));

  const empty = extractPricingFromText({ text: "Contact sales for custom enterprise pricing." });
  assert.equal(empty.status, "not_verified");
  assert.equal(empty.candidates.length, 0);
});

test("analyzePricingPlans records sourceUrl, timestamp, and limitations", () => {
  const ts = 1766700000000;
  const result = analyzePricingPlans({
    targetName: "Vendor X",
    sourceUrl: "https://vendorx.example/pricing",
    currency: "USD",
    checkedAt: ts,
    teamSeats: 4,
    plans: [{ name: "Pro", monthlyPrice: 15, seatModel: "per_seat" }]
  });
  assert.equal(result.sourceUrl, "https://vendorx.example/pricing");
  assert.equal(result.lastCheckedAt, ts);
  assert.equal(result.plans[0].teamMonthlyTotal, 60);
  assert.ok(result.limitations.length >= 2);
});
