/**
 * Pro & Premium Subscription Pricing Intelligence Engine.
 * Calculates verified monthly, annual, and team totals, detects hidden-cost
 * indicators, and computes a transparent Pricing Transparency Score.
 * Never invents undisclosed fees; missing values are labeled "Not disclosed".
 */

function parseNumber(val) {
  if (typeof val === "number" && Number.isFinite(val)) return val;
  if (typeof val === "string") {
    const cleaned = val.replace(/[^0-9.]/g, "");
    if (!cleaned) return null;
    const n = Number(cleaned);
    return Number.isFinite(n) ? n : null;
  }
  return null;
}

export function calculatePlanTotals(plan = {}, teamSeats = 5) {
  const baseMonthly = parseNumber(plan.monthlyPrice);
  const annualBilled = parseNumber(plan.annualPrice);
  const includedSeats = parseNumber(plan.includedSeats) ?? 1;
  const extraSeatPrice = parseNumber(plan.extraSeatPrice);
  const requiredAddOn = parseNumber(plan.requiredAddOnPrice) ?? 0;

  const monthlyTotal =
    baseMonthly !== null ? Number((baseMonthly + requiredAddOn).toFixed(2)) : null;

  const annualTotal12Mo =
    annualBilled !== null
      ? Number((annualBilled + requiredAddOn * 12).toFixed(2))
      : monthlyTotal !== null
        ? Number((monthlyTotal * 12).toFixed(2))
        : null;

  const monthlyEquivalentFromAnnual =
    annualTotal12Mo !== null ? Number((annualTotal12Mo / 12).toFixed(2)) : null;

  let annualDiscountPct = null;
  if (monthlyTotal && monthlyEquivalentFromAnnual && monthlyTotal > 0) {
    const diff = ((monthlyTotal - monthlyEquivalentFromAnnual) / monthlyTotal) * 100;
    annualDiscountPct = diff > 0 ? Math.round(diff) : 0;
  }

  const extraSeats = Math.max(0, teamSeats - includedSeats);
  let teamMonthlyTotal = null;
  if (monthlyTotal !== null) {
    if (extraSeats === 0) {
      teamMonthlyTotal = monthlyTotal;
    } else if (extraSeatPrice !== null) {
      teamMonthlyTotal = Number((monthlyTotal + extraSeats * extraSeatPrice).toFixed(2));
    } else if (plan.perSeatPricing) {
      teamMonthlyTotal = Number((monthlyTotal * teamSeats).toFixed(2));
    }
  }

  const teamAnnualTotal =
    teamMonthlyTotal !== null ? Number((teamMonthlyTotal * 12).toFixed(2)) : null;

  return {
    name: plan.name || "Unnamed Plan",
    tier: plan.tier || "pro",
    baseMonthlyPrice: baseMonthly,
    annualBilledPrice: annualBilled,
    monthlyTotal,
    annualTotal12Mo,
    monthlyEquivalentFromAnnual,
    annualDiscountPct,
    includedSeats,
    extraSeatPrice,
    teamSeats,
    teamMonthlyTotal,
    teamAnnualTotal,
    storageLimit: plan.storageLimit || "Not disclosed",
    usageLimit: plan.usageLimit || "Not disclosed",
    extraChargesNote: plan.extraChargesNote || "Additional charges not clearly disclosed",
    renewalConditions: plan.renewalConditions || "Not disclosed",
    cancellationTerms: plan.cancellationTerms || "Not disclosed",
    trialDuration: plan.trialDuration || "Not disclosed",
    features: Array.isArray(plan.features) ? plan.features : []
  };
}

export function analyzePricingPlans({ targetName = "Website", plans = [], teamSeats = 5, sourceUrl = "" }) {
  const calculated = plans.map((p) => calculatePlanTotals(p, teamSeats));
  const hiddenCostWarnings = [];

  for (const plan of plans) {
    const label = plan.name || plan.tier || "Plan";
    if (plan.annualPresentedAsMonthly) {
      hiddenCostWarnings.push({
        plan: label,
        indicator: "Annual billing presented as a monthly equivalent",
        evidence: plan.evidenceText || "Displayed monthly rate requires annual upfront payment."
      });
    }
    if (plan.perSeatPricing && !plan.seatPriceClear) {
      hiddenCostWarnings.push({
        plan: label,
        indicator: "Per-user charges not obvious in headline price",
        evidence: plan.evidenceText || "Per-seat pricing multiplies total cost for teams."
      });
    }
    if (plan.autoRenewTrial) {
      hiddenCostWarnings.push({
        plan: label,
        indicator: "Trial period automatically renews into paid billing",
        evidence: plan.renewalConditions || "Trial converts automatically unless canceled."
      });
    }
    if (parseNumber(plan.requiredAddOnPrice) > 0) {
      hiddenCostWarnings.push({
        plan: label,
        indicator: "Important features available only as paid add-ons",
        evidence: `Add-on charge: $${plan.requiredAddOnPrice}/mo`
      });
    }
    if (!plan.usageLimit || plan.usageLimit === "Not disclosed") {
      hiddenCostWarnings.push({
        plan: label,
        indicator: "Usage limits not clearly disclosed",
        evidence: "Unable to verify usage cap from provided pricing details."
      });
    }
  }

  // Pricing Transparency Score (0–100) based strictly on disclosed factors
  const factors = [
    { name: "Pricing clarity", met: calculated.length > 0 && calculated.every((p) => p.baseMonthlyPrice !== null) },
    { name: "Billing interval clarity", met: calculated.length > 0 && calculated.every((p) => p.annualBilledPrice !== null || !plans.some((x) => x.annualPresentedAsMonthly)) },
    { name: "Additional fee disclosure", met: plans.length > 0 && plans.every((p) => Boolean(p.extraChargesNote)) },
    { name: "Usage limit disclosure", met: calculated.length > 0 && calculated.every((p) => p.usageLimit !== "Not disclosed") },
    { name: "Renewal transparency", met: calculated.length > 0 && calculated.every((p) => p.renewalConditions !== "Not disclosed") },
    { name: "Cancellation transparency", met: calculated.length > 0 && calculated.every((p) => p.cancellationTerms !== "Not disclosed") }
  ];

  const metCount = factors.filter((f) => f.met).length;
  const transparencyScore = Math.round((metCount / factors.length) * 100);

  return {
    targetName,
    sourceUrl: sourceUrl || "Not disclosed",
    checkedAt: Date.now(),
    plans: calculated,
    hiddenCostWarnings,
    transparencyScore,
    factors
  };
}
