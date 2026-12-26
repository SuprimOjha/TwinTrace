/**
 * Pro & Premium Subscription Pricing Intelligence Engine.
 *
 * Strict Integrity Rules:
 *  - Never generates random, placeholder, or AI-invented prices.
 *  - Empty strings, NaN, negative values, or ambiguous text return null ("Not verified").
 *  - Records source URL, currency, billing period, verification status, and last-checked timestamp.
 *  - Distinguishes monthly billing from annual billing (never blurs projected 12× monthly with a verified annual rate).
 *  - Calculates additional user costs strictly from the declared seat-pricing structure.
 *  - Includes ONLY verified mandatory charges in actual totals.
 *  - Clearly separates optional add-ons and usage-based charges from fixed totals.
 *  - Flags illustrative prices so they are never treated as real subscription prices.
 *  - Surfaces missing, unclear, and conflicting pricing information honestly.
 */

export const SUPPORTED_CURRENCIES = ["USD", "EUR", "GBP", "NPR", "INR", "CAD", "AUD", "JPY", "CHF"];
export const BILLING_PERIODS = ["monthly", "annual", "both", "one_time", "usage_only", "unknown"];
export const SEAT_MODELS = ["flat", "per_seat", "included_plus_extra", "unknown"];
export const VERIFICATION_STATUSES = [
  "verified",
  "user_supplied",
  "illustrative",
  "conflicting",
  "unclear",
  "not_verified"
];

const CURRENCY_SYMBOLS = {
  USD: "$",
  EUR: "€",
  GBP: "£",
  NPR: "NPR ",
  INR: "₹",
  CAD: "CA$",
  AUD: "A$",
  JPY: "¥",
  CHF: "CHF "
};

export function formatMoney(amount, currency = "USD") {
  if (amount === null || amount === undefined || !Number.isFinite(amount)) {
    return "Not verified";
  }
  const code = String(currency || "USD").toUpperCase();
  const sym = CURRENCY_SYMBOLS[code] || `${code} `;
  const formatted = code === "JPY" ? Math.round(amount).toLocaleString("en-US") : amount.toFixed(2);
  return `${sym}${formatted}`;
}

/**
 * Strictly parses a numeric price value.
 * Returns null for empty strings, ambiguous strings (multiple numbers/dots),
 * negative values, null, undefined, booleans, or non-finite values.
 */
export function parseStrictPrice(val) {
  if (val === null || val === undefined || val === "" || typeof val === "boolean") {
    return null;
  }
  if (typeof val === "number") {
    if (!Number.isFinite(val) || val < 0) return null;
    return Number(val.toFixed(4));
  }
  if (typeof val === "string") {
    const trimmed = val.trim();
    if (!trimmed) return null;
    // Reject negative values or obvious non-numeric ranges/slashes like "10-20" or "10/20"
    if (/^-|\d\s*[-–/]\s*\d/.test(trimmed)) return null;
    // Reject ambiguous "contact us", "varies", "custom", etc.
    if (/contact|custom|varies|tbd|n\/a|unknown|quote/i.test(trimmed)) return null;
    // Strip leading currency symbols/codes and commas
    const normalized = trimmed
      .replace(/^(USD|EUR|GBP|NPR|INR|CAD|AUD|JPY|CHF|Rs\.?|CA\$|A\$|\$|€|£|₹|¥)\s*/i, "")
      .replace(/\s*(USD|EUR|GBP|NPR|INR|CAD|AUD|JPY|CHF)$/i, "")
      .replace(/,/g, "")
      .trim();
    if (!/^\d+(\.\d{1,4})?$/.test(normalized)) return null;
    const n = Number(normalized);
    if (!Number.isFinite(n) || n < 0) return null;
    return Number(n.toFixed(4));
  }
  return null;
}

export function parseStrictInt(val) {
  if (val === null || val === undefined || val === "" || typeof val === "boolean") {
    return null;
  }
  const n = typeof val === "number" ? val : Number(String(val).trim());
  if (!Number.isFinite(n) || !Number.isInteger(n) || n < 0) return null;
  return n;
}

export function isValidHttpUrl(raw) {
  if (!raw || typeof raw !== "string") return false;
  try {
    const u = new URL(raw.trim());
    return u.protocol === "https:" || u.protocol === "http:";
  } catch {
    return false;
  }
}

export function detectCurrency(text = "") {
  const s = String(text || "");
  if (/\bNPR\b|\bRs\.?\b/i.test(s)) return "NPR";
  if (/\bINR\b|₹/.test(s)) return "INR";
  if (/\bEUR\b|€/.test(s)) return "EUR";
  if (/\bGBP\b|£/.test(s)) return "GBP";
  if (/\bCAD\b|CA\$/i.test(s)) return "CAD";
  if (/\bAUD\b|A\$/i.test(s)) return "AUD";
  if (/\bJPY\b|¥/.test(s)) return "JPY";
  if (/\bCHF\b/i.test(s)) return "CHF";
  if (/\bUSD\b|\$/.test(s)) return "USD";
  return null;
}

/**
 * Normalizes a charge item (mandatory add-on, optional add-on, or usage-based charge).
 */
function normalizeChargeItem(item, defaultCategory) {
  if (!item || typeof item !== "object") return null;
  const label = String(item.label || item.name || "").trim() || "Unnamed charge";
  const amount = parseStrictPrice(item.amount ?? item.price);
  const periodRaw = String(item.period || item.billingPeriod || "monthly").toLowerCase();
  const period = ["monthly", "annual", "one_time", "per_unit", "per_seat_monthly", "per_seat_annual", "unknown"].includes(periodRaw)
    ? periodRaw
    : "unknown";
  const verified = item.verified !== false && amount !== null && period !== "unknown";
  const unit = item.unit ? String(item.unit).trim() : null;
  const note = item.note ? String(item.note).trim() : "";

  return {
    category: defaultCategory,
    label,
    amount,
    period,
    unit,
    verified,
    status: verified ? "verified" : "not_verified",
    note
  };
}

function round2(n) {
  return Number(n.toFixed(2));
}

function normalizeSourceInfo(plan, globalSourceUrl, globalCheckedAt) {
  const sourceUrl = String(plan.sourceUrl || globalSourceUrl || "").trim();
  const hasValidSourceUrl = isValidHttpUrl(sourceUrl);
  const illustrative = Boolean(plan.illustrative || plan.sourceType === "illustrative");
  const lastCheckedAt = plan.lastCheckedAt || globalCheckedAt || null;
  const sourceType = illustrative
    ? "illustrative"
    : plan.sourceType === "official_page" && hasValidSourceUrl
      ? "official_page"
      : hasValidSourceUrl
        ? "supplied_source"
        : "unverified";

  return {
    sourceUrl: hasValidSourceUrl ? sourceUrl : null,
    sourceUrlRaw: sourceUrl || null,
    hasValidSourceUrl,
    sourceType,
    illustrative,
    lastCheckedAt: lastCheckedAt ? Number(lastCheckedAt) || lastCheckedAt : null
  };
}

function resolveSeatModel(plan) {
  if (SEAT_MODELS.includes(plan.seatModel)) return plan.seatModel;
  const included = parseStrictInt(plan.includedSeats);
  const extra = parseStrictPrice(plan.extraSeatPrice);
  if (plan.perSeatPricing === true) return "per_seat";
  if (included !== null && extra !== null) return "included_plus_extra";
  if (included !== null && extra === null && included > 1) return "flat";
  if (included === 1 && extra === null && plan.perSeatPricing === false) return "flat";
  return "unknown";
}

function resolveBillingPeriod(plan, baseMonthly, annualBilled, annualMonthlyEquivalent) {
  if (BILLING_PERIODS.includes(plan.billingPeriod)) return plan.billingPeriod;
  if (baseMonthly !== null && (annualBilled !== null || annualMonthlyEquivalent !== null)) return "both";
  if (annualBilled !== null || annualMonthlyEquivalent !== null) return "annual";
  if (baseMonthly !== null) return "monthly";
  return "unknown";
}

export function calculatePlanTotals(plan = {}, teamSeatsInput = 1, options = {}) {
  const teamSeatsRaw = parseStrictInt(teamSeatsInput);
  const teamSeats = teamSeatsRaw && teamSeatsRaw > 0 ? teamSeatsRaw : null;

  const source = normalizeSourceInfo(plan, options.sourceUrl, options.checkedAt);
  const currency = SUPPORTED_CURRENCIES.includes(String(plan.currency || options.currency || "").toUpperCase())
    ? String(plan.currency || options.currency).toUpperCase()
    : null;
  const effectiveCurrency = currency || "USD";
  const currencyVerified = currency !== null;

  // Conflicting prices explicitly supplied or detected by source extraction
  const conflictingPrices = Array.isArray(plan.conflictingPrices)
    ? plan.conflictingPrices.filter(Boolean)
    : [];
  const hasConflict = conflictingPrices.length > 0;

  // Raw base prices — strictly parsed (never defaulted to 0)
  const baseMonthly = parseStrictPrice(plan.monthlyPrice);
  const annualBilledRaw = parseStrictPrice(plan.annualPrice);
  const annualMonthlyEquivalentInput = parseStrictPrice(plan.annualMonthlyEquivalent);
  const annualPresentedAsMonthly = Boolean(plan.annualPresentedAsMonthly);

  // If annual price is presented as a monthly rate (e.g. "$15/mo billed annually")
  // keep them strictly separated.
  const annualBilledPrice =
    annualBilledRaw !== null
      ? annualBilledRaw
      : annualMonthlyEquivalentInput !== null
        ? round2(annualMonthlyEquivalentInput * 12)
        : null;

  const annualPriceSource =
    annualBilledRaw !== null
      ? "verified_annual_total"
      : annualMonthlyEquivalentInput !== null
        ? "derived_from_annual_monthly_equivalent"
        : "not_provided";

  const billingPeriod = resolveBillingPeriod(plan, baseMonthly, annualBilledRaw, annualMonthlyEquivalentInput);

  // Detect internal billing inconsistencies (e.g. advertised annual > 12 × monthly or explicit conflict)
  const priceIssues = [];
  if (source.illustrative) {
    priceIssues.push({
      type: "illustrative",
      message: "Marked as illustrative example — not a verified real subscription price."
    });
  }
  if (!source.hasValidSourceUrl && !source.illustrative) {
    priceIssues.push({
      type: "missing_source",
      message: "No valid official pricing source URL provided."
    });
  }
  if (!currencyVerified) {
    priceIssues.push({
      type: "missing_currency",
      message: "Currency was not explicitly specified."
    });
  }
  if (hasConflict) {
    priceIssues.push({
      type: "conflicting",
      message: `Conflicting prices detected (${conflictingPrices.length} differing observations). Total marked Not verified.`
    });
  }
  if (baseMonthly === null && annualBilledPrice === null) {
    priceIssues.push({
      type: "missing_price",
      message: "Neither a verified monthly nor annual base price was provided."
    });
  }
  if (billingPeriod === "unknown") {
    priceIssues.push({
      type: "unclear_period",
      message: "Billing interval is unclear or undisclosed."
    });
  }
  if (baseMonthly !== null && annualBilledPrice !== null && annualBilledPrice > baseMonthly * 12 + 0.01) {
    priceIssues.push({
      type: "conflicting",
      message: `Annual price (${formatMoney(annualBilledPrice, effectiveCurrency)}) exceeds 12 × monthly (${formatMoney(round2(baseMonthly * 12), effectiveCurrency)}). Verify billing terms.`
    });
  }

  // Charges separated strictly into Mandatory, Optional Add-ons, and Usage-Based
  const mandatoryCharges = [];
  const legacyReqAddOn = parseStrictPrice(plan.requiredAddOnPrice);
  if (legacyReqAddOn !== null && legacyReqAddOn > 0) {
    mandatoryCharges.push(
      normalizeChargeItem(
        {
          label: plan.requiredAddOnLabel || "Required add-on",
          amount: legacyReqAddOn,
          period: plan.requiredAddOnPeriod || "monthly",
          verified: true
        },
        "mandatory"
      )
    );
  }
  if (Array.isArray(plan.mandatoryCharges)) {
    for (const c of plan.mandatoryCharges) {
      const norm = normalizeChargeItem(c, "mandatory");
      if (norm) mandatoryCharges.push(norm);
    }
  }

  const optionalAddOns = Array.isArray(plan.optionalAddOns)
    ? plan.optionalAddOns.map((c) => normalizeChargeItem(c, "optional_addon")).filter(Boolean)
    : [];

  const usageBasedCharges = Array.isArray(plan.usageBasedCharges)
    ? plan.usageBasedCharges.map((c) => normalizeChargeItem(c, "usage_based")).filter(Boolean)
    : [];

  const unverifiedMandatoryCharges = mandatoryCharges.filter((c) => !c.verified);
  const verifiedMandatoryCharges = mandatoryCharges.filter((c) => c.verified);

  // Sum verified mandatory monthly & annual add-ons
  let mandatoryMonthlySum = 0;
  let mandatoryAnnualSum = 0;
  let mandatoryOneTimeSum = 0;
  for (const c of verifiedMandatoryCharges) {
    if (c.period === "monthly") {
      mandatoryMonthlySum += c.amount;
      mandatoryAnnualSum += c.amount * 12;
    } else if (c.period === "annual") {
      mandatoryAnnualSum += c.amount;
      mandatoryMonthlySum += c.amount / 12;
    } else if (c.period === "one_time") {
      mandatoryOneTimeSum += c.amount;
    }
  }
  mandatoryMonthlySum = round2(mandatoryMonthlySum);
  mandatoryAnnualSum = round2(mandatoryAnnualSum);
  mandatoryOneTimeSum = round2(mandatoryOneTimeSum);

  // Seat pricing structure (never assume includedSeats=1 unless flat/specified)
  const seatModel = resolveSeatModel(plan);
  const includedSeatsRaw = parseStrictInt(plan.includedSeats);
  const includedSeats =
    seatModel === "per_seat"
      ? 1
      : includedSeatsRaw !== null
        ? includedSeatsRaw
        : null;
  const extraSeatPriceMonthly = parseStrictPrice(plan.extraSeatPriceMonthly ?? plan.extraSeatPrice);
  const extraSeatPriceAnnual = parseStrictPrice(plan.extraSeatPriceAnnual);

  // Determine overall verification status for this plan
  let verificationStatus = "not_verified";
  if (source.illustrative) {
    verificationStatus = "illustrative";
  } else if (hasConflict) {
    verificationStatus = "conflicting";
  } else if (baseMonthly === null && annualBilledPrice === null) {
    verificationStatus = "not_verified";
  } else if (unverifiedMandatoryCharges.length > 0 || billingPeriod === "unknown") {
    verificationStatus = "unclear";
  } else if (source.sourceType === "official_page" && currencyVerified) {
    verificationStatus = "verified";
  } else if (source.sourceType === "supplied_source") {
    verificationStatus = "user_supplied";
  } else {
    verificationStatus = "not_verified";
  }

  // Only compute actual totals when there are NO conflicts, NOT illustrative, and base prices are verified
  const canCalculateRealTotals = !source.illustrative && !hasConflict && unverifiedMandatoryCharges.length === 0;

  const monthlyTotal =
    canCalculateRealTotals && baseMonthly !== null
      ? round2(baseMonthly + mandatoryMonthlySum)
      : null;

  // Distinguish actual verified annual billing total vs projected 12× monthly cost
  const annualTotalVerified =
    canCalculateRealTotals && annualBilledPrice !== null
      ? round2(annualBilledPrice + mandatoryAnnualSum)
      : null;

  const annualCostAtMonthlyRate =
    canCalculateRealTotals && monthlyTotal !== null
      ? round2(monthlyTotal * 12)
      : null;

  // Effective annualTotal12Mo uses verified annual billing when present,
  // otherwise projected 12× monthly (explicitly labeled via annualBasis).
  const annualTotal12Mo = annualTotalVerified ?? annualCostAtMonthlyRate;
  const annualBasis =
    annualTotalVerified !== null
      ? "verified_annual_billing"
      : annualCostAtMonthlyRate !== null
        ? "monthly_rate_times_12"
        : "not_verified";

  const monthlyEquivalentFromAnnual =
    annualTotalVerified !== null ? round2(annualTotalVerified / 12) : null;

  let annualDiscountPct = null;
  if (monthlyTotal !== null && monthlyEquivalentFromAnnual !== null && monthlyTotal > 0) {
    const diff = ((monthlyTotal - monthlyEquivalentFromAnnual) / monthlyTotal) * 100;
    annualDiscountPct = diff > 0 ? Math.round(diff) : 0;
  }

  // Team cost calculation strictly using actual seat-pricing structure
  const breakdown = [];
  let extraSeats = null;
  let extraSeatMonthlyCost = null;
  let extraSeatAnnualCost = null;
  let teamMonthlyTotal = null;
  let teamAnnualTotal = null;
  let teamAnnualBasis = "not_verified";
  let teamCostStatus = "not_verified";

  if (!canCalculateRealTotals) {
    teamCostStatus = source.illustrative
      ? "illustrative_not_real"
      : hasConflict
        ? "conflicting"
        : "not_verified";
  } else if (teamSeats === null) {
    teamCostStatus = "missing_team_size";
  } else if (seatModel === "per_seat") {
    extraSeats = Math.max(0, teamSeats - 1);
    if (baseMonthly !== null) {
      extraSeatMonthlyCost = round2(baseMonthly * extraSeats);
      teamMonthlyTotal = round2(baseMonthly * teamSeats + mandatoryMonthlySum);
      breakdown.push({
        label: `Base per-seat price (${teamSeats} seats × ${formatMoney(baseMonthly, effectiveCurrency)}/mo)`,
        amount: round2(baseMonthly * teamSeats),
        period: "monthly",
        category: "mandatory"
      });
    }
    if (annualBilledPrice !== null) {
      extraSeatAnnualCost = round2(annualBilledPrice * extraSeats);
      teamAnnualTotal = round2(annualBilledPrice * teamSeats + mandatoryAnnualSum);
      teamAnnualBasis = "verified_annual_billing";
      breakdown.push({
        label: `Base per-seat annual (${teamSeats} seats × ${formatMoney(annualBilledPrice, effectiveCurrency)}/yr)`,
        amount: round2(annualBilledPrice * teamSeats),
        period: "annual",
        category: "mandatory"
      });
    } else if (teamMonthlyTotal !== null) {
      teamAnnualTotal = round2(teamMonthlyTotal * 12);
      teamAnnualBasis = "monthly_rate_times_12";
    }
    teamCostStatus = teamMonthlyTotal !== null || teamAnnualTotal !== null ? "calculated" : "not_verified";
  } else if (seatModel === "flat") {
    if (includedSeats !== null && teamSeats > includedSeats) {
      // Exceeds flat seat cap and no extra-seat price disclosed
      teamCostStatus = "seat_limit_exceeded_price_not_verified";
      priceIssues.push({
        type: "unclear_seat_pricing",
        message: `Requested ${teamSeats} seats exceeds flat limit of ${includedSeats}; extra-seat cost is not verified.`
      });
    } else {
      extraSeats = 0;
      extraSeatMonthlyCost = 0;
      extraSeatAnnualCost = 0;
      if (baseMonthly !== null) {
        teamMonthlyTotal = monthlyTotal;
        breakdown.push({
          label: `Flat base plan (covers up to ${includedSeats ?? "unspecified"} seats)`,
          amount: baseMonthly,
          period: "monthly",
          category: "mandatory"
        });
      }
      if (annualBilledPrice !== null) {
        teamAnnualTotal = annualTotalVerified;
        teamAnnualBasis = "verified_annual_billing";
        breakdown.push({
          label: `Flat annual plan (covers up to ${includedSeats ?? "unspecified"} seats)`,
          amount: annualBilledPrice,
          period: "annual",
          category: "mandatory"
        });
      } else if (teamMonthlyTotal !== null) {
        teamAnnualTotal = round2(teamMonthlyTotal * 12);
        teamAnnualBasis = "monthly_rate_times_12";
      }
      teamCostStatus = teamMonthlyTotal !== null || teamAnnualTotal !== null ? "calculated" : "not_verified";
    }
  } else if (seatModel === "included_plus_extra") {
    if (includedSeats === null) {
      teamCostStatus = "included_seats_not_verified";
    } else {
      extraSeats = Math.max(0, teamSeats - includedSeats);
      if (extraSeats === 0) {
        extraSeatMonthlyCost = 0;
        extraSeatAnnualCost = 0;
        if (baseMonthly !== null) {
          teamMonthlyTotal = monthlyTotal;
          breakdown.push({
            label: `Base plan (${includedSeats} seat(s) included)`,
            amount: baseMonthly,
            period: "monthly",
            category: "mandatory"
          });
        }
        if (annualBilledPrice !== null) {
          teamAnnualTotal = annualTotalVerified;
          teamAnnualBasis = "verified_annual_billing";
          breakdown.push({
            label: `Base annual plan (${includedSeats} seat(s) included)`,
            amount: annualBilledPrice,
            period: "annual",
            category: "mandatory"
          });
        } else if (teamMonthlyTotal !== null) {
          teamAnnualTotal = round2(teamMonthlyTotal * 12);
          teamAnnualBasis = "monthly_rate_times_12";
        }
        teamCostStatus = teamMonthlyTotal !== null || teamAnnualTotal !== null ? "calculated" : "not_verified";
      } else {
        // Need verified extra seat price for the requested billing period
        if (baseMonthly !== null && extraSeatPriceMonthly !== null) {
          extraSeatMonthlyCost = round2(extraSeats * extraSeatPriceMonthly);
          teamMonthlyTotal = round2(baseMonthly + extraSeatMonthlyCost + mandatoryMonthlySum);
          breakdown.push({
            label: `Base monthly plan (${includedSeats} seat(s) included)`,
            amount: baseMonthly,
            period: "monthly",
            category: "mandatory"
          });
          breakdown.push({
            label: `Additional seats (${extraSeats} × ${formatMoney(extraSeatPriceMonthly, effectiveCurrency)}/mo)`,
            amount: extraSeatMonthlyCost,
            period: "monthly",
            category: "mandatory"
          });
        } else if (baseMonthly !== null && extraSeatPriceMonthly === null) {
          priceIssues.push({
            type: "missing_extra_seat_price",
            message: `Extra monthly seat price for ${extraSeats} additional seat(s) is not verified.`
          });
        }

        if (annualBilledPrice !== null && extraSeatPriceAnnual !== null) {
          extraSeatAnnualCost = round2(extraSeats * extraSeatPriceAnnual);
          teamAnnualTotal = round2(annualBilledPrice + extraSeatAnnualCost + mandatoryAnnualSum);
          teamAnnualBasis = "verified_annual_billing";
          breakdown.push({
            label: `Base annual plan (${includedSeats} seat(s) included)`,
            amount: annualBilledPrice,
            period: "annual",
            category: "mandatory"
          });
          breakdown.push({
            label: `Additional seats annual (${extraSeats} × ${formatMoney(extraSeatPriceAnnual, effectiveCurrency)}/yr)`,
            amount: extraSeatAnnualCost,
            period: "annual",
            category: "mandatory"
          });
        } else if (annualBilledPrice !== null && extraSeatPriceMonthly !== null) {
          extraSeatAnnualCost = round2(extraSeats * extraSeatPriceMonthly * 12);
          teamAnnualTotal = round2(annualBilledPrice + extraSeatAnnualCost + mandatoryAnnualSum);
          teamAnnualBasis = "annual_base_plus_monthly_seats_x12";
          breakdown.push({
            label: `Base annual plan (${includedSeats} seat(s) included)`,
            amount: annualBilledPrice,
            period: "annual",
            category: "mandatory"
          });
          breakdown.push({
            label: `Additional seats (${extraSeats} × ${formatMoney(extraSeatPriceMonthly, effectiveCurrency)}/mo × 12)`,
            amount: extraSeatAnnualCost,
            period: "annual",
            category: "mandatory"
          });
        } else if (teamMonthlyTotal !== null) {
          teamAnnualTotal = round2(teamMonthlyTotal * 12);
          teamAnnualBasis = "monthly_rate_times_12";
        }
        teamCostStatus = teamMonthlyTotal !== null || teamAnnualTotal !== null ? "calculated" : "not_verified";
      }
    }
  } else {
    // seatModel === "unknown"
    if (includedSeats !== null && teamSeats <= includedSeats) {
      extraSeats = 0;
      teamMonthlyTotal = monthlyTotal;
      teamAnnualTotal = annualTotal12Mo;
      teamAnnualBasis = annualBasis;
      teamCostStatus = teamMonthlyTotal !== null || teamAnnualTotal !== null ? "calculated" : "not_verified";
    } else {
      teamCostStatus = "seat_structure_not_verified";
      priceIssues.push({
        type: "unclear_seat_pricing",
        message: "Seat pricing structure is not verified; team total is not calculated to avoid misleading figures."
      });
    }
  }

  // Append verified mandatory add-ons to breakdown
  if (canCalculateRealTotals) {
    for (const c of verifiedMandatoryCharges) {
      breakdown.push({
        label: `Mandatory charge: ${c.label}`,
        amount: c.amount,
        period: c.period,
        category: "mandatory"
      });
    }
  }

  return {
    name: plan.name || "Unnamed Plan",
    tier: plan.tier || "pro",
    currency: currency || "Not verified",
    currencyCode: effectiveCurrency,
    currencyVerified,
    billingPeriod,
    seatModel,
    verificationStatus,
    verificationLabel:
      verificationStatus === "verified"
        ? "Verified from official source"
        : verificationStatus === "user_supplied"
          ? "Calculated from supplied source"
          : verificationStatus === "illustrative"
            ? "Illustrative only — not a real price"
            : verificationStatus === "conflicting"
              ? "Not verified (conflicting prices)"
              : verificationStatus === "unclear"
                ? "Not verified (unclear terms)"
                : "Not verified",
    source,
    baseMonthlyPrice: baseMonthly,
    annualBilledPrice,
    annualPriceSource,
    annualPresentedAsMonthly,
    monthlyTotal,
    annualTotalVerified,
    annualCostAtMonthlyRate,
    annualTotal12Mo,
    annualBasis,
    monthlyEquivalentFromAnnual,
    annualDiscountPct,
    includedSeats,
    extraSeatPrice: extraSeatPriceMonthly,
    extraSeatPriceMonthly,
    extraSeatPriceAnnual,
    extraSeats,
    extraSeatMonthlyCost,
    extraSeatAnnualCost,
    teamSeats,
    teamMonthlyTotal,
    teamAnnualTotal,
    teamAnnualBasis,
    teamCostStatus,
    mandatoryCharges,
    mandatoryMonthlySum: canCalculateRealTotals ? mandatoryMonthlySum : null,
    mandatoryAnnualSum: canCalculateRealTotals ? mandatoryAnnualSum : null,
    mandatoryOneTimeSum: canCalculateRealTotals ? mandatoryOneTimeSum : null,
    optionalAddOns,
    usageBasedCharges,
    conflictingPrices,
    calculationBreakdown: breakdown,
    priceIssues,
    storageLimit: plan.storageLimit ? String(plan.storageLimit).trim() : "Not disclosed",
    usageLimit: plan.usageLimit ? String(plan.usageLimit).trim() : "Not disclosed",
    extraChargesNote: plan.extraChargesNote ? String(plan.extraChargesNote).trim() : "Not disclosed",
    renewalConditions: plan.renewalConditions ? String(plan.renewalConditions).trim() : "Not disclosed",
    cancellationTerms: plan.cancellationTerms ? String(plan.cancellationTerms).trim() : "Not disclosed",
    trialDuration: plan.trialDuration ? String(plan.trialDuration).trim() : "Not disclosed",
    features: Array.isArray(plan.features) ? plan.features : []
  };
}

/**
 * Extracts candidate pricing facts from explicitly supplied official pricing page text.
 * Never invents missing values; detects conflicting rates for the same period.
 */
export function extractPricingFromText({ text = "", sourceUrl = "", checkedAt = Date.now() }) {
  const cleanText = String(text || "");
  if (!cleanText.trim()) {
    return {
      sourceUrl: isValidHttpUrl(sourceUrl) ? sourceUrl.trim() : null,
      checkedAt,
      status: "not_verified",
      reason: "No pricing page text or source document was supplied.",
      currency: null,
      candidates: [],
      conflicts: []
    };
  }

  const lines = cleanText
    .split(/\r?\n|(?<=[.!?])\s+/)
    .map((l) => l.trim())
    .filter(Boolean);

  const priceRe = /(?:(USD|EUR|GBP|NPR|INR|CAD|AUD|JPY|CHF|Rs\.?|CA\$|A\$|\$|€|£|₹|¥)\s*)(\d{1,6}(?:,\d{3})*(?:\.\d{1,2})?)\s*(?:\/\s*|\s+per\s+)?(user\/mo(?:nth)?|seat\/mo(?:nth)?|user\/y(?:ea)?r|seat\/y(?:ea)?r|mo(?:nth)?|y(?:ea)?r|annual(?:ly)?)?/gi;

  const candidates = [];
  let detectedCurrency = detectCurrency(cleanText);

  for (const line of lines) {
    let m;
    priceRe.lastIndex = 0;
    while ((m = priceRe.exec(line)) !== null) {
      const symbol = m[1];
      const rawNum = m[2];
      const periodToken = (m[3] || "").toLowerCase();
      const amount = parseStrictPrice(rawNum);
      if (amount === null) continue;

      const currency = detectCurrency(symbol) || detectedCurrency;
      if (!detectedCurrency && currency) detectedCurrency = currency;

      let period = "unknown";
      let perSeat = false;
      if (/user|seat/.test(periodToken)) perSeat = true;
      if (/y(?:ea)?r|annual/.test(periodToken) || /billed annually|per year|\/yr|annual/i.test(line)) {
        period = /billed annually/i.test(line) && /mo(?:nth)?/.test(periodToken)
          ? "annual_monthly_equivalent"
          : "annual";
      } else if (/mo(?:nth)?/.test(periodToken) || /per month|\/mo|monthly/i.test(line)) {
        period = "monthly";
      }

      const tierMatch = line.match(/\b(starter|free|basic|pro|plus|team|business|premium|enterprise)\b/i);
      const isAddOn = /add[- ]?on|extra|optional|overage/i.test(line);

      candidates.push({
        tier: tierMatch ? tierMatch[1].toLowerCase() : "unspecified",
        amount,
        currency: currency || "Not verified",
        period,
        perSeat,
        isAddOn,
        rawExcerpt: line.slice(0, 180)
      });
    }
  }

  // Group non-addon candidates by tier + period to spot conflicts
  const grouped = new Map();
  for (const c of candidates) {
    if (c.isAddOn || c.period === "unknown") continue;
    const key = `${c.tier}|${c.period}|${c.currency}`;
    const list = grouped.get(key) || [];
    if (!list.some((x) => x.amount === c.amount)) {
      list.push(c);
    }
    grouped.set(key, list);
  }

  const conflicts = [];
  for (const [key, list] of grouped.entries()) {
    if (list.length > 1) {
      const [tier, period, currency] = key.split("|");
      conflicts.push({
        tier,
        period,
        currency,
        amounts: list.map((x) => x.amount),
        excerpts: list.map((x) => x.rawExcerpt),
        message: `Conflicting ${period} prices found for "${tier}": ${list.map((x) => formatMoney(x.amount, currency)).join(" vs ")}.`
      });
    }
  }

  return {
    sourceUrl: isValidHttpUrl(sourceUrl) ? sourceUrl.trim() : null,
    checkedAt,
    status:
      candidates.length === 0
        ? "not_verified"
        : conflicts.length > 0
          ? "conflicting"
          : isValidHttpUrl(sourceUrl)
            ? "extracted"
            : "unclear",
    reason:
      candidates.length === 0
        ? "No verifiable price amounts found in the supplied text."
        : conflicts.length > 0
          ? "Conflicting prices were detected in the supplied text. Review manually before calculating totals."
          : "Candidate prices extracted from supplied text. Verify tier, billing period, and currency before confirming.",
    currency: detectedCurrency,
    candidates,
    conflicts
  };
}

export function analyzePricingPlans({
  targetName = "Website",
  plans = [],
  teamSeats = 1,
  sourceUrl = "",
  currency = null,
  checkedAt = Date.now(),
  sourceText = ""
}) {
  const safePlans = Array.isArray(plans) ? plans : [];
  const calculated = safePlans.map((p) =>
    calculatePlanTotals(p, teamSeats, { sourceUrl, currency, checkedAt })
  );
  const hiddenCostWarnings = [];

  for (let i = 0; i < safePlans.length; i += 1) {
    const plan = safePlans[i];
    const calc = calculated[i];
    const label = calc.name;

    if (calc.source.illustrative) {
      hiddenCostWarnings.push({
        plan: label,
        indicator: "Illustrative pricing — not a verified subscription price",
        evidence: "Totals are withheld so illustrative figures are never mistaken for real charges."
      });
    }
    if (calc.conflictingPrices.length > 0) {
      hiddenCostWarnings.push({
        plan: label,
        indicator: "Conflicting pricing information detected",
        evidence: `${calc.conflictingPrices.length} differing price observation(s) recorded.`
      });
    }
    if (plan.annualPresentedAsMonthly) {
      hiddenCostWarnings.push({
        plan: label,
        indicator: "Annual billing presented as a monthly equivalent",
        evidence: plan.evidenceText || "Displayed monthly rate requires annual upfront payment."
      });
    }
    if ((plan.perSeatPricing || calc.seatModel === "per_seat") && !plan.seatPriceClear) {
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
    for (const mc of calc.mandatoryCharges) {
      if (mc.amount !== null && mc.amount > 0) {
        hiddenCostWarnings.push({
          plan: label,
          indicator: "Mandatory additional charge included in total",
          evidence: `${mc.label}: ${formatMoney(mc.amount, calc.currencyCode)} (${mc.period})`
        });
      } else if (!mc.verified) {
        hiddenCostWarnings.push({
          plan: label,
          indicator: "Mandatory charge could not be verified",
          evidence: `${mc.label}: amount or billing period not verified`
        });
      }
    }
    if (calc.optionalAddOns.length > 0) {
      hiddenCostWarnings.push({
        plan: label,
        indicator: "Optional add-ons listed separately (excluded from base total)",
        evidence: calc.optionalAddOns
          .map((a) => `${a.label}: ${a.amount !== null ? formatMoney(a.amount, calc.currencyCode) : "Not verified"}`)
          .join(", ")
      });
    }
    if (calc.usageBasedCharges.length > 0) {
      hiddenCostWarnings.push({
        plan: label,
        indicator: "Usage-based charges apply (excluded from fixed total)",
        evidence: calc.usageBasedCharges
          .map((u) => `${u.label}: ${u.amount !== null ? formatMoney(u.amount, calc.currencyCode) : "Not verified"}${u.unit ? ` / ${u.unit}` : ""}`)
          .join(", ")
      });
    }
    if (calc.usageLimit === "Not disclosed") {
      hiddenCostWarnings.push({
        plan: label,
        indicator: "Usage limits not clearly disclosed",
        evidence: "Unable to verify usage cap from provided pricing details."
      });
    }
    for (const issue of calc.priceIssues) {
      if (issue.type === "missing_source" || issue.type === "unclear_seat_pricing" || issue.type === "missing_extra_seat_price") {
        hiddenCostWarnings.push({
          plan: label,
          indicator: "Unverified pricing component",
          evidence: issue.message
        });
      }
    }
  }

  const sourceExtraction = sourceText
    ? extractPricingFromText({ text: sourceText, sourceUrl, checkedAt })
    : null;

  // Pricing Transparency Score (0–100) based strictly on verified & disclosed factors
  const factors = [
    {
      name: "Verified source URL",
      met: calculated.length > 0 && calculated.every((p) => p.source.hasValidSourceUrl && !p.source.illustrative)
    },
    {
      name: "Explicit currency & price clarity",
      met:
        calculated.length > 0 &&
        calculated.every(
          (p) =>
            p.currencyVerified &&
            p.verificationStatus !== "conflicting" &&
            p.verificationStatus !== "illustrative" &&
            (p.baseMonthlyPrice !== null || p.annualBilledPrice !== null)
        )
    },
    {
      name: "Billing interval clarity",
      met:
        calculated.length > 0 &&
        calculated.every((p) => p.billingPeriod !== "unknown" && (!p.annualPresentedAsMonthly || p.annualBilledPrice !== null))
    },
    {
      name: "Seat & extra-fee disclosure",
      met:
        calculated.length > 0 &&
        calculated.every((p) => p.seatModel !== "unknown" && p.extraChargesNote !== "Not disclosed")
    },
    {
      name: "Usage limit disclosure",
      met: calculated.length > 0 && calculated.every((p) => p.usageLimit !== "Not disclosed")
    },
    {
      name: "Renewal & cancellation transparency",
      met:
        calculated.length > 0 &&
        calculated.every(
          (p) => p.renewalConditions !== "Not disclosed" && p.cancellationTerms !== "Not disclosed"
        )
    }
  ];

  const metCount = factors.filter((f) => f.met).length;
  const transparencyScore = calculated.length > 0 ? Math.round((metCount / factors.length) * 100) : 0;

  return {
    targetName,
    sourceUrl: isValidHttpUrl(sourceUrl) ? sourceUrl.trim() : "Not verified",
    sourceVerified: isValidHttpUrl(sourceUrl) && calculated.every((p) => !p.source.illustrative),
    lastCheckedAt: checkedAt,
    checkedAt,
    teamSeats: parseStrictInt(teamSeats),
    plans: calculated,
    hiddenCostWarnings,
    transparencyScore,
    factors,
    sourceExtraction,
    limitations: [
      "Totals only reflect verified mandatory charges explicitly supplied or extracted from the referenced source.",
      "Optional add-ons, usage-based overages, taxes, VAT/GST, and payment-gateway FX fees are excluded unless explicitly itemized.",
      "If a price, currency, billing interval, or seat structure cannot be verified, TwinTrace displays \"Not verified\" instead of estimating."
    ]
  };
}
