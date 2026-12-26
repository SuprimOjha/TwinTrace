/**
 * Privacy Guard Engine:
 *  - Sensitive Data Classification (Categories A–E)
 *  - Third-Party Destination Detection
 *  - Evidence-based Privacy Risk Engine (Low / Medium / High / Critical)
 *  - Access Protection Decision System (Allow / Warn and Require Review / Block)
 *
 * Security & Integrity Rules:
 *  - Never stores actual passwords, tokens, or raw sensitive values.
 *  - Distinguishes field-name inferences from direct value observations.
 *  - Never blocks legitimate first-party authentication solely because email/password are requested.
 */

export const PROTECTION_MODES = ["monitoring", "warning", "protection"];

const CATEGORY_RULES = [
  {
    category: "Category A",
    name: "Personal identification",
    fieldRe: /^(full_?name|first_?name|last_?name|name|email|mail|e-mail|phone|mobile|tel|address|street|zip|postal|dob|birth|ssn|passport|national_id)$/i,
    valueRe: /^[^\s@]+@[^\s@]+\.[^\s@]+$|^\+?\d{8,15}$/
  },
  {
    category: "Category B",
    name: "Authentication information",
    fieldRe: /^(password|passwd|pwd|pass|token|access_token|id_token|refresh_token|session|sid|csrf|otp|code|recovery|secret|auth)$/i,
    valueRe: null,
    redactAlways: true
  },
  {
    category: "Category C",
    name: "Financial information",
    fieldRe: /^(card|card_?number|cvv|cvc|iban|routing|bank|account_?number|billing|payment|stripe_?token)$/i,
    valueRe: /^\d{13,19}$/,
    redactAlways: true
  },
  {
    category: "Category D",
    name: "Personal and behavioral information",
    fieldRe: /^(lat|lng|latitude|longitude|location|geo|query|q|search|device_?id|fingerprint|ga|cid|_ga|fbp|tracking_?id|utm_.*)$/i,
    valueRe: null
  },
  {
    category: "Category E",
    name: "Highly sensitive information",
    fieldRe: /^(health|medical|diagnosis|symptom|prescription|biometric|fingerprint_?hash|face_?id|genetic)$/i,
    valueRe: null,
    redactAlways: true
  }
];

const KNOWN_DESTINATIONS = {
  "www.google-analytics.com": { service: "Google Analytics", type: "Analytics platform", thirdParty: true },
  "analytics.google.com": { service: "Google Analytics", type: "Analytics platform", thirdParty: true },
  "www.googletagmanager.com": { service: "Google Tag Manager", type: "Other Google service", thirdParty: true },
  "googleads.g.doubleclick.net": { service: "Google Ads", type: "Google Ads", thirdParty: true },
  "doubleclick.net": { service: "Google Ads", type: "Advertising network", thirdParty: true },
  "accounts.google.com": { service: "Google Authentication", type: "Authentication provider", thirdParty: true },
  "connect.facebook.net": { service: "Meta Pixel", type: "Advertising network", thirdParty: true },
  "api.stripe.com": { service: "Stripe", type: "Payment processor", thirdParty: true },
  "analytics.test": { service: "Analytics (test)", type: "Analytics platform", thirdParty: true },
  "ads.test": { service: "Ads (test)", type: "Advertising network", thirdParty: true },
  "mail.test": { service: "Mail delivery (test)", type: "First-party / approved mail", thirdParty: false },
  "sms.test": { service: "SMS delivery (test)", type: "First-party / approved SMS", thirdParty: false }
};

function safeRedact(field, value, redactAlways) {
  if (redactAlways || /pass|token|secret|card|cvv|biometric|health/i.test(field)) {
    return "[REDACTED]";
  }
  const s = String(value ?? "");
  if (!s) return "[empty]";
  if (s.length <= 4) return "***";
  return `${s.slice(0, 2)}***${s.slice(-2)}`;
}

function classifyField(field, value) {
  for (const rule of CATEGORY_RULES) {
    const fieldMatched = rule.fieldRe.test(field);
    const valStr = value === null || value === undefined ? "" : String(value);
    const valueMatched = rule.valueRe ? rule.valueRe.test(valStr) : false;

    if (fieldMatched || valueMatched) {
      return {
        category: rule.category,
        categoryName: rule.name,
        observationType: valueMatched ? "direct" : "inferred",
        confidence: fieldMatched && valueMatched ? "high" : fieldMatched ? "medium" : "low",
        redactedSample: safeRedact(field, value, rule.redactAlways)
      };
    }
  }
  return null;
}

function extractFieldsFromObject(obj, location, out = []) {
  if (!obj || typeof obj !== "object") return out;
  for (const [k, v] of Object.entries(obj)) {
    if (v && typeof v === "object" && !Array.isArray(v)) {
      extractFieldsFromObject(v, location, out);
    } else {
      out.push({ field: k, value: v, location });
    }
  }
  return out;
}

export function classifyDestination(hostname, firstPartyHost) {
  const host = String(hostname || "unknown").toLowerCase();
  const isFirstParty =
    Boolean(firstPartyHost) &&
    (host === firstPartyHost.toLowerCase() || host.endsWith(`.${firstPartyHost.toLowerCase()}`));

  if (isFirstParty) {
    return {
      domain: host,
      service: "First-party server",
      classification: "First-party website server",
      thirdParty: false,
      recognized: true,
      confidence: "high"
    };
  }

  const known = KNOWN_DESTINATIONS[host];
  if (known) {
    return {
      domain: host,
      service: known.service,
      classification: known.type,
      thirdParty: known.thirdParty,
      recognized: true,
      confidence: "high"
    };
  }

  return {
    domain: host,
    service: host,
    classification: "Unknown third-party domain",
    thirdParty: true,
    recognized: false,
    confidence: "medium"
  };
}

export function evaluatePrivacyGuard({
  targetUrl,
  requests = [],
  formFields = [],
  disclosedServices = [],
  mode = "warning"
}) {
  let firstPartyHost = "";
  try {
    firstPartyHost = new URL(targetUrl).hostname;
  } catch {
    firstPartyHost = String(targetUrl || "");
  }

  const detections = [];
  const destMap = new Map();

  // 1. Inspect form fields
  for (const item of formFields) {
    const fieldName = typeof item === "string" ? item : item.name || item.field || "";
    if (!fieldName) continue;
    const match = classifyField(fieldName, typeof item === "object" ? item.value : "");
    if (match) {
      detections.push({
        field: fieldName,
        location: "form",
        destination: firstPartyHost || "page-form",
        thirdParty: false,
        ...match
      });
    }
  }

  // 2. Inspect observed network requests
  for (const req of requests) {
    let host = req.destination || "";
    let queryEntries = [];
    if (req.url) {
      try {
        const u = new URL(req.url);
        if (!host) host = u.hostname;
        queryEntries = [...u.searchParams.entries()].map(([field, value]) => ({
          field,
          value,
          location: "url_query"
        }));
      } catch {
        /* ignore malformed url */
      }
    }
    const destInfo = classifyDestination(host, firstPartyHost);
    const entry = destMap.get(destInfo.domain) || {
      ...destInfo,
      requestCount: 0,
      locations: new Set(),
      categories: new Set(),
      riskExplanation: "No sensitive data transmission observed."
    };
    entry.requestCount += 1;
    if (req.method) entry.locations.add(req.method);

    const fields = [...queryEntries];
    if (req.body) {
      if (typeof req.body === "string") {
        try {
          extractFieldsFromObject(JSON.parse(req.body), "request_body", fields);
        } catch {
          fields.push({ field: "$raw", value: req.body, location: "request_body" });
        }
      } else if (typeof req.body === "object") {
        extractFieldsFromObject(req.body, "request_body", fields);
      }
    }
    if (req.headers && typeof req.headers === "object") {
      for (const [hk, hv] of Object.entries(req.headers)) {
        if (/^(authorization|cookie|x-api-key|x-auth-token)$/i.test(hk)) {
          fields.push({ field: hk, value: hv, location: "headers" });
        }
      }
    }

    for (const f of fields) {
      entry.locations.add(f.location);
      const match = classifyField(f.field, f.value);
      if (match) {
        entry.categories.add(match.category);
        detections.push({
          field: f.field,
          location: f.location,
          destination: destInfo.domain,
          thirdParty: destInfo.thirdParty,
          classification: destInfo.classification,
          ...match
        });
      }
    }

    destMap.set(destInfo.domain, entry);
  }

  // 3. Risk Engine (evidence-backed)
  const risks = [];
  const disclosedLower = disclosedServices.map((s) => String(s).toLowerCase());

  for (const d of detections) {
    if (!d.thirdParty) continue;

    if (d.category === "Category B" || d.category === "Category C" || d.category === "Category E") {
      risks.push({
        level: "Critical",
        what: `${d.categoryName} (${d.field})`,
        where: `${d.destination} via ${d.location}`,
        why: "Authentication secrets, financial data, or protected health data should not be sent to third-party trackers or unknown hosts.",
        evidence: `${d.observationType} detection (${d.redactedSample})`,
        confidence: d.confidence,
        recommendedAction: "Block submission and review why a third party is receiving this field."
      });
    } else if (d.category === "Category A") {
      risks.push({
        level: "High",
        what: `${d.categoryName} (${d.field})`,
        where: `${d.destination} via ${d.location}`,
        why: "Personal identification data was sent to a third-party domain.",
        evidence: `${d.observationType} detection (${d.redactedSample})`,
        confidence: d.confidence,
        recommendedAction: "Require user review before continuing."
      });
    } else if (d.location === "url_query") {
      risks.push({
        level: "Medium",
        what: `${d.categoryName} (${d.field})`,
        where: `${d.destination} via URL query`,
        why: "Data in URL query parameters can be logged by proxies and browser history.",
        evidence: `${d.observationType} detection (${d.redactedSample})`,
        confidence: d.confidence,
        recommendedAction: "Review third-party disclosure."
      });
    }
  }

  for (const dest of destMap.values()) {
    if (!dest.thirdParty) continue;
    const mentioned = disclosedLower.some(
      (s) => dest.domain.includes(s) || dest.service.toLowerCase().includes(s)
    );
    if (!dest.recognized || (disclosedLower.length > 0 && !mentioned)) {
      dest.riskExplanation = !dest.recognized
        ? "Unrecognized third-party destination receiving requests."
        : "Third-party destination not found in provided privacy disclosures.";
      if (!risks.some((r) => r.where.includes(dest.domain))) {
        risks.push({
          level: "Medium",
          what: `Third-party communication (${dest.service})`,
          where: dest.domain,
          why: dest.riskExplanation,
          evidence: `${dest.requestCount} request(s) observed`,
          confidence: dest.confidence,
          recommendedAction: "Verify this destination in the site's privacy policy."
        });
      }
    } else {
      dest.riskExplanation = "Recognized service; review observed data categories.";
    }
  }

  const order = { Low: 0, Medium: 1, High: 2, Critical: 3 };
  let overallRisk = "Low";
  for (const r of risks) {
    if (order[r.level] > order[overallRisk]) overallRisk = r.level;
  }

  // 4. Access Protection Decision System
  let decision = "Allow";
  let decisionSummary =
    "No sensitive data misuse was detected in the available observations. This is not a guarantee of universal safety.";

  if (mode === "monitoring") {
    decision = "Allow";
    decisionSummary =
      "Monitoring Mode active: observations recorded without interfering with website actions.";
  } else if (overallRisk === "Critical" && mode === "protection") {
    decision = "Block";
    decisionSummary =
      "Protection Mode blocked this action due to a high-confidence sensitive-data transmission to a third party.";
  } else if (overallRisk === "High" || overallRisk === "Critical" || overallRisk === "Medium") {
    decision = "Warn and Require Review";
    decisionSummary =
      "Suspicious or unverified third-party data sharing detected. Review the evidence before continuing.";
  }

  const destinations = [...destMap.values()].map((d) => ({
    domain: d.domain,
    service: d.service,
    classification: d.classification,
    thirdParty: d.thirdParty,
    recognized: d.recognized,
    confidence: d.confidence,
    requestCount: d.requestCount,
    locations: [...d.locations],
    categories: [...d.categories],
    riskExplanation: d.riskExplanation
  }));

  return {
    targetUrl,
    mode,
    overallRisk,
    decision,
    decisionSummary,
    detections,
    destinations,
    risks
  };
}
