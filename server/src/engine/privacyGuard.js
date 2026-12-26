/**
 * Privacy Guard / Privacy Gate Engine:
 *  - Sensitive Data Classification (Categories A–E)
 *  - Third-Party Destination Detection
 *  - Evidence-based Privacy Risk Engine (Low / Medium / High / Critical)
 *  - Access Protection Decision System:
 *      ALLOW ("Allow")
 *      WARN  ("Warn and Require Review")
 *      BLOCK ("Block")
 *
 * Security & Integrity Rules:
 *  - Never stores actual passwords, tokens, card numbers, or raw sensitive values.
 *  - Distinguishes direct value observations from field-name inferences.
 *  - Never blocks legitimate first-party HTTPS authentication solely because email/password are requested.
 *  - Never automatically approves an unverified website (zero observations / failed scan -> WARN).
 *  - Supports user-configurable rules (custom blocked/trusted domains, category toggles, HTTP auth rule).
 */

export const PROTECTION_MODES = ["monitoring", "warning", "protection"];

export const DEFAULT_RULES = {
  blockThirdPartySecrets: true, // Category B, C, E to third party
  blockHighRiskPiiToThirdParty: false, // Optional stricter rule: Category A to third party -> BLOCK
  warnOnThirdPartyPii: true, // Category A to third party -> WARN
  warnOnUnknownThirdParty: true, // Unrecognized third-party destinations -> WARN
  warnOnInsecurePassword: true, // Plain HTTP login/password submission -> WARN
  blockOnInsecurePassword: false, // Optional stricter rule: plain HTTP password -> BLOCK
  warnOnUnverifiedSite: true, // Zero captured observations or scan incomplete -> WARN
  blockedDomains: [], // User-configured domains to BLOCK in protection mode (WARN in warning)
  trustedDomains: [] // User-configured allowlisted domains
};

const CATEGORY_RULES = [
  {
    category: "Category B",
    name: "Authentication information",
    fieldRe: /^(password|passwd|pwd|pass|token|access_token|id_token|refresh_token|session|sid|csrf|otp|code|recovery|secret|auth|authorization|x-api-key|x-auth-token)$/i,
    valueRe: null,
    redactAlways: true
  },
  {
    category: "Category C",
    name: "Financial information",
    fieldRe: /^(card|card_?number|cc_?num|cvv|cvc|iban|routing|bank|account_?number|billing|payment|stripe_?token)$/i,
    valueRe: /^\d{13,19}$/,
    redactAlways: true
  },
  {
    category: "Category E",
    name: "Highly sensitive information",
    fieldRe: /^(health|medical|diagnosis|symptom|prescription|biometric|fingerprint_?hash|face_?id|genetic|ssn|passport|national_id)$/i,
    valueRe: null,
    redactAlways: true
  },
  {
    category: "Category A",
    name: "Personal identification",
    fieldRe: /^(full_?name|first_?name|last_?name|name|email|mail|e-mail|phone|mobile|tel|address|street|zip|postal|dob|birth)$/i,
    valueRe: /^[^\s@]+@[^\s@]+\.[^\s@]+$|^\+?\d{8,15}$/
  },
  {
    category: "Category D",
    name: "Personal and behavioral information",
    fieldRe: /^(lat|lng|latitude|longitude|location|geo|query|q|search|device_?id|fingerprint|ga|cid|_ga|fbp|gclid|tracking_?id|utm_.*)$/i,
    valueRe: null
  }
];

const KNOWN_DESTINATIONS = {
  "www.google-analytics.com": { service: "Google Analytics", type: "Analytics platform", thirdParty: true },
  "analytics.google.com": { service: "Google Analytics", type: "Analytics platform", thirdParty: true },
  "www.googletagmanager.com": { service: "Google Tag Manager", type: "Tag manager", thirdParty: true },
  "googleads.g.doubleclick.net": { service: "Google Ads", type: "Advertising network", thirdParty: true },
  "doubleclick.net": { service: "Google Ads", type: "Advertising network", thirdParty: true },
  "pagead2.googlesyndication.com": { service: "Google Ads", type: "Advertising network", thirdParty: true },
  "www.googleadservices.com": { service: "Google Ads", type: "Advertising network", thirdParty: true },
  "accounts.google.com": { service: "Google Authentication", type: "Authentication provider", thirdParty: true },
  "oauth2.googleapis.com": { service: "Google Authentication", type: "Authentication provider", thirdParty: true },
  "connect.facebook.net": { service: "Meta Pixel", type: "Advertising network", thirdParty: true },
  "api.stripe.com": { service: "Stripe", type: "Payment processor", thirdParty: true },
  "analytics.test": { service: "Analytics (test)", type: "Analytics platform", thirdParty: true },
  "ads.test": { service: "Ads (test)", type: "Advertising network", thirdParty: true },
  "mail.test": { service: "Mail delivery (test)", type: "First-party / approved mail", thirdParty: false },
  "sms.test": { service: "SMS delivery (test)", type: "First-party / approved SMS", thirdParty: false }
};

export function normalizeRules(input = {}) {
  const cleanDomainList = (arr) =>
    Array.isArray(arr)
      ? [...new Set(arr.map((d) => String(d || "").trim().toLowerCase().replace(/^https?:\/\//, "").split("/")[0]).filter(Boolean))]
      : [];

  return {
    blockThirdPartySecrets: input.blockThirdPartySecrets !== false,
    blockHighRiskPiiToThirdParty: Boolean(input.blockHighRiskPiiToThirdParty),
    warnOnThirdPartyPii: input.warnOnThirdPartyPii !== false,
    warnOnUnknownThirdParty: input.warnOnUnknownThirdParty !== false,
    warnOnInsecurePassword: input.warnOnInsecurePassword !== false,
    blockOnInsecurePassword: Boolean(input.blockOnInsecurePassword),
    warnOnUnverifiedSite: input.warnOnUnverifiedSite !== false,
    blockedDomains: cleanDomainList(input.blockedDomains),
    trustedDomains: cleanDomainList(input.trustedDomains)
  };
}

function domainMatchesList(domain, list = []) {
  const d = String(domain || "").toLowerCase();
  return list.some((entry) => d === entry || d.endsWith(`.${entry}`));
}

function safeRedact(field, value, redactAlways) {
  if (redactAlways || /pass|token|secret|card|cvv|biometric|health|ssn|cookie|auth/i.test(field)) {
    return "[REDACTED]";
  }
  const s = String(value ?? "");
  if (!s) return "[empty]";
  if (s.length <= 4) return "***";
  return `${s.slice(0, 2)}***${s.slice(-2)}`;
}

export function classifyField(field, value) {
  const fieldStr = String(field || "");
  const valStr = value === null || value === undefined ? "" : String(value);
  for (const rule of CATEGORY_RULES) {
    const fieldMatched = rule.fieldRe.test(fieldStr);
    const valueMatched = rule.valueRe ? rule.valueRe.test(valStr) : false;

    if (fieldMatched || valueMatched) {
      return {
        category: rule.category,
        categoryName: rule.name,
        observationType: valueMatched ? "direct" : "inferred",
        confidence: fieldMatched && valueMatched ? "high" : fieldMatched ? "medium" : "low",
        redactedSample: safeRedact(fieldStr, value, rule.redactAlways)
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

export function classifyDestination(hostname, firstPartyHost, trustedDomains = []) {
  const host = String(hostname || "unknown").toLowerCase();
  const fp = String(firstPartyHost || "").toLowerCase();
  const isFirstParty = Boolean(fp) && (host === fp || host.endsWith(`.${fp}`));

  if (isFirstParty) {
    return {
      domain: host,
      service: "First-party server",
      classification: "First-party website server",
      thirdParty: false,
      recognized: true,
      trusted: true,
      confidence: "high"
    };
  }

  const isTrusted = domainMatchesList(host, trustedDomains);
  const known = KNOWN_DESTINATIONS[host];
  if (known) {
    return {
      domain: host,
      service: known.service,
      classification: known.type,
      thirdParty: known.thirdParty,
      recognized: true,
      trusted: isTrusted || !known.thirdParty,
      confidence: "high"
    };
  }

  // Check subdomain match for known destinations
  const matchedKey = Object.keys(KNOWN_DESTINATIONS).find((k) => host.endsWith(`.${k}`));
  if (matchedKey) {
    const info = KNOWN_DESTINATIONS[matchedKey];
    return {
      domain: host,
      service: info.service,
      classification: info.type,
      thirdParty: info.thirdParty,
      recognized: true,
      trusted: isTrusted || !info.thirdParty,
      confidence: "high"
    };
  }

  return {
    domain: host,
    service: host,
    classification: "Unknown third-party domain",
    thirdParty: true,
    recognized: false,
    trusted: isTrusted,
    confidence: "medium"
  };
}

export function evaluatePrivacyGuard({
  targetUrl,
  requests = [],
  formFields = [],
  disclosedServices = [],
  mode = "warning",
  rules: rawRules = {},
  analysisSource = "submitted_evidence",
  scanCompleted = true,
  scanLimitations = []
}) {
  const rules = normalizeRules(rawRules);
  let parsedTarget = null;
  let firstPartyHost = "";
  let targetProtocol = "";
  try {
    parsedTarget = new URL(targetUrl);
    firstPartyHost = parsedTarget.hostname.toLowerCase();
    targetProtocol = parsedTarget.protocol;
  } catch {
    firstPartyHost = String(targetUrl || "").toLowerCase();
  }

  const detections = [];
  const destMap = new Map();
  const matchedRules = [];

  // 1. Inspect form fields (noting action destination if provided)
  let hasPasswordField = false;
  for (const item of Array.isArray(formFields) ? formFields : []) {
    const fieldName = typeof item === "string" ? item : item.name || item.field || "";
    const fieldType = typeof item === "object" ? String(item.type || "").toLowerCase() : "";
    const formAction = typeof item === "object" && item.action ? String(item.action) : "";
    if (!fieldName && fieldType !== "password") continue;

    if (fieldType === "password" || /password|passwd|pwd/i.test(fieldName)) {
      hasPasswordField = true;
    }

    let actionHost = firstPartyHost || "page-form";
    let actionProtocol = targetProtocol;
    if (formAction) {
      try {
        const au = new URL(formAction, targetUrl);
        actionHost = au.hostname.toLowerCase();
        actionProtocol = au.protocol;
      } catch {
        /* keep first-party host */
      }
    }
    const actionDest = classifyDestination(actionHost, firstPartyHost, rules.trustedDomains);
    const match = classifyField(fieldName || fieldType, typeof item === "object" ? item.value : "");
    if (match) {
      detections.push({
        field: fieldName || fieldType,
        location: "form",
        destination: actionDest.domain,
        protocol: actionProtocol || "unknown",
        thirdParty: actionDest.thirdParty,
        ...match
      });
    }
  }

  // 2. Inspect observed network requests
  const safeRequests = Array.isArray(requests) ? requests : [];
  for (const req of safeRequests) {
    let host = req.destination || "";
    let reqProtocol = "";
    let queryEntries = [];
    if (req.url) {
      try {
        const u = new URL(req.url);
        if (!host) host = u.hostname;
        reqProtocol = u.protocol;
        queryEntries = [...u.searchParams.entries()].map(([field, value]) => ({
          field,
          value,
          location: "url_query"
        }));
      } catch {
        /* ignore malformed url */
      }
    }
    const destInfo = classifyDestination(host, firstPartyHost, rules.trustedDomains);
    const entry = destMap.get(destInfo.domain) || {
      ...destInfo,
      protocol: reqProtocol || "unknown",
      requestCount: 0,
      locations: new Set(),
      methods: new Set(),
      categories: new Set(),
      observedParams: new Set(),
      riskExplanation: "No sensitive data transmission observed."
    };
    entry.requestCount += 1;
    if (req.method) {
      entry.locations.add(req.method.toUpperCase());
      entry.methods.add(req.method.toUpperCase());
    }

    const fields = [...queryEntries];
    if (req.body) {
      if (typeof req.body === "string") {
        try {
          extractFieldsFromObject(JSON.parse(req.body), "request_body", fields);
        } catch {
          if (req.body.includes("=")) {
            const sp = new URLSearchParams(req.body);
            for (const [k, v] of sp.entries()) {
              fields.push({ field: k, value: v, location: "request_body" });
            }
          } else {
            fields.push({ field: "$raw", value: req.body, location: "request_body" });
          }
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
      if (f.field && f.field !== "$raw") entry.observedParams.add(f.field);
      const match = classifyField(f.field, f.value);
      if (match) {
        entry.categories.add(match.category);
        detections.push({
          field: f.field,
          location: f.location,
          destination: destInfo.domain,
          protocol: reqProtocol || "unknown",
          thirdParty: destInfo.thirdParty,
          classification: destInfo.classification,
          ...match
        });
      }
    }

    destMap.set(destInfo.domain, entry);
  }

  // 3. Risk Engine (evidence-backed + configurable rules)
  const risks = [];
  const disclosedLower = (Array.isArray(disclosedServices) ? disclosedServices : [])
    .map((s) => String(s).trim().toLowerCase())
    .filter(Boolean);

  const isUnverified = !scanCompleted || (safeRequests.length === 0 && detections.length === 0);

  // Check insecure HTTP password submission (only when plain http:// on non-loopback or explicitly flagged)
  const isLoopbackHttp = /^(localhost|127\.0\.0\.1|\[::1\])$/.test(firstPartyHost);
  if (
    targetProtocol === "http:" &&
    hasPasswordField &&
    !isLoopbackHttp &&
    (rules.warnOnInsecurePassword || rules.blockOnInsecurePassword)
  ) {
    const level = rules.blockOnInsecurePassword ? "Critical" : "High";
    matchedRules.push({
      rule: rules.blockOnInsecurePassword ? "blockOnInsecurePassword" : "warnOnInsecurePassword",
      severity: level,
      reason: "Password field served or submitted over unencrypted HTTP."
    });
    risks.push({
      level,
      what: "Password field on unencrypted HTTP page",
      where: targetUrl,
      why: "Submitting authentication credentials over plain HTTP exposes them to interception on the network.",
      evidence: `Scheme is http:// on host ${firstPartyHost}`,
      confidence: "high",
      recommendedAction: "Do not enter real credentials over unencrypted HTTP."
    });
  }

  // Check user-configured blocked domains
  for (const dest of destMap.values()) {
    if (domainMatchesList(dest.domain, rules.blockedDomains)) {
      dest.riskExplanation = "Matches user-configured blocked domain rule.";
      matchedRules.push({
        rule: "blockedDomains",
        severity: "Critical",
        reason: `Destination ${dest.domain} is listed in user-configured blocked domains.`
      });
      risks.push({
        level: "Critical",
        what: `Blocked destination rule (${dest.domain})`,
        where: dest.domain,
        why: "This domain is explicitly blocked by your configured Privacy Gate rules.",
        evidence: `${dest.requestCount} request(s) observed`,
        confidence: "high",
        recommendedAction: "Block interaction with this destination."
      });
    }
  }

  // Evaluate third-party sensitive-data transmissions
  for (const d of detections) {
    if (!d.thirdParty) continue; // Never block legitimate first-party auth!
    if (domainMatchesList(d.destination, rules.trustedDomains)) continue;

    if (d.category === "Category B" || d.category === "Category C" || d.category === "Category E") {
      if (rules.blockThirdPartySecrets) {
        matchedRules.push({
          rule: "blockThirdPartySecrets",
          severity: "Critical",
          reason: `${d.categoryName} (${d.field}) directed to third-party host ${d.destination}.`
        });
      }
      risks.push({
        level: "Critical",
        what: `${d.categoryName} (${d.field})`,
        where: `${d.destination} via ${d.location}`,
        why: "Authentication secrets, financial data, or highly sensitive records should not be transmitted to third-party trackers or unapproved external hosts.",
        evidence: `${d.observationType} detection (${d.redactedSample})`,
        confidence: d.confidence,
        recommendedAction: "Block the protected submission and investigate why a third party receives this field."
      });
    } else if (d.category === "Category A") {
      const highRule = rules.blockHighRiskPiiToThirdParty;
      if (highRule) {
        matchedRules.push({
          rule: "blockHighRiskPiiToThirdParty",
          severity: "Critical",
          reason: `${d.categoryName} (${d.field}) sent to third-party host ${d.destination}.`
        });
      } else if (rules.warnOnThirdPartyPii) {
        matchedRules.push({
          rule: "warnOnThirdPartyPii",
          severity: "High",
          reason: `${d.categoryName} (${d.field}) sent to third-party host ${d.destination}.`
        });
      }
      risks.push({
        level: highRule ? "Critical" : "High",
        what: `${d.categoryName} (${d.field})`,
        where: `${d.destination} via ${d.location}`,
        why: "Personal identification data was observed leaving the first-party site toward a third-party domain.",
        evidence: `${d.observationType} detection (${d.redactedSample})`,
        confidence: d.confidence,
        recommendedAction: highRule
          ? "Blocked by strict PII protection rule."
          : "Require user review before continuing."
      });
    } else if (d.location === "url_query") {
      risks.push({
        level: "Medium",
        what: `${d.categoryName} (${d.field})`,
        where: `${d.destination} via URL query`,
        why: "Data in URL query parameters can be logged by proxies, referers, and browser history.",
        evidence: `${d.observationType} detection (${d.redactedSample})`,
        confidence: d.confidence,
        recommendedAction: "Review third-party disclosure."
      });
    }
  }

  // Evaluate unrecognized or undisclosed third-party destinations
  for (const dest of destMap.values()) {
    if (!dest.thirdParty) {
      dest.riskExplanation = "First-party destination (legitimate authentication and app requests are not blocked solely for containing email/password).";
      continue;
    }
    if (dest.trusted) {
      dest.riskExplanation = "User-allowlisted trusted destination.";
      continue;
    }
    const mentioned = disclosedLower.some(
      (s) => dest.domain.includes(s) || dest.service.toLowerCase().includes(s)
    );
    if (!dest.recognized || (disclosedLower.length > 0 && !mentioned)) {
      dest.riskExplanation = !dest.recognized
        ? "Unrecognized third-party destination receiving requests."
        : "Third-party destination not found in provided privacy disclosures.";
      if (rules.warnOnUnknownThirdParty && !risks.some((r) => r.where.includes(dest.domain))) {
        matchedRules.push({
          rule: "warnOnUnknownThirdParty",
          severity: "Medium",
          reason: dest.riskExplanation
        });
        risks.push({
          level: "Medium",
          what: `Third-party communication (${dest.service})`,
          where: dest.domain,
          why: dest.riskExplanation,
          evidence: `${dest.requestCount} request(s) observed`,
          confidence: dest.confidence,
          recommendedAction: "Verify this destination in the website's privacy policy before proceeding."
        });
      }
    } else if (dest.riskExplanation === "No sensitive data transmission observed.") {
      dest.riskExplanation = "Recognized / disclosed service; review observed data categories.";
    }
  }

  // Unverified website handling: never automatically approve!
  if (isUnverified && rules.warnOnUnverifiedSite) {
    matchedRules.push({
      rule: "warnOnUnverifiedSite",
      severity: "Medium",
      reason: scanCompleted
        ? "Zero network requests or form observations were captured within the tested scope."
        : "Website could not be scanned in the controlled browser."
    });
  }

  const order = { Low: 0, Medium: 1, High: 2, Critical: 3 };
  let overallRisk = "Low";
  for (const r of risks) {
    if (order[r.level] > order[overallRisk]) overallRisk = r.level;
  }
  if (isUnverified && overallRisk === "Low" && rules.warnOnUnverifiedSite) {
    overallRisk = "Medium";
  }

  // 4. Access Protection Decision System (ALLOW / WARN / BLOCK)
  const hasHighConfidenceBlockRule = matchedRules.some((r) => r.severity === "Critical");
  let decisionCode = "ALLOW";
  let decision = "Allow";
  let decisionSummary =
    "No configured blocking or warning condition was detected within the tested scope. You may continue, keeping the scan limitations in mind.";

  if (mode === "monitoring") {
    decisionCode = "ALLOW";
    decision = "Allow";
    decisionSummary =
      "Monitoring Mode active: observations and risk evidence were recorded without blocking or interrupting interactions.";
  } else if (
    mode === "protection" &&
    overallRisk === "Critical" &&
    (hasHighConfidenceBlockRule || rules.blockThirdPartySecrets)
  ) {
    decisionCode = "BLOCK";
    decision = "Block";
    decisionSummary =
      "Protection Mode blocked the protected login or submission action due to a high-confidence configured privacy or security violation.";
  } else if (overallRisk === "Critical" || overallRisk === "High" || overallRisk === "Medium") {
    decisionCode = "WARN";
    decision = "Warn and Require Review";
    decisionSummary = isUnverified
      ? "Unable to verify this website within the tested scope. Do not assume it is safe — review scan limitations before interacting."
      : "Suspicious or uncertain data handling was detected. Review the evidence below before continuing with protected interactions.";
  }

  const defaultLimitations = [
    analysisSource === "controlled_playwright"
      ? "Controlled Playwright scan inspects only scripted/initial page load and synthetic interaction — not full authenticated browsing."
      : analysisSource === "browser_extension"
        ? "Browser extension observes live client-side requests only; server-to-server sharing remains invisible."
        : "Evaluation reflects only the request and form observations supplied — not a live crawl of the entire website.",
    "ALLOW means no configured blocking condition was observed in the tested scope; it is not a universal guarantee of safety.",
    "Passwords, tokens, card numbers, and secrets are automatically redacted and never stored in raw form."
  ];

  const mergedLimitations = [
    ...new Set([...(Array.isArray(scanLimitations) ? scanLimitations : []), ...defaultLimitations])
  ];

  const destinations = [...destMap.values()].map((d) => ({
    domain: d.domain,
    service: d.service,
    classification: d.classification,
    thirdParty: d.thirdParty,
    recognized: d.recognized,
    trusted: d.trusted,
    confidence: d.confidence,
    protocol: d.protocol,
    requestCount: d.requestCount,
    methods: [...d.methods],
    locations: [...d.locations],
    observedParams: [...d.observedParams],
    categories: [...d.categories],
    riskExplanation: d.riskExplanation
  }));

  return {
    targetUrl,
    mode,
    analysisSource,
    scanCompleted,
    unverified: isUnverified,
    overallRisk,
    decisionCode,
    decision,
    decisionSummary,
    explanation: decisionSummary,
    detections,
    evidence: detections,
    destinations,
    risks,
    matchedRules,
    rulesApplied: rules,
    scanLimitations: mergedLimitations
  };
}
