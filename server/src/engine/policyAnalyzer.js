/**
 * Privacy Policy, Terms & Conditions, and Google Services Transparency Analyzer.
 *
 * Strict Integrity Rules:
 *  - Keeps Privacy Policy and Terms & Conditions disclosures completely separate.
 *  - Identifies observed Google services (Analytics, Ads, Tag Manager, Authentication, APIs, reCAPTCHA, Static/Fonts, YouTube).
 *  - Distinguishes ACTUAL observed request parameters from INFERRED data categories.
 *  - Compares observed behavior against disclosures with honest verdicts:
 *      "Consistent", "Potentially inconsistent", "Not disclosed", "Unable to verify".
 *  - Explicitly lists what was observed, what was disclosed, and what remains unknown
 *    (never claims knowledge of Google's complete internal storage records or retention practices from network requests alone).
 */

const POLICY_TOPICS = [
  { key: "dataCollection", label: "Data collection", re: /collect|personal information|personal data|email|phone|name|provide/i },
  { key: "dataUsage", label: "Data usage", re: /use your|process|improve|provide the service|operate/i },
  { key: "thirdPartySharing", label: "Third-party sharing", re: /third[- ]part|share with|service provider|partner|vendor/i },
  { key: "advertising", label: "Advertising", re: /advertis|marketing|ad network|retarget|pixel|doubleclick|google ads/i },
  { key: "analytics", label: "Analytics", re: /analytics|telemetry|measurement|google analytics|segment|mixpanel|ga4/i },
  { key: "tagManagement", label: "Tag management", re: /tag manager|googletagmanager|container script/i },
  { key: "authentication", label: "Authentication / SSO", re: /google sign[- ]?in|sign in with google|oauth|oidc|single sign[- ]on|authentication provider/i },
  { key: "cookies", label: "Cookies & storage", re: /cookie|local storage|session storage|tracking technolog/i },
  { key: "retention", label: "Data retention", re: /retain|retention|how long|store your data|storage period/i },
  { key: "userRights", label: "User rights", re: /your rights|gdpr|ccpa|access|opt[- ]out|portability/i },
  { key: "dataDeletion", label: "Data deletion", re: /delete|erasure|remove your account|erase/i },
  { key: "internationalTransfers", label: "International transfers", re: /international|transfer|outside your country|cross[- ]border/i }
];

const GOOGLE_SERVICE_SIGNATURES = [
  {
    id: "google_analytics",
    serviceName: "Google Analytics",
    category: "Analytics",
    domains: ["google-analytics.com", "analytics.google.com", "region1.google-analytics.com", "ssl.google-analytics.com"],
    policyKeywords: ["google analytics", "ga4", "google-analytics.com", "analytics.google.com", "analytics"],
    termsKeywords: ["google analytics", "analytics"],
    inferredPurpose: "Traffic measurement, pageview tracking, and usage analytics"
  },
  {
    id: "google_ads",
    serviceName: "Google Ads",
    category: "Advertising",
    domains: ["googleadservices.com", "doubleclick.net", "googlesyndication.com", "pagead2.googlesyndication.com", "adservice.google.com"],
    policyKeywords: ["google ads", "doubleclick", "adwords", "googlesyndication", "googleadservices", "advertising", "ad network", "retarget", "conversion tracking"],
    termsKeywords: ["google ads", "advertising", "doubleclick"],
    inferredPurpose: "Advertising delivery, conversion attribution, or remarketing"
  },
  {
    id: "google_tag_manager",
    serviceName: "Google Tag Manager",
    category: "Tag Management",
    domains: ["googletagmanager.com"],
    policyKeywords: ["google tag manager", "googletagmanager", "tag manager", "gtm"],
    termsKeywords: ["google tag manager", "tag manager"],
    inferredPurpose: "Dynamic container script loading (may load additional third-party tags at runtime)"
  },
  {
    id: "google_auth",
    serviceName: "Google Authentication",
    category: "Authentication",
    domains: ["accounts.google.com", "oauth2.googleapis.com", "openidconnect.googleapis.com"],
    policyKeywords: ["sign in with google", "google sign-in", "google oauth", "google authentication", "accounts.google.com", "oauth", "single sign-on"],
    termsKeywords: ["sign in with google", "google sign-in", "google authentication", "google account", "oauth", "third-party authentication", "single sign-on"],
    inferredPurpose: "Identity federation / OAuth 2.0 / OpenID Connect sign-in"
  },
  {
    id: "google_apis",
    serviceName: "Google APIs",
    category: "Platform API",
    domains: ["www.googleapis.com", "people.googleapis.com", "sheets.googleapis.com", "drive.googleapis.com", "maps.googleapis.com"],
    policyKeywords: ["google api", "googleapis", "google drive", "google maps", "google workspace", "google contacts"],
    termsKeywords: ["google api", "google maps", "google workspace", "third-party api"],
    inferredPurpose: "Authorized API access to Google services or embedded Google platform resources"
  },
  {
    id: "google_recaptcha",
    serviceName: "Google reCAPTCHA",
    category: "Security / Anti-Abuse",
    domains: ["recaptcha.net", "www.google.com/recaptcha"],
    policyKeywords: ["recaptcha", "google recaptcha", "bot protection", "spam protection"],
    termsKeywords: ["recaptcha", "google privacy policy", "terms of service"],
    inferredPurpose: "Automated abuse and bot prevention verification"
  },
  {
    id: "google_fonts",
    serviceName: "Google Fonts / Static Assets",
    category: "CDN / Typography",
    domains: ["fonts.googleapis.com", "fonts.gstatic.com", "www.gstatic.com"],
    policyKeywords: ["google fonts", "gstatic", "web fonts", "fonts.googleapis.com"],
    termsKeywords: ["google fonts", "gstatic"],
    inferredPurpose: "Font and static asset delivery (exposes requester IP and browser headers to Google)"
  },
  {
    id: "youtube_embed",
    serviceName: "YouTube (Google)",
    category: "Embedded Media",
    domains: ["youtube.com", "www.youtube-nocookie.com", "googlevideo.com", "ytimg.com"],
    policyKeywords: ["youtube", "embedded video", "youtube-nocookie"],
    termsKeywords: ["youtube", "youtube terms"],
    inferredPurpose: "Embedded video playback or media asset delivery"
  }
];

const PARAMETER_CATEGORY_MAP = [
  { re: /^(em|email|e_mail|user_email|u_email)$/i, category: "Personal identification (email)", sensitivity: "high" },
  { re: /^(ph|phone|mobile|tel)$/i, category: "Personal identification (phone)", sensitivity: "high" },
  { re: /^(name|full_name|first_name|last_name|given_name|family_name)$/i, category: "Personal identification (name)", sensitivity: "medium" },
  { re: /^(password|passwd|pwd|secret|card|card_number|cvv|ssn)$/i, category: "Highly sensitive credential / financial", sensitivity: "critical" },
  { re: /^(cid|_ga|client_id|gclid|wbraid|gbraid|_gid|_fbp|tid|uid|user_id|session_id|sid)$/i, category: "Identifiers / tracking IDs", sensitivity: "medium" },
  { re: /^(dl|dp|dr|dt|page_location|page_referrer|page_title|url|ref|referrer)$/i, category: "Browsing / page context", sensitivity: "low" },
  { re: /^(en|ea|ec|el|ev|event|t|action)$/i, category: "Behavioral / interaction events", sensitivity: "low" },
  { re: /^(sr|vp|ul|sd|ua|screen_resolution|lang|locale)$/i, category: "Device / browser metadata", sensitivity: "low" },
  { re: /^(scope|redirect_uri|response_type|state|code_challenge|prompt|login_hint)$/i, category: "OAuth / authentication protocol parameters", sensitivity: "medium" },
  { re: /^(utm_source|utm_medium|utm_campaign|utm_term|utm_content)$/i, category: "Campaign attribution metadata", sensitivity: "low" },
  { re: /^(ip|geo|lat|lng|location|city|country)$/i, category: "Location / network metadata", sensitivity: "medium" }
];

const UNKNOWN_GOOGLE_LIMITATIONS = [
  "Network observation alone cannot reveal Google's complete internal storage records, databases, or backups.",
  "Server-side data retention periods configured inside the website operator's Google account cannot be verified from browser traffic.",
  "Downstream cross-product data linkage, machine-learning aggregation, or internal access logs remain unknown from client-side requests.",
  "Whether server-side tagging or server-to-server APIs forward additional fields after the page request is not observable here."
];

function extractTopics(text = "") {
  const clean = String(text || "");
  return POLICY_TOPICS.map((t) => ({
    key: t.key,
    label: t.label,
    disclosed: clean.length > 0 && t.re.test(clean)
  }));
}

function splitSentences(text = "") {
  return String(text || "")
    .split(/(?<=[.!?])\s+|\r?\n+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function findMatchingExcerpt(text, keywords = []) {
  const clean = String(text || "").trim();
  if (!clean || keywords.length === 0) return null;
  const sentences = splitSentences(clean);
  for (const kw of keywords) {
    const kwLower = kw.toLowerCase();
    const match = sentences.find((s) => s.toLowerCase().includes(kwLower));
    if (match) {
      return { keyword: kw, excerpt: match.slice(0, 260) };
    }
  }
  return null;
}

export function identifyGoogleService(domain = "", path = "", serviceHint = "") {
  const d = String(domain || "").toLowerCase();
  const full = `${d}${String(path || "").toLowerCase()}`;
  const hint = String(serviceHint || "").toLowerCase();

  for (const sig of GOOGLE_SERVICE_SIGNATURES) {
    const domainMatch = sig.domains.some(
      (candidate) =>
        d === candidate ||
        d.endsWith(`.${candidate}`) ||
        (candidate.includes("/") && full.includes(candidate))
    );
    const hintMatch = hint.includes(sig.serviceName.toLowerCase());
    if (domainMatch || hintMatch) {
      return sig;
    }
  }

  // Catch-all for other *.google.* domains not explicitly listed above
  if (/(^|\.)google\.(com|[a-z]{2,3}|co\.[a-z]{2})$/.test(d) || d.endsWith(".googleapis.com") || d.endsWith(".doubleclick.net") || d.endsWith(".googlesyndication.com") || d.endsWith(".googleusercontent.com")) {
    return {
      id: "google_other",
      serviceName: serviceHint || `Other Google Service (${d})`,
      category: "Other Google service",
      domains: [d],
      policyKeywords: [d, "google"],
      termsKeywords: [d, "google"],
      inferredPurpose: "Unclassified Google endpoint; inspect observed request parameters carefully."
    };
  }

  return null;
}

function extractObservedParameters(dest) {
  const observedParams = new Set();
  const paths = new Set();
  const methods = new Set();

  if (Array.isArray(dest.observedParams)) {
    for (const p of dest.observedParams) {
      if (p) observedParams.add(String(p));
    }
  }
  if (Array.isArray(dest.queryParams)) {
    for (const p of dest.queryParams) {
      if (p) observedParams.add(String(p));
    }
  }
  if (Array.isArray(dest.bodyFields)) {
    for (const p of dest.bodyFields) {
      if (p) observedParams.add(String(p));
    }
  }
  if (dest.path) paths.add(String(dest.path));
  if (dest.method) methods.add(String(dest.method).toUpperCase());

  if (Array.isArray(dest.methods)) {
    for (const m of dest.methods) {
      if (m) methods.add(String(m).toUpperCase());
    }
  }

  if (dest.url) {
    try {
      const u = new URL(dest.url);
      paths.add(u.pathname || "/");
      for (const k of u.searchParams.keys()) {
        observedParams.add(k);
      }
    } catch {
      /* ignore malformed URL */
    }
  }

  if (Array.isArray(dest.requests)) {
    for (const r of dest.requests) {
      if (r.method) methods.add(String(r.method).toUpperCase());
      if (r.path) paths.add(String(r.path));
      if (r.url) {
        try {
          const u = new URL(r.url);
          paths.add(u.pathname || "/");
          for (const k of u.searchParams.keys()) {
            observedParams.add(k);
          }
        } catch {
          /* ignore */
        }
      }
      if (r.body && typeof r.body === "object") {
        for (const k of Object.keys(r.body)) observedParams.add(k);
      } else if (typeof r.body === "string") {
        try {
          const parsed = JSON.parse(r.body);
          if (parsed && typeof parsed === "object") {
            for (const k of Object.keys(parsed)) observedParams.add(k);
          }
        } catch {
          // check form-encoded keys only
          if (r.body.includes("=")) {
            const sp = new URLSearchParams(r.body);
            for (const k of sp.keys()) observedParams.add(k);
          }
        }
      }
    }
  }

  return {
    observedParameters: [...observedParams],
    methods: [...methods],
    paths: [...paths]
  };
}

function inferDataCategories(observedParameters = [], explicitCategories = []) {
  const inferred = [];
  const seen = new Set();

  for (const param of observedParameters) {
    for (const rule of PARAMETER_CATEGORY_MAP) {
      if (rule.re.test(param) && !seen.has(`${param}:${rule.category}`)) {
        seen.add(`${param}:${rule.category}`);
        inferred.push({
          category: rule.category,
          sensitivity: rule.sensitivity,
          basis: "parameter_name_inference",
          fromParameter: param
        });
        break;
      }
    }
  }

  for (const cat of explicitCategories) {
    const label = String(cat || "").trim();
    if (!label || seen.has(`supplied:${label}`)) continue;
    seen.add(`supplied:${label}`);
    inferred.push({
      category: label,
      sensitivity: /B|C|E|password|card|health|auth|financial/i.test(label) ? "high" : "unknown",
      basis: "caller_supplied_category",
      fromParameter: null
    });
  }

  return inferred;
}

export function analyzePoliciesAndBehavior({
  website = "",
  privacyPolicyText = "",
  privacyPolicyUrl = "",
  termsText = "",
  termsUrl = "",
  observedDestinations = []
}) {
  const ppText = String(privacyPolicyText || "").trim();
  const tcText = String(termsText || "").trim();
  const ppProvided = ppText.length > 0;
  const tcProvided = tcText.length > 0;

  const policyTopics = extractTopics(ppText);
  const termsTopics = extractTopics(tcText);

  const googleServices = [];
  const comparisons = [];

  for (const dest of Array.isArray(observedDestinations) ? observedDestinations : []) {
    const rawUrl = String(dest.url || "");
    let domain = String(dest.domain || dest.destination || "").toLowerCase().trim();
    let parsedPath = String(dest.path || "");
    if (!domain && rawUrl) {
      try {
        const u = new URL(rawUrl);
        domain = u.hostname.toLowerCase();
        if (!parsedPath) parsedPath = u.pathname;
      } catch {
        domain = "";
      }
    }
    if (!domain) continue;

    const googleSig = identifyGoogleService(domain, parsedPath, dest.service || "");
    const thirdParty = dest.thirdParty !== undefined ? Boolean(dest.thirdParty) : true;
    if (!thirdParty && !googleSig) continue;

    const serviceName = googleSig ? googleSig.serviceName : dest.service || domain;
    const reqInfo = extractObservedParameters(dest);
    const requestCount = Number(dest.requestCount) || (Array.isArray(dest.requests) ? dest.requests.length : 1);
    const suppliedCategories = Array.isArray(dest.categories) ? dest.categories : [];
    const inferredCategories = inferDataCategories(reqInfo.observedParameters, suppliedCategories);

    // Build keyword lists specific to the service & domain
    const genericCategoryKeywords = [];
    if (domain.includes("analytics") || serviceName.toLowerCase().includes("analytics")) genericCategoryKeywords.push("analytics");
    if (domain.includes("ads") || domain.includes("doubleclick") || serviceName.toLowerCase().includes("ads")) genericCategoryKeywords.push("advertis");
    if (domain.includes("facebook") || domain.includes("meta")) genericCategoryKeywords.push("meta", "facebook");

    const ppKeywords = googleSig
      ? [...googleSig.policyKeywords, domain]
      : [domain, serviceName.toLowerCase(), ...genericCategoryKeywords];
    const tcKeywords = googleSig
      ? [...googleSig.termsKeywords, domain]
      : [domain, serviceName.toLowerCase()];

    // Separate Privacy Policy lookup vs Terms & Conditions lookup
    const ppMatch = findMatchingExcerpt(ppText, ppKeywords);
    const tcMatch = findMatchingExcerpt(tcText, tcKeywords);

    const ppSpecificMatch = ppMatch && (
      ppMatch.keyword.toLowerCase().includes(domain) ||
      ppMatch.keyword.toLowerCase().includes(serviceName.toLowerCase()) ||
      (googleSig && googleSig.domains.some((d) => ppMatch.keyword.toLowerCase().includes(d.split(".")[0])))
    );

    // Determine whether observed data includes sensitive params not covered by a generic mention
    const hasHighSensitivityParam = inferredCategories.some(
      (c) => c.sensitivity === "critical" || c.sensitivity === "high"
    );

    let comparisonStatus = "Unable to verify";
    let statusExplanation = "";

    if (!ppProvided) {
      comparisonStatus = "Unable to verify";
      statusExplanation = "No Privacy Policy text was supplied, so disclosure cannot be verified.";
    } else if (!ppMatch) {
      comparisonStatus = "Not disclosed";
      statusExplanation = `No reference to ${serviceName} (${domain}) or its category was found in the provided Privacy Policy text.`;
    } else if (hasHighSensitivityParam && !/email|phone|personal|identifier|credential/i.test(ppMatch.excerpt)) {
      comparisonStatus = "Potentially inconsistent";
      statusExplanation = `${serviceName} is referenced, but higher-sensitivity observed parameters (${inferredCategories.filter((c) => c.sensitivity === "high" || c.sensitivity === "critical").map((c) => c.fromParameter || c.category).join(", ")}) are not clearly disclosed in the matched excerpt.`;
    } else if (ppSpecificMatch) {
      comparisonStatus = "Consistent";
      statusExplanation = `Privacy Policy explicitly references ${serviceName} (${ppMatch.keyword}). This does not confirm backend retention or internal storage.`;
    } else {
      comparisonStatus = "Potentially inconsistent";
      statusExplanation = `Privacy Policy only contains a broad category term ("${ppMatch.keyword}") without explicitly naming ${serviceName} (${domain}). Review required.`;
    }

    const privacyPolicyDisclosure = {
      provided: ppProvided,
      status: !ppProvided ? "Unable to verify" : ppMatch ? (ppSpecificMatch ? "Disclosed" : "Generic mention only") : "Not disclosed",
      matchedKeyword: ppMatch?.keyword || null,
      excerpt: ppMatch?.excerpt || null,
      sourceUrl: privacyPolicyUrl || null
    };

    const termsDisclosure = {
      provided: tcProvided,
      status: !tcProvided ? "Unable to verify" : tcMatch ? "Referenced in Terms" : "Not mentioned in Terms",
      matchedKeyword: tcMatch?.keyword || null,
      excerpt: tcMatch?.excerpt || null,
      sourceUrl: termsUrl || null
    };

    const observedSummary = {
      website: website || "Not specified",
      destinationDomain: domain,
      requestCount,
      methods: reqInfo.methods.length ? reqInfo.methods : ["Not captured"],
      paths: reqInfo.paths.length ? reqInfo.paths : ["Not captured"],
      locations: Array.isArray(dest.locations) ? dest.locations : [],
      observedParameters: reqInfo.observedParameters,
      inferredDataCategories: inferredCategories,
      observationNote:
        reqInfo.observedParameters.length > 0
          ? "Request parameter names were observed directly; data categories are inferred from parameter names or caller labels."
          : "No individual request parameter names were supplied; only destination-level metadata was inspected."
    };

    if (googleSig) {
      googleServices.push({
        id: googleSig.id,
        serviceName: googleSig.serviceName,
        category: googleSig.category,
        website: website || "Not specified",
        observedDomain: domain,
        inferredPurpose: googleSig.inferredPurpose,
        requestCount,
        methods: observedSummary.methods,
        paths: observedSummary.paths,
        requestBehavior: `${requestCount} request(s)${reqInfo.methods.length ? ` [${reqInfo.methods.join(", ")}]` : ""}${reqInfo.paths.length ? ` to ${reqInfo.paths.join(", ")}` : ""}${reqInfo.observedParameters.length ? ` · params: ${reqInfo.observedParameters.join(", ")}` : ""}`,
        observedParameters: reqInfo.observedParameters,
        dataCategories: inferredCategories.map((c) => c.category),
        inferredCategories,
        privacyPolicyDisclosure,
        termsDisclosure,
        comparisonStatus,
        disclosureStatus:
          comparisonStatus === "Consistent"
            ? "Consistent"
            : comparisonStatus === "Not disclosed"
              ? "Not disclosed"
              : comparisonStatus === "Potentially inconsistent"
                ? "Potentially inconsistent"
                : "Unable to verify",
        whatWasObserved: `${requestCount} request(s) to ${domain}${reqInfo.observedParameters.length ? ` carrying parameters: ${reqInfo.observedParameters.join(", ")}` : " (no parameter names captured)"}.`,
        whatWasDisclosed: privacyPolicyDisclosure.excerpt
          ? `Privacy Policy: "${privacyPolicyDisclosure.excerpt}"`
          : ppProvided
            ? `No matching disclosure found in supplied Privacy Policy.`
            : "Privacy Policy not provided.",
        whatRemainsUnknown: UNKNOWN_GOOGLE_LIMITATIONS
      });
    }

    comparisons.push({
      website: website || "Not specified",
      destination: domain,
      service: serviceName,
      isGoogleService: Boolean(googleSig),
      observed: observedSummary,
      privacyPolicyDisclosure,
      termsDisclosure,
      whatWebsiteSays:
        !ppProvided
          ? "No privacy policy text provided."
          : ppMatch
            ? `Privacy Policy excerpt (${ppMatch.keyword}): "${ppMatch.excerpt}"`
            : `No clear reference to ${serviceName} (${domain}) found in provided Privacy Policy.`,
      whatTermsSay:
        !tcProvided
          ? "No Terms & Conditions text provided."
          : tcMatch
            ? `Terms excerpt (${tcMatch.keyword}): "${tcMatch.excerpt}"`
            : `No reference to ${serviceName} (${domain}) found in provided Terms & Conditions.`,
      whatTwinTraceObserves: `Observed ${requestCount} request(s) to ${domain}${reqInfo.observedParameters.length ? ` with observed params [${reqInfo.observedParameters.join(", ")}]` : ""}${inferredCategories.length ? `; inferred categories: ${inferredCategories.map((c) => c.category).join(", ")}` : ""}.`,
      result: comparisonStatus,
      explanation: statusExplanation,
      note:
        comparisonStatus === "Potentially inconsistent" || comparisonStatus === "Not disclosed"
          ? "Finding requires manual review; not automatic proof of unlawful activity."
          : comparisonStatus === "Unable to verify"
            ? "Supply complete policy text and observed request parameters to verify."
            : "Network observation alone cannot confirm internal storage or retention practices.",
      unknowns: googleSig
        ? UNKNOWN_GOOGLE_LIMITATIONS
        : [
            "Server-side processing, storage duration, and downstream sharing after this request cannot be verified from browser network traffic alone."
          ]
    });
  }

  return {
    website: website || "Not specified",
    analyzedAt: Date.now(),
    privacyPolicy: {
      provided: ppProvided,
      sourceUrl: privacyPolicyUrl || null,
      topics: policyTopics
    },
    termsAndConditions: {
      provided: tcProvided,
      sourceUrl: termsUrl || null,
      topics: termsTopics
    },
    googleServices,
    comparisons,
    limitations: [
      "TwinTrace compares only the text you supply against the request observations provided.",
      "Parameter names are directly observed facts; data categories derived from parameter names are labeled as inferred.",
      "Client-side traffic inspection never proves complete backend storage records, retention schedules, or internal Google account configurations."
    ]
  };
}
