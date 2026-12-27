/* TwinTrace shared local classifier (works in Service Worker, Content Script, and Popup) */
(function (root) {
  const KNOWN_SERVICES = {
    "www.google-analytics.com": { service: "Google Analytics", category: "Analytics", thirdParty: true },
    "analytics.google.com": { service: "Google Analytics", category: "Analytics", thirdParty: true },
    "www.googletagmanager.com": { service: "Google Tag Manager", category: "Tag Manager", thirdParty: true },
    "googleads.g.doubleclick.net": { service: "Google Ads", category: "Advertising", thirdParty: true },
    "doubleclick.net": { service: "Google Ads", category: "Advertising", thirdParty: true },
    "pagead2.googlesyndication.com": { service: "Google Ads", category: "Advertising", thirdParty: true },
    "accounts.google.com": { service: "Google Authentication", category: "Authentication", thirdParty: true },
    "connect.facebook.net": { service: "Meta Pixel", category: "Advertising", thirdParty: true },
    "cdn.segment.com": { service: "Segment Analytics", category: "Analytics", thirdParty: true },
    "cdn.mxpnl.com": { service: "Mixpanel", category: "Analytics", thirdParty: true },
    "static.hotjar.com": { service: "Hotjar", category: "Behavioral Analytics", thirdParty: true },
    "ads.test": { service: "Ads (test)", category: "Advertising", thirdParty: true },
    "analytics.test": { service: "Analytics (test)", category: "Analytics", thirdParty: true }
  };

  const SENSITIVE_FIELD_RE = [
    { category: "Category B", name: "Authentication", re: /^(password|passwd|pwd|pass|token|access_token|id_token|refresh_token|secret|otp|csrf|session|sid)$/i, redactAlways: true },
    { category: "Category C", name: "Financial", re: /^(card|card_?number|cc_?num|cvv|cvc|iban|routing|bank|account_?number|payment)$/i, redactAlways: true },
    { category: "Category E", name: "Highly Sensitive", re: /^(health|medical|diagnosis|ssn|passport|national_id|biometric)$/i, redactAlways: true },
    { category: "Category A", name: "Personal ID", re: /^(email|e-?mail|phone|mobile|tel|full_?name|first_?name|last_?name|address|dob)$/i, redactAlways: false },
    { category: "Category D", name: "Behavioral/Tracking", re: /^(cid|_ga|fbp|gclid|utm_.*|tracking_?id|device_?id)$/i, redactAlways: false }
  ];

  const DEFAULT_RULES = {
    blockThirdPartySecrets: true,
    warnOnThirdPartyPii: true,
    warnOnInsecurePassword: true,
    blockOnInsecurePassword: false,
    blockedDomains: [],
    trustedDomains: [],
    blockHighRiskOAuth: true
  };

  function getHost(url) {
    try {
      return new URL(url).hostname.toLowerCase();
    } catch {
      return "";
    }
  }

  function domainMatches(domain, list) {
    const d = String(domain || "").toLowerCase();
    return (list || []).some((entry) => {
      const clean = String(entry || "").trim().toLowerCase().replace(/^https?:\/\//, "").split("/")[0];
      return clean && (d === clean || d.endsWith("." + clean));
    });
  }

  function isSameSite(hostA, hostB) {
    const a = String(hostA || "").toLowerCase();
    const b = String(hostB || "").toLowerCase();
    if (!a || !b) return false;
    return a === b || a.endsWith("." + b) || b.endsWith("." + a);
  }

  function identifyDestination(destHost, firstPartyHost, trustedDomains) {
    const host = String(destHost || "").toLowerCase();
    if (!host) return { domain: "unknown", service: "Unknown", thirdParty: false, recognized: false, trusted: false };
    if (isSameSite(host, firstPartyHost)) {
      return { domain: host, service: "First-party server", thirdParty: false, recognized: true, trusted: true };
    }
    const trusted = domainMatches(host, trustedDomains);
    if (KNOWN_SERVICES[host]) {
      return { domain: host, ...KNOWN_SERVICES[host], recognized: true, trusted };
    }
    const matchKey = Object.keys(KNOWN_SERVICES).find((k) => host.endsWith("." + k));
    if (matchKey) {
      return { domain: host, ...KNOWN_SERVICES[matchKey], recognized: true, trusted };
    }
    return { domain: host, service: host, category: "Unknown third-party", thirdParty: true, recognized: false, trusted };
  }

  function classifyParamName(paramName) {
    const p = String(paramName || "");
    for (const rule of SENSITIVE_FIELD_RE) {
      if (rule.re.test(p)) {
        return { field: p, category: rule.category, categoryName: rule.name, redactAlways: rule.redactAlways };
      }
    }
    return null;
  }

  function evaluateAction({ pageUrl, targetUrl, paramNames, mode, rules }) {
    const r = Object.assign({}, DEFAULT_RULES, rules || {});
    const pageHost = getHost(pageUrl);
    const destHost = getHost(targetUrl) || pageHost;
    let targetProtocol = "";
    try { targetProtocol = new URL(targetUrl, pageUrl).protocol; } catch { targetProtocol = ""; }

    const dest = identifyDestination(destHost, pageHost, r.trustedDomains);
    const isBlockedDomain = domainMatches(destHost, r.blockedDomains);
    const hits = (paramNames || []).map(classifyParamName).filter(Boolean);
    const hasSecret = hits.some((h) => h.category === "Category B" || h.category === "Category C" || h.category === "Category E");
    const hasPii = hits.some((h) => h.category === "Category A");
    const isLoopback = /^(localhost|127\.0\.0\.1|\[::1\])$/.test(destHost);

    // Default: Allow legitimate first-party HTTPS auth
    let decision = "ALLOW";
    let reason = "No configured blocking or warning condition detected.";

    if (isBlockedDomain) {
      decision = mode === "protection" ? "BLOCK" : mode === "warning" ? "WARN" : "ALLOW";
      reason = `Destination ${destHost} matches a user-configured blocked domain rule.`;
    } else if (dest.thirdParty && !dest.trusted && hasSecret && r.blockThirdPartySecrets) {
      decision = mode === "protection" ? "BLOCK" : mode === "warning" ? "WARN" : "ALLOW";
      reason = `Sensitive field(s) (${hits.filter((h) => h.redactAlways).map((h) => h.field).join(", ")}) targeted at third-party domain ${destHost}.`;
    } else if (targetProtocol === "http:" && !isLoopback && hasSecret && (r.warnOnInsecurePassword || r.blockOnInsecurePassword)) {
      decision = mode === "protection" && r.blockOnInsecurePassword ? "BLOCK" : mode === "monitoring" ? "ALLOW" : "WARN";
      reason = `Credentials or secrets targeted over unencrypted HTTP (${destHost}).`;
    } else if (dest.thirdParty && !dest.trusted && hasPii && r.warnOnThirdPartyPii) {
      decision = mode === "monitoring" ? "ALLOW" : "WARN";
      reason = `Personal identifier(s) (${hits.filter((h) => h.category === "Category A").map((h) => h.field).join(", ")}) targeted at third-party domain ${destHost}.`;
    } else if (dest.thirdParty && !dest.recognized && mode !== "monitoring") {
      decision = "WARN";
      reason = `Unrecognized third-party destination observed: ${destHost}.`;
    }

    return { decision, reason, dest, hits, pageHost, destHost, targetProtocol };
  }

  root.TwinTraceClassifier = {
    KNOWN_SERVICES,
    DEFAULT_RULES,
    getHost,
    domainMatches,
    isSameSite,
    identifyDestination,
    classifyParamName,
    evaluateAction
  };
})(typeof globalThis !== "undefined" ? globalThis : self);
