/**
 * Privacy Policy & Third-Party Transparency Analyzer.
 * Keeps Privacy Policy and Terms & Conditions separate.
 * Compares published disclosures ("What the website says") against
 * observed network behavior ("What TwinTrace observes").
 */

const POLICY_TOPICS = [
  { key: "dataCollection", label: "Data collection", re: /collect|personal information|email|phone|name|provide/i },
  { key: "dataUsage", label: "Data usage", re: /use your|process|improve|provide the service/i },
  { key: "thirdPartySharing", label: "Third-party sharing", re: /third[- ]part|share with|service provider|partner|vendor/i },
  { key: "advertising", label: "Advertising", re: /advertis|marketing|ad network|retarget|pixel|doubleclick/i },
  { key: "analytics", label: "Analytics", re: /analytics|telemetry|measurement|google analytics|segment|mixpanel/i },
  { key: "cookies", label: "Cookies", re: /cookie|local storage|tracking technolog/i },
  { key: "retention", label: "Data retention", re: /retain|retention|how long|store your data/i },
  { key: "userRights", label: "User rights", re: /your rights|gdpr|ccpa|access|opt[- ]out/i },
  { key: "dataDeletion", label: "Data deletion", re: /delete|erasure|remove your account|erase/i },
  { key: "internationalTransfers", label: "International transfers", re: /international|transfer|outside your country|cross[- ]border/i }
];

function extractTopics(text = "") {
  const clean = String(text || "");
  return POLICY_TOPICS.map((t) => ({
    key: t.key,
    label: t.label,
    disclosed: clean.length > 0 && t.re.test(clean)
  }));
}

export function analyzePoliciesAndBehavior({
  privacyPolicyText = "",
  termsText = "",
  observedDestinations = []
}) {
  const policyTopics = extractTopics(privacyPolicyText);
  const termsTopics = extractTopics(termsText);
  const policyLower = String(privacyPolicyText || "").toLowerCase();

  const googleServices = [];
  const comparisons = [];

  for (const dest of observedDestinations) {
    const domain = String(dest.domain || dest.destination || "").toLowerCase();
    const service = dest.service || domain;
    const thirdParty = Boolean(dest.thirdParty);
    if (!thirdParty) continue;

    const isGoogle = domain.includes("google") || domain.includes("doubleclick") || service.toLowerCase().includes("google");
    const mentionedInPolicy =
      policyLower.length > 0 &&
      (policyLower.includes(domain) ||
        policyLower.includes(service.toLowerCase()) ||
        (domain.includes("analytics") && policyLower.includes("analytics")) ||
        (domain.includes("ads") && policyLower.includes("advertis")));

    const disclosureStatus =
      policyLower.length === 0
        ? "Disclosure not found"
        : mentionedInPolicy
          ? "Consistent with disclosed behavior"
          : "Potentially inconsistent";

    if (isGoogle) {
      googleServices.push({
        serviceName: service,
        observedDomain: domain,
        requestBehavior: `${dest.requestCount || 1} request(s) via ${(dest.locations || []).join(", ") || "network"}`,
        dataCategories: dest.categories || [],
        disclosureStatus: mentionedInPolicy ? "Clear" : policyLower.length === 0 ? "Not found" : "Unclear"
      });
    }

    comparisons.push({
      destination: domain,
      service,
      whatWebsiteSays:
        policyLower.length === 0
          ? "No privacy policy text provided."
          : mentionedInPolicy
            ? `Privacy policy references ${service} or its category.`
            : `No clear reference to ${service} (${domain}) found in provided policy.`,
      whatTwinTraceObserves: `Observed ${dest.requestCount || 1} request(s) carrying ${(dest.categories || []).join(", ") || "request metadata"}.`,
      result: disclosureStatus,
      note:
        disclosureStatus === "Potentially inconsistent"
          ? "Finding requires review; not automatic proof of unlawful activity."
          : ""
    });
  }

  return {
    privacyPolicy: {
      provided: policyLower.length > 0,
      topics: policyTopics
    },
    termsAndConditions: {
      provided: String(termsText || "").trim().length > 0,
      topics: termsTopics
    },
    googleServices,
    comparisons
  };
}
