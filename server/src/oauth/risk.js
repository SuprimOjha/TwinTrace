/**
 * TwinTrace explainable risk engine.
 *
 * Every finding carries: risk level, the permission it concerns, the reason,
 * potential impact, the evidence it is based on, and a recommended action.
 *
 * `source: "verified"` = derived directly from parameters actually present in
 * the URL. `source: "inferred"` = a conclusion drawn from their absence or
 * combination. TwinTrace never claims a permission proves misuse or that data
 * was exfiltrated; "no findings" never means "this app is safe".
 */

import { parseAuthUrl, ENGINE_VERSION } from "./parser.js";

export const RISK_LEVELS = ["Informational", "Low", "Medium", "High", "Critical"];

const LEVEL_ORDER = Object.fromEntries(RISK_LEVELS.map((l, i) => [l, i]));

const SENSITIVITY_TO_LEVEL = {
  informational: "Informational",
  low: "Low",
  medium: "Medium",
  high: "High",
  critical: "Critical",
  unknown: "Medium", // unverified scopes are reported as Medium with a caveat
};

let findingCounter = 0;
function finding({ level, title, permission, reason, impact, evidence, action, source }) {
  findingCounter += 1;
  return {
    id: `f${findingCounter}`,
    level,
    title,
    permission: permission || null,
    reason,
    impact,
    evidence,
    action,
    source,
  };
}

function maxLevel(levels) {
  return levels.reduce(
    (best, l) => (LEVEL_ORDER[l] > LEVEL_ORDER[best] ? l : best),
    "Informational"
  );
}

/** Build the full assessment for a pasted URL. Pure - never fetches anything. */
export function assessUrl(rawUrl, { parsedAt } = {}) {
  const { error, result } = parseAuthUrl(rawUrl);
  if (error) return { error, assessment: null };
  if (!result) return { error: null, assessment: null };

  const p = result.params;
  const findings = [];
  const warnings = [];
  const limitations = [];

  // ---- 0. Callback URL guard -------------------------------------------------
  if (result.isCallbackUrl) {
    warnings.push({
      code: "callback_url_with_secrets",
      severity: "High",
      message:
        "This looks like a redirect/callback URL: it carries authorization code or token parameters. TwinTrace removed those values and never stores them. Never paste callback URLs from your address bar into tools you do not trust.",
    });
    limitations.push("Callback URLs do not show what an application requests; they show what it already received. Analysis of request parameters is limited.");
  }

  // ---- 1. Endpoint / provider (verified) --------------------------------------
  if (!result.isHttps) {
    findings.push(finding({
      level: "High",
      source: "verified",
      title: "Authorization request sent over unencrypted HTTP",
      permission: `http://${result.endpoint.host}${result.endpoint.path}`,
      reason: "The URL uses the http:// scheme instead of https://.",
      impact: "Anyone on the network path can see and alter authorization parameters, including the redirect target and any pasted values.",
      evidence: `Protocol observed in pasted URL: http`,
      action: "Do not proceed with sign-in over HTTP. Use HTTPS-only authorization endpoints.",
    }));
  }

  if (result.provider.isGoogle && result.provider.endpointKnown) {
    // Verified Google authorization endpoint - no finding needed; recorded as context.
  } else if (result.provider.isGoogle && !result.provider.endpointKnown) {
    limitations.push("The host is a Google domain but the path is not one of Google's documented authorization endpoints. Parameter analysis continues, but treat the endpoint itself as unverified.");
  } else if (result.provider.provider !== "Unknown") {
    limitations.push(`This is a ${result.provider.provider} OAuth URL. TwinTrace's permission catalogue currently covers Google scopes; other providers' scopes are listed but not classified.`);
  } else {
    findings.push(finding({
      level: "Medium",
      source: "verified",
      title: "Authorization endpoint is not a recognized Google endpoint",
      permission: `${result.endpoint.host}${result.endpoint.path}`,
      reason: "The host/path does not match Google's documented authorization endpoints or other known providers.",
      impact: "You would be sending sign-in intent to an endpoint TwinTrace cannot verify. Phishing pages sometimes mimic OAuth flows on unrelated domains.",
      evidence: `Observed endpoint: ${result.endpoint.host}${result.endpoint.path}`,
      action: "Verify where this URL came from before approving anything. Only approve flows that start on accounts.google.com for Google data.",
    }));
  }

  // ---- 2. Per-scope findings (verified facts) ----------------------------------
  const sensitiveScopeEntries = [];
  for (const scope of p.scopes) {
    const level = SENSITIVITY_TO_LEVEL[scope.sensitivity] || "Medium";
    const isIdentity = ["openid", "email", "profile", "https://www.googleapis.com/auth/userinfo.email", "https://www.googleapis.com/auth/userinfo.profile"].includes(scope.id);
    findings.push(finding({
      level,
      source: "verified",
      title: scope.known ? scope.summary : "Unrecognized scope requested",
      permission: scope.id,
      reason: scope.known
        ? `The request includes the "${scope.id}" scope (${scope.service}, category: ${scope.category.replace(/_/g, " ")}).`
        : `The request includes "${scope.id}", which is not in the TwinTrace scope catalogue.`,
      impact: scope.known
        ? scope.detail
        : "TwinTrace cannot verify what this scope permits. Do not assume it is harmless or dangerous without checking Google's scope documentation.",
      evidence: `scope parameter contains "${scope.id}"`,
      action: scope.known
        ? isIdentity
          ? "Basic identity data only. Reasonable for sign-in."
          : `Compare with what the product actually needs. Capabilities: ${scope.capabilities.join("; ")}.`
        : "Look the scope up in Google's OAuth scope documentation before approving.",
      scopeEntry: scope,
    }));
    if (!isIdentity && scope.known) sensitiveScopeEntries.push(scope);
  }

  // ---- 3. Combination rules (verified combinations) -----------------------------
  const hasAny = (predicate) => sensitiveScopeEntries.some(predicate);
  const emailContent = hasAny((s) => s.category === "email_content");
  const emailSend = hasAny((s) => s.category === "email_sending") ||
    hasAny((s) => s.access === "read_write" && s.category === "email_content");
  const emailSettings = hasAny((s) => s.category === "account_settings");

  if (emailContent && emailSend) {
    findings.push(finding({
      level: "High",
      source: "verified",
      title: "Mailbox reading combined with sending on your behalf",
      permission: "Gmail scopes (read + send)",
      reason: "The request combines email content access with send capability.",
      impact: "The application could read your mail and send messages that appear to come from you, without your inbox showing what was read.",
      evidence: "scope parameter combines email_content and email_sending categories",
      action: "Only grant if the product genuinely needs to both read and send mail (e.g. a full mail client).",
    }));
  }
  if (emailSettings && (emailContent || emailSend)) {
    findings.push(finding({
      level: "High",
      source: "verified",
      title: "Mail settings control alongside mail access",
      permission: "Gmail settings scopes",
      reason: "The request can change settings (filters/forwarding) in addition to mail access.",
      impact: "A forwarding filter could silently copy future mail to an address chosen by the app.",
      evidence: "scope parameter includes account_settings category with mail scopes",
      action: "Grant only if you understand why the app manages your mail settings. Review filters after granting.",
    }));
  }
  const broadCloud = hasAny((s) => s.category === "cloud_infrastructure");
  const personalData = hasAny((s) => ["email_content", "drive_content", "photos_media", "contact_information", "calendar_information"].includes(s.category));
  if (broadCloud && personalData) {
    findings.push(finding({
      level: "High",
      source: "verified",
      title: "Broad cloud scope combined with personal data scopes",
      permission: "cloud-platform class + personal data scopes",
      reason: "cloud-platform-class scopes already cover Google Cloud resources; pairing them with personal-data scopes multiplies blast radius.",
      impact: "A compromise of this client would expose both cloud infrastructure and personal content.",
      evidence: "scope parameter includes cloud_infrastructure and personal-data categories",
      action: "Ask why the app needs both. Prefer narrowly scoped permissions.",
    }));
  }
  const administrative = hasAny((s) => s.category === "administrative");
  if (administrative) {
    findings.push(finding({
      level: "Critical",
      source: "verified",
      title: "Administrative Workspace permissions requested",
      permission: sensitiveScopeEntries.filter((s) => s.category === "administrative").map((s) => s.id).join(", "),
      reason: "The request includes Google Workspace Admin SDK scopes.",
      impact: "Depending on the scope, organization user accounts, groups or audit logs could be read or altered.",
      evidence: "scope parameter includes administrative category",
      action: "Consumer-facing products have no legitimate reason to request admin scopes. Do not approve outside a managed workspace you control.",
    }));
  }

  // ---- 4. Parameter hygiene (inferred) ------------------------------------------
  if (!p.statePresent) {
    findings.push(finding({
      level: sensitiveScopeEntries.length > 0 ? "Medium" : "Low",
      source: "inferred",
      title: "No state parameter (CSRF protection missing)",
      permission: "state",
      reason: "The request does not include a state value, which OAuth uses to bind the response to this specific sign-in attempt.",
      impact: "Authorization responses could potentially be forged or replayed into the app (CSRF) - the risk depends on the app's implementation.",
      evidence: "state parameter absent from URL",
      action: "You can still proceed, but prefer apps that implement state. For developers: add state and verify it on callback.",
    }));
  }
  if (p.responseType === "token") {
    findings.push(finding({
      level: "High",
      source: "verified",
      title: "Implicit flow requested (response_type=token)",
      permission: "response_type",
      reason: "Tokens are delivered in the URL fragment instead of a protected code exchange.",
      impact: "Access tokens end up in browser history and logs; PKCE cannot protect implicit flows.",
      evidence: "response_type=token observed",
      action: "Prefer apps using the authorization-code flow with PKCE. Avoid approving implicit-flow requests for sensitive scopes.",
    }));
  }
  if (p.responseType === "code" && !p.pkce.present) {
    findings.push(finding({
      level: sensitiveScopeEntries.length > 0 ? "Medium" : "Low",
      source: "inferred",
      title: "No PKCE code challenge on the authorization-code flow",
      permission: "code_challenge",
      reason: "The code flow does not carry a code_challenge parameter.",
      impact: "Authorization-code interception becomes possible in some setups (custom URL schemes, embedded web views). Google recommends PKCE for all clients.",
      evidence: "response_type=code with no code_challenge parameter",
      action: "Low risk in a normal desktop browser, but prefer PKCE-protected flows for sensitive scopes.",
    }));
  }
  if (p.pkce.present && (p.pkce.method === "plain" || (p.responseType === "code" && p.pkce.present && !p.pkce.method))) {
    findings.push(finding({
      level: "Low",
      source: "verified",
      title: "Weak or unspecified PKCE method",
      permission: "code_challenge_method",
      reason: p.pkce.method === "plain" ? "PKCE uses the deprecated 'plain' method." : "PKCE is present but the method is not declared.",
      impact: "Plain PKCE offers little protection.",
      evidence: `code_challenge_method=${p.pkce.method || "(absent)"}`,
      action: "Apps should use code_challenge_method=S256.",
    }));
  }
  if (p.accessType === "offline") {
    findings.push(finding({
      level: sensitiveScopeEntries.length > 0 ? "Medium" : "Low",
      source: "verified",
      title: "Persistent access requested (refresh token)",
      permission: "access_type=offline",
      reason: "The app asks for a refresh token so it can act when you are not present.",
      impact: "Access can continue after you leave the site, until you revoke it.",
      evidence: "access_type=offline observed",
      action: "Reasonable for background integrations (backups, sync). Revoke it in your Google account when you stop using the app.",
    }));
  }
  if (!p.clientId) {
    findings.push(finding({
      level: "Medium",
      source: "verified",
      title: "No client_id in the request",
      permission: "client_id",
      reason: "A valid OAuth authorization request always identifies the application via client_id.",
      impact: "This URL is not a valid Google OAuth request, or a parameter was lost when copying. Requests without a client_id can be phishing constructions.",
      evidence: "client_id parameter absent",
      action: "Copy the authorization URL again from the original sign-in page. Do not approve a request you cannot trace to an application.",
    }));
  }
  if (!p.redirectUri && p.clientId) {
    findings.push(finding({
      level: "Low",
      source: "verified",
      title: "No redirect_uri specified",
      permission: "redirect_uri",
      reason: "The request does not say where Google should send you after approval.",
      impact: "Google may apply the default registered redirect; some clients legitimately omit it.",
      evidence: "redirect_uri parameter absent",
      action: "If the sign-in page looks normal, this is informational; the consent screen shows the final destination.",
    }));
  }
  if (p.redirectUri) {
    let loopbackHost = null;
    try {
      const redirect = new URL(p.redirectUri);
      if (["localhost", "127.0.0.1", "[::1]", "::1"].includes(redirect.hostname)) {
        loopbackHost = redirect.host;
      }
    } catch {
      loopbackHost = null; // unparseable redirect_uri - not a loopback claim
    }
    if (loopbackHost) {
      findings.push(finding({
        level: "Low",
        source: "verified",
        title: "Redirects to loopback address",
        permission: "redirect_uri",
        reason: `redirect_uri points at ${loopbackHost} (loopback).`,
        impact: "Typical for local desktop/CLI tools. Any local program could potentially receive the response.",
        evidence: `redirect_uri=${p.redirectUri}`,
        action: "Only approve when you started this flow from a trusted local application.",
      }));
    }
  }
  if (p.hostedDomain && p.hostedDomain !== "*") {
    // hd restricts sign-in to a domain - informational, generally a good sign.
    findings.push(finding({
      level: "Informational",
      source: "verified",
      title: "Sign-in restricted to a specific domain",
      permission: "hd",
      reason: `The request limits sign-in to the "${p.hostedDomain}" domain.`,
      impact: "Only accounts in that organization can complete sign-in.",
      evidence: `hd=${p.hostedDomain}`,
      action: "No action needed - this usually indicates an enterprise product.",
    }));
  }
  if (!p.scopePresent) {
    findings.push(finding({
      level: "Low",
      source: "verified",
      title: "No scope parameter in the request",
      permission: "scope",
      reason: "Without a scope parameter, the app requests no Google data scopes (or the URL is incomplete).",
      impact: "The consent screen will show only basic sign-in, or the request is malformed.",
      evidence: "scope parameter absent",
      action: "If the app later requests more access, it will show a separate consent screen - review that one too.",
    }));
  }

  // ---- 5. Overall ---------------------------------------------------------------
  const overallLevel = findings.length
    ? maxLevel(findings.map((f) => f.level))
    : "Informational";

  const summaryByLevel = {
    Informational: "Sign-in only request - no Google data scopes were requested.",
    Low: "Low-sensitivity request: basic identity data, no significant Google data access.",
    Medium: "This request includes permissions worth a second look before approving.",
    High: "This request asks for powerful Google account permissions. Review every finding below before approving.",
    Critical: "This request includes critical administrative or mailbox-wide permissions. Do not approve unless you are certain the product needs them.",
  };

  limitations.push(
    "TwinTrace analyzes the authorization request, not the application behind it. A permission describes what the app COULD access - not what it does. Absence of findings does not mean the application is safe.",
    "Scopes are classified against Google's public OAuth documentation; Google may add or deprecate scopes at any time. Unknown scopes are reported honestly as unknown."
  );

  return {
    error: null,
    assessment: {
      engineVersion: ENGINE_VERSION,
      parsedAt: parsedAt || null,
      urlSanitizedNote: result.isCallbackUrl
        ? "Callback secrets were detected and removed; the raw URL was never stored."
        : null,
      endpoint: result.endpoint,
      provider: result.provider,
      isHttps: result.isHttps,
      isCallbackUrl: result.isCallbackUrl,
      callbackParamNames: result.callbackParamNames,
      params: p,
      findings: findings.map(({ scopeEntry, ...rest }) => {
        if (!scopeEntry) return rest;
        return { ...rest, scope: { id: scopeEntry.id, known: scopeEntry.known, service: scopeEntry.service, category: scopeEntry.category, docs: scopeEntry.docs } };
      }),
      counts: RISK_LEVELS.reduce((acc, l) => ({ ...acc, [l]: findings.filter((f) => f.level === l).length }), {}),
      overall: { level: overallLevel, summary: summaryByLevel[overallLevel] },
      warnings,
      limitations,
    },
  };
}
