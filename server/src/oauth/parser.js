/**
 * TwinTrace local OAuth authorization-URL parser.
 *
 * SAFETY RULES (product spec section 6):
 *  - The pasted URL is never opened, fetched, or followed. Parsing is pure.
 *  - Raw callback URLs containing authorization codes or tokens are never
 *    stored or logged. Callers must use `sanitizeUrl` before persistence.
 *  - Parsing works fully offline.
 */

import { splitScopes, classifyScope } from "./scopes.js";

export const ENGINE_VERSION = "1.0.0";

/** Google authorization endpoints (verified list, from Google's OAuth docs). */
const GOOGLE_AUTH_ENDPOINTS = [
  "accounts.google.com/o/oauth2/auth",
  "accounts.google.com/o/oauth2/v2/auth",
  "accounts.google.com/signin/oauth",
];

/** Other providers we can recognize (analysis scope is limited for these). */
const KNOWN_PROVIDERS = [
  { host: "github.com", pathPrefix: "/login/oauth/", name: "GitHub" },
  { host: "www.facebook.com", pathPrefix: "/dialog/oauth", name: "Facebook" },
  { host: "login.microsoftonline.com", pathPrefix: "/oauth2/", name: "Microsoft" },
  { host: "login.live.com", pathPrefix: "/oauth20_", name: "Microsoft" },
  { host: "discord.com", pathPrefix: "/oauth2/authorize", name: "Discord" },
  { host: "appleid.apple.com", pathPrefix: "/auth/authorize", name: "Apple" },
  { host: "x.com", pathPrefix: "/i/oauth2/authorize", name: "X" },
  { host: "twitter.com", pathPrefix: "/i/oauth2/authorize", name: "X" },
  { host: "slack.com", pathPrefix: "/oauth/v2/authorize", name: "Slack" },
  { host: "login.salesforce.com", pathPrefix: "/services/oauth2/", name: "Salesforce" },
  { host: "www.linkedin.com", pathPrefix: "/oauth/", name: "LinkedIn" },
  { host: "www.paypal.com", pathPrefix: "/signin/authorize", name: "PayPal" },
  { host: "www.amazon.com", pathPrefix: "/ap/oa", name: "Amazon" },
  { host: "oauth.vk.com", pathPrefix: "/authorize", name: "VK" },
];

const SENSITIVE_PARAM_NAMES = new Set([
  "code",
  "access_token",
  "id_token",
  "refresh_token",
  "assertion",
]);

/**
 * Strip authorization codes / tokens from a URL string.
 * Returns the sanitized string plus what was found (names only - never values).
 */
export function sanitizeUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl).trim());
  } catch {
    return { sanitized: "", redactedParamNames: [], wasCallback: false };
  }
  const redactedParamNames = [];
  for (const name of [...parsed.searchParams.keys()]) {
    if (SENSITIVE_PARAM_NAMES.has(name.toLowerCase())) {
      redactedParamNames.push(name);
      parsed.searchParams.delete(name);
    }
  }
  // Fragment can carry implicit-flow tokens (#access_token=...).
  let fragmentRedacted = false;
  if (parsed.hash && /access_token|id_token|token_type|code=/i.test(parsed.hash)) {
    parsed.hash = "";
    fragmentRedacted = true;
  }
  return {
    sanitized: parsed.toString(),
    redactedParamNames,
    wasCallback: redactedParamNames.length > 0 || fragmentRedacted,
  };
}

function detectProvider(hostname, pathname) {
  const host = hostname.toLowerCase();
  const path = pathname.toLowerCase();
  for (const endpoint of GOOGLE_AUTH_ENDPOINTS) {
    const [hostPart, ...pathParts] = endpoint.split("/");
    if (host === hostPart && path === "/" + pathParts.join("/")) {
      return { provider: "Google", isGoogle: true, endpointKnown: true };
    }
  }
  if (host.endsWith("accounts.google.com") || host === "accounts.google.com") {
    return { provider: "Google", isGoogle: true, endpointKnown: false };
  }
  for (const p of KNOWN_PROVIDERS) {
    if (host === p.host && path.startsWith(p.pathPrefix)) {
      return { provider: p.name, isGoogle: false, endpointKnown: true };
    }
  }
  return { provider: "Unknown", isGoogle: false, endpointKnown: false };
}

function parseBoolParam(value) {
  if (value === null) return null;
  return value === "1" || value.toLowerCase() === "true";
}

/**
 * Parse an authorization URL into structured, classified output.
 * Returns { error, result } - mirroring the client helper's contract.
 */
export function parseAuthUrl(rawUrl) {
  const trimmed = typeof rawUrl === "string" ? rawUrl.trim() : "";
  if (!trimmed) return { error: null, result: null };
  if (trimmed.length > 8192) {
    return { error: "That URL is unusually long (over 8 KB). Paste the authorization request URL only.", result: null };
  }

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { error: "Enter a valid URL starting with https:// or http://.", result: null };
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    return { error: "Only http:// or https:// URLs can be inspected.", result: null };
  }

  const provider = detectProvider(parsed.hostname, parsed.pathname);
  const q = parsed.searchParams;

  // Callback detection: code/token params mean this is a REDIRECT response.
  const callbackParams = [...q.keys()].filter((k) => SENSITIVE_PARAM_NAMES.has(k.toLowerCase()));
  const hasTokenFragment = /access_token|id_token=/i.test(parsed.hash || "");

  const rawScopes = splitScopes(q.get("scope"));
  const scopes = rawScopes.map(classifyScope);

  const codeChallenge = q.get("code_challenge");
  const state = q.get("state");

  const result = {
    engineVersion: ENGINE_VERSION,
    parsedAt: null, // set by caller; parser itself stays deterministic for tests
    isHttps: parsed.protocol === "https:",
    endpoint: { host: parsed.hostname, path: parsed.pathname },
    provider,
    isCallbackUrl: callbackParams.length > 0 || hasTokenFragment,
    callbackParamNames: callbackParams,
    params: {
      clientId: q.get("client_id"),
      redirectUri: q.get("redirect_uri"),
      responseType: q.get("response_type"),
      scopePresent: q.has("scope"),
      scopes,
      accessType: q.get("access_type"),
      prompt: q.get("prompt"),
      includeGrantedScopes: parseBoolParam(q.get("include_granted_scopes")),
      statePresent: q.has("state"),
      stateLength: state === null ? 0 : state.length,
      noncePresent: q.has("nonce"),
      hostedDomain: q.get("hd"),
      pkce: {
        present: Boolean(codeChallenge),
        method: q.get("code_challenge_method") || null,
      },
    },
    fragmentPresent: Boolean(parsed.hash && parsed.hash.length > 1),
  };
  return { error: null, result };
}

export { classifyScope, splitScopes };
