/* TwinTrace MV3 Background Service Worker
 * - Observes outgoing HTTP(S) request metadata per tab via webRequest (non-blocking)
 * - Never stores raw request bodies or credentials; the fixed synthetic canary
 *   is transiently checked only on the explicitly scoped local demo routes
 * - Dynamically toggles declarativeNetRequest static & custom domain rules based on mode
 * - Detects Google OAuth authorization requests and classifies scopes locally
 * - Syncs OAuth detections to the user's TwinTrace account when configured (Premium)
 * - Records warning & block events in chrome.storage.local
 */
importScripts("catalogue.js");
importScripts("classifier.js");
importScripts("canary.js");
importScripts("auth-report.js");

const ext = typeof browser !== "undefined" ? browser : chrome;
const MAX_HISTORY = 200;
const MAX_TAB_REQS = 80;
const DYNAMIC_RULE_BASE_ID = 5000;
const MAX_OAUTH_FOLLOWUPS = 100;
const OAUTH_FOLLOWUP_TTL_MS = 15 * 60 * 1000;

const tabRequests = new Map(); // tabId -> Array<observation>
const tabUrls = new Map(); // tabId -> last known page URL
let canaryEvidenceWrite = Promise.resolve();

const DEFAULT_STATE = {
  mode: "warning",
  rules: { ...TwinTraceClassifier.DEFAULT_RULES },
  history: []
};

async function getState() {
  const data = await ext.storage.local.get(["mode", "rules", "history"]);
  return {
    mode: ["monitoring", "warning", "protection"].includes(data.mode) ? data.mode : DEFAULT_STATE.mode,
    rules: { ...TwinTraceClassifier.DEFAULT_RULES, ...(data.rules || {}) },
    history: Array.isArray(data.history) ? data.history : []
  };
}

async function applyDnrRules(mode, rules) {
  if (!ext.declarativeNetRequest) return;
  try {
    // Enable static tracker blocklist ONLY in protection mode
    await ext.declarativeNetRequest.updateEnabledRulesets({
      enableRulesetIds: mode === "protection" ? ["twintrace_blocklist"] : [],
      disableRulesetIds: mode === "protection" ? [] : ["twintrace_blocklist"]
    });

    // Clear previous dynamic rules and rebuild from user-configured blockedDomains
    const existing = await ext.declarativeNetRequest.getDynamicRules();
    const removeRuleIds = existing.map((r) => r.id);
    const addRules = [];

    if (mode === "protection" && Array.isArray(rules?.blockedDomains)) {
      rules.blockedDomains.forEach((raw, idx) => {
        const domain = String(raw || "").trim().toLowerCase().replace(/^https?:\/\//, "").split("/")[0];
        if (!domain) return;
        addRules.push({
          id: DYNAMIC_RULE_BASE_ID + idx,
          priority: 2,
          action: { type: "block" },
          condition: {
            urlFilter: `||${domain}^`,
            resourceTypes: ["main_frame", "sub_frame", "xmlhttprequest", "script", "image", "ping", "other"]
          }
        });
      });
    }

    await ext.declarativeNetRequest.updateDynamicRules({ removeRuleIds, addRules });
  } catch (err) {
    console.warn("TwinTrace DNR update warning:", err?.message || err);
  }
}

async function appendHistory(event) {
  const state = await getState();
  const next = [{ ...event, ts: Date.now() }, ...state.history].slice(0, MAX_HISTORY);
  await ext.storage.local.set({ history: next });
}

// ---- Google OAuth consent detection -----------------------------------------
const OAUTH_PATHS = ["/o/oauth2/auth", "/o/oauth2/v2/auth", "/signin/oauth"];
const SENSITIVE_URL_PARAMS = new Set(["code", "access_token", "id_token", "refresh_token"]);

function detectOAuthAuthorization(rawUrl) {
  try {
    const url = new URL(rawUrl);
    if (url.protocol !== "https:" || url.hostname !== "accounts.google.com") return null;
    if (!OAUTH_PATHS.includes(url.pathname)) return null;
    return url;
  } catch {
    return null;
  }
}

function sanitizeOAuthUrl(url) {
  for (const name of [...url.searchParams.keys()]) {
    if (SENSITIVE_URL_PARAMS.has(name.toLowerCase())) url.searchParams.delete(name);
  }
  if (url.hash && /access_token|id_token/i.test(url.hash)) url.hash = "";
  return url.toString();
}

function scopeRiskLevel(entries) {
  const order = { informational: 0, low: 1, medium: 2, high: 3, critical: 4 };
  return entries.reduce(
    (worst, e) => ((order[e.sensitivity] ?? 2) > (order[worst] ?? 0) ? e.sensitivity : worst),
    "informational"
  );
}

async function syncToAccount(payload) {
  try {
    const { serverUrl, apiKey } = await ext.storage.local.get(["serverUrl", "apiKey"]);
    if (!serverUrl || !apiKey) return { synced: false, reason: "not_configured" };
    const res = await fetch(`${serverUrl}/api/extension/events`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-TwinTrace-Key": apiKey },
      body: JSON.stringify(payload)
    });
    let data = null;
    try { data = await res.json(); } catch {}
    return { synced: res.ok, status: res.status, duplicate: Boolean(data?.duplicate), error: data?.error || null };
  } catch (error) {
    return { synced: false, reason: "server_unavailable", error: error?.message || "Server unavailable" };
  }
}

const recentOAuthDetections = new Map();
const oauthEventKeys = new Map();
let authReportWrite = Promise.resolve();

function enqueueAuthReportWrite(operation) {
  const write = authReportWrite.then(operation, operation);
  authReportWrite = write.catch((error) => {
    console.warn("TwinTrace could not save Login Safety evidence:", error?.message || error);
  });
  return write;
}

function safeOAuthEventKey(parsed) {
  const stable = [
    parsed.hostname,
    parsed.pathname,
    parsed.searchParams.get("client_id") || "(missing)",
    parsed.searchParams.get("redirect_uri") || "(missing)",
    parsed.searchParams.get("response_type") || "(missing)",
    parsed.searchParams.getAll("scope").join(" ")
  ].join("|");
  let hash = 0;
  for (let i = 0; i < stable.length; i += 1) hash = ((hash << 5) - hash + stable.charCodeAt(i)) | 0;
  return `oauth_${Math.abs(hash).toString(36)}`;
}

async function handleOAuthNavigation(tabId, rawUrl) {
  const parsed = detectOAuthAuthorization(rawUrl);
  if (!parsed || typeof TWINTRACE_SCOPES === "undefined") return;

  // Deduplicate per tab + URL. A global debounce incorrectly hid simultaneous
  // OAuth requests opened in different tabs.
  const detectionKey = `${tabId}:${parsed.href}`;
  const previousAt = recentOAuthDetections.get(detectionKey) || 0;
  if (Date.now() - previousAt < 2500) return;
  recentOAuthDetections.set(detectionKey, Date.now());
  for (const [key, at] of recentOAuthDetections) {
    if (Date.now() - at > 15000) recentOAuthDetections.delete(key);
  }

  const scopeValue = parsed.searchParams.getAll("scope").join(" ");
  const scopes = TWINTRACE_SCOPES.splitScopes(scopeValue);
  const entries = scopes.map((scope) => TWINTRACE_SCOPES.classifyScope(scope));
  let eventKey = oauthEventKeys.get(detectionKey);
  if (!eventKey) {
    eventKey = safeOAuthEventKey(parsed);
    oauthEventKeys.set(detectionKey, eventKey);
  }
  const worst = scopeRiskLevel(entries);
  const state = await getState();
  const risky = entries.some((entry) =>
    !entry.known || entry.sensitivity === "high" || entry.sensitivity === "critical"
  );
  // The content script pauses the consent UI in Protection mode. The service
  // worker records a warning here; it does not claim a network-level block.
  const decision = state.mode === "monitoring" || !risky ? "ALLOW" : "WARN";

  let redirectHost = "(unspecified)";
  let destinationExternal = false;
  try {
    const redirect = parsed.searchParams.get("redirect_uri");
    if (redirect) {
      const redirectUrl = new URL(redirect);
      redirectHost = redirectUrl.hostname;
      destinationExternal = redirectUrl.hostname !== "accounts.google.com";
    }
  } catch {
    redirectHost = "(invalid redirect URI)";
  }

  await persistOAuthFollowup({
    eventId: `evt_${eventKey}`,
    tabId,
    redirectHost,
    clientId: parsed.searchParams.get("client_id") || "(not provided)",
    scopes: entries.map(({ id, service, sensitivity, known }) => ({ id, service, sensitivity, known })),
    createdAt: Date.now(),
    userDecision: null
  });

  if (decision === "WARN") updateBadge(tabId, "WARN");
  else updateBadge(tabId, "ALLOW");

  await appendHistory({
    eventId: `evt_${eventKey}`,
    eventKey,
    status: decision === "WARN" ? "detected" : "detected",
    paused: false,
    userDecision: null,
    clientId: parsed.searchParams.get("client_id") || "(not provided)",
    source: "browser_extension_oauth",
    decision,
    pageUrl: "accounts.google.com (authorization request)",
    destination: redirectHost,
    service: "Google OAuth",
    observedParams: ["scope"],
    reason: `Authorization request detected: ${scopes.length} scope(s); highest sensitivity: ${worst}. This describes requested capability, not actual data use.`,
    scopes: entries.map((entry) => ({
      id: entry.id,
      service: entry.service,
      sensitivity: entry.sensitivity,
      known: entry.known
    }))
  });

  // Sync only a minimal assessment summary. Never sync state, nonce, codes,
  // tokens, code challenges, or the raw authorization URL.
  void syncToAccount({
    type: "oauth_authorization_observed",
    eventId: `evt_${eventKey}`,
    eventKey,
    timestamp: Date.now(),
    provider: "Google",
    clientId: parsed.searchParams.get("client_id") || "(not provided)",
    redirectHost,
    destinationExternal,
    responseType: parsed.searchParams.get("response_type") || null,
    mode: state.mode,
    paused: false,
    userDecision: null,
    detectionExplanation: "Recognized HTTPS accounts.google.com authorization endpoint with an OAuth client_id and known Google authorization path.",
    scopes: entries.map(({ id, service, sensitivity, known }) => ({
      id, service, sensitivity, known
    }))
  });
}

ext.tabs?.onUpdated?.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.url) {
    tabUrls.set(tabId, changeInfo.url);
    tabRequests.set(tabId, []);
    updateBadge(tabId, "ALLOW");
    handleOAuthNavigation(tabId, changeInfo.url);
  } else if (tab?.url && !tabUrls.has(tabId)) {
    tabUrls.set(tabId, tab.url);
    handleOAuthNavigation(tabId, tab.url);
  }
});

function updateBadge(tabId, decision) {
  if (!ext.action || tabId < 0) return;
  if (decision === "BLOCK") {
    ext.action.setBadgeText({ tabId, text: "BLK" });
    ext.action.setBadgeBackgroundColor({ tabId, color: "#b91c1c" });
  } else if (decision === "WARN") {
    ext.action.setBadgeText({ tabId, text: "!" });
    ext.action.setBadgeBackgroundColor({ tabId, color: "#b45309" });
  } else {
    ext.action.setBadgeText({ tabId, text: "" });
  }
}

function extractBodyFieldNames(requestBody) {
  const keys = new Set();
  if (!requestBody) return [];
  if (requestBody.formData && typeof requestBody.formData === "object") {
    for (const k of Object.keys(requestBody.formData)) keys.add(k);
  }
  if (Array.isArray(requestBody.raw)) {
    for (const part of requestBody.raw) {
      if (!part?.bytes) continue;
      try {
        const text = new TextDecoder("utf-8").decode(part.bytes);
        const parsed = JSON.parse(text);
        if (parsed && typeof parsed === "object") {
          for (const k of Object.keys(parsed)) keys.add(k);
        }
      } catch {
        // Ignore binary / non-JSON bodies; never store raw bytes
      }
    }
  }
  return [...keys];
}

async function persistCanaryEvidence(event) {
  const persist = async () => {
    const stored = await ext.storage.local.get("canaryEvidence");
    const next = TwinTraceCanary.mergeEvidence(stored.canaryEvidence, event);
    await ext.storage.local.set({ canaryEvidence: next });
  };
  const write = canaryEvidenceWrite.then(persist, persist);
  canaryEvidenceWrite = write.catch((error) => {
    console.warn("TwinTrace canary evidence could not be saved:", error?.message || error);
  });
  await write;
}

async function recordCanaryRequest(details, pageUrl) {
  if (!TwinTraceCanary.isAllowedRequest(details, pageUrl)) return;

  const requestUrl = new URL(details.url);
  const requestBody = TwinTraceCanary.extractBody(details.requestBody);
  const values = requestBody.values.map((value) => ({ value, source: requestBody.source }));
  const bodyCompletelyObservable = requestBody.observable && requestBody.complete !== false;
  const result = await TwinTraceCanary.inspectValues(values, bodyCompletelyObservable);
  const source = new URL(pageUrl);
  const eventId = requestUrl.searchParams.get("demo_event_id");
  const observedAt = Number.isFinite(details.timeStamp) && details.timeStamp > 0
    ? details.timeStamp
    : Date.now();
  const evidence = {
    eventId: eventId && /^[A-Za-z0-9-]{1,80}$/.test(eventId) ? eventId : details.requestId,
    requestId: details.requestId,
    timestamp: new Date(observedAt).toISOString(),
    destinationHostname: requestUrl.hostname,
    destinationPath: requestUrl.pathname,
    requestMethod: details.method,
    sourcePage: `${source.hostname}${source.pathname}`,
    tabId: details.tabId,
    status: result.status,
    method: result.method,
    markerId: "TWINTRACE_CANARY_DEMO_2026",
    evidenceSource: result.evidenceSource || requestBody.source || "webRequest.onBeforeRequest.requestBody",
    matchingValue: result.matchingValue,
    verified: result.verified,
    inconclusiveReason: bodyCompletelyObservable ? null : requestBody.reason,
    detectionExplanation: result.status === "DETECTED"
      ? `The ${result.method} representation of the fixed synthetic marker exactly matched observed request-body data.`
      : result.status === "NOT DETECTED"
        ? "The bounded request body was observable, but none of the three known canary representations matched exactly."
        : "Chrome did not provide fully inspectable request-body data; no safety conclusion is possible."
  };
  await persistCanaryEvidence(evidence);
}

function safeReportUrl(rawUrl) {
  try {
    const url = new URL(rawUrl);
    if (!["http:", "https:"].includes(url.protocol)) return null;
    return { host: url.hostname.toLowerCase(), origin: url.origin, https: url.protocol === "https:" };
  } catch {
    return null;
  }
}

function safeHostname(value) {
  if (typeof value !== "string" || value.length > 253) return null;
  try {
    const url = new URL(`https://${value}`);
    return url.hostname.toLowerCase() === value.toLowerCase() ? url.hostname.toLowerCase() : null;
  } catch {
    return null;
  }
}

async function persistAuthReport({ tabId, page, kind, trusted, hasEmail, hasPassword, actionHost, actionHttps, flow, evidence }) {
  return enqueueAuthReportWrite(async () => {
    const stored = await ext.storage.local.get("authReports");
    const now = Date.now();
    const context = {
      reportId: `auth_${crypto.randomUUID()}`,
      tabId,
      host: page.host,
      pageOrigin: page.origin,
      https: page.https,
      kind,
      trusted,
      hasEmail: Boolean(hasEmail),
      hasPassword: Boolean(hasPassword),
      actionHost: safeHostname(actionHost) || null,
      actionHttps: flow ? null : actionHttps === true,
      flowEventId: flow?.eventId || null,
      clientId: flow?.clientId || null,
      redirectHost: flow?.redirectHost || null,
      scopes: (flow?.scopes || []).map(({ id, service, sensitivity, known }) => ({ id, service, sensitivity, known })),
      monitorReady: false,
      createdAt: now,
      updatedAt: now
    };
    const reports = TwinTraceAuthReport.mergeReport(stored.authReports, context, evidence);
    await ext.storage.local.set({ authReports: reports });
    return reports[0];
  });
}

async function addAuthEvidence(tabId, host, evidence) {
  return enqueueAuthReportWrite(async () => {
    const stored = await ext.storage.local.get("authReports");
    const reports = Array.isArray(stored.authReports) ? stored.authReports : [];
    const prior = reports.find((report) =>
      report.tabId === tabId && report.host === host && Date.now() - report.updatedAt < OAUTH_FOLLOWUP_TTL_MS
    );
    if (!prior) return null;
    const next = TwinTraceAuthReport.mergeReport(reports, {
      ...prior,
      monitorReady: prior.monitorReady || evidence.type === "monitor_enabled",
      updatedAt: Date.now()
    }, evidence);
    await ext.storage.local.set({ authReports: next });
    return next[0];
  });
}

function sanitizePageActivity(raw) {
  const types = new Set([
    "ready",
    "monitor_enabled",
    "network",
    "form_submit_attempt",
    "credential_field_interaction",
    "storage_activity"
  ]);
  if (!raw || !types.has(raw.type)) return null;
  const categories = ["Authentication", "Personal ID", "Financial", "Highly Sensitive"]
    .filter((category) => Array.isArray(raw.details?.categories) && raw.details.categories.includes(category));
  const reportedFieldKinds = Array.isArray(raw.details?.fieldKinds)
    ? raw.details.fieldKinds
    : typeof raw.details?.fieldKind === "string"
      ? [raw.details.fieldKind]
      : [];
  const fieldKinds = ["email", "password", "username"]
    .filter((kind) => reportedFieldKinds.includes(kind));
  const operation = ["setItem", "removeItem", "clear"].includes(raw.details?.operation)
    ? raw.details.operation
    : null;
  const area = ["localStorage", "sessionStorage", "unknown"].includes(raw.details?.area)
    ? raw.details.area
    : null;
  const event = {
    eventId: typeof raw.eventId === "string" && /^[A-Za-z0-9-]{1,80}$/.test(raw.eventId)
      ? raw.eventId
      : `page_${crypto.randomUUID()}`,
    type: raw.type,
    source: raw.type === "monitor_enabled" ||
      (raw.type === "form_submit_attempt" && raw.source === "extension_isolated_content_script")
      ? "extension_isolated_content_script"
      : "page_main_world_hook_unverified",
    timestamp: Date.now()
  };
  if (raw.type === "network") {
    const destinationHost = safeHostname(raw.details?.destinationHost);
    if (!destinationHost) return null;
    event.kind = ["fetch", "xhr", "sendBeacon"].includes(raw.details?.kind) ? raw.details.kind : "network";
    event.method = ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"].includes(raw.details?.method)
      ? raw.details.method
      : "OTHER";
    event.destinationHost = destinationHost;
    event.categories = categories;
  } else if (raw.type === "form_submit_attempt") {
    event.destinationHost = safeHostname(raw.details?.destinationHost);
    event.destinationHttps = raw.details?.destinationHttps === true;
    event.method = ["GET", "POST"].includes(raw.details?.method) ? raw.details.method : "OTHER";
    event.fieldKinds = fieldKinds;
  } else if (raw.type === "credential_field_interaction") {
    event.fieldKinds = fieldKinds;
  } else if (raw.type === "storage_activity") {
    event.area = area;
    event.operation = operation;
    event.keyClass = ["sensitive-key-name", "other-key-name", "all-keys"].includes(raw.details?.keyClass)
      ? raw.details.keyClass
      : "unknown";
  }
  return event;
}

async function getOAuthFollowup(tabId, page) {
  const stored = await ext.storage.local.get("oauthFollowups");
  const flows = (Array.isArray(stored.oauthFollowups) ? stored.oauthFollowups : [])
    .filter((flow) => Date.now() - flow.createdAt < OAUTH_FOLLOWUP_TTL_MS);
  if (flows.length !== (stored.oauthFollowups || []).length) {
    await ext.storage.local.set({ oauthFollowups: flows });
  }
  const flow = flows.find((item) =>
    item.tabId === tabId &&
    item.redirectHost === page.host &&
    item.userDecision !== "cancelled"
  );
  return flow || null;
}

async function updateOAuthFollowupDecision(eventId, decision) {
  if (!["continued_once", "cancelled"].includes(decision)) return;
  const stored = await ext.storage.local.get("oauthFollowups");
  const flows = Array.isArray(stored.oauthFollowups) ? stored.oauthFollowups : [];
  const updated = flows.map((flow) => flow.eventId === eventId ? { ...flow, userDecision: decision } : flow);
  await ext.storage.local.set({ oauthFollowups: updated });
}

async function registerLoginPage(sender, message) {
  const page = safeReportUrl(sender?.tab?.url);
  if (!page || sender.tab.id < 0 || (!message.hasEmail && !message.hasPassword)) return null;
  const state = await getState();
  const trusted = TwinTraceClassifier.domainMatches(page.host, state.rules.trustedDomains);
  if (trusted) return null;
  const priorState = await ext.storage.local.get("authReports");
  const priorReports = Array.isArray(priorState.authReports) ? priorState.authReports : [];
  const wasAlreadyRecorded = priorReports.some((item) =>
    item.tabId === sender.tab.id && item.kind === "unknown_login" && item.host === page.host
  );
  const report = await persistAuthReport({
    tabId: sender.tab.id,
    page,
    kind: "unknown_login",
    trusted,
    hasEmail: message.hasEmail,
    hasPassword: message.hasPassword,
    actionHost: message.actionHost,
    actionHttps: message.actionHttps,
    evidence: {
      eventId: `login-form-${sender.tab.id}-${page.host}`,
      type: "login_form_detected",
      source: "isolated_content_script",
      timestamp: Date.now(),
      fieldKinds: [
        ...(message.hasEmail ? ["email"] : []),
        ...(message.hasPassword ? ["password"] : [])
      ]
    }
  });
  if (!wasAlreadyRecorded) {
    await appendHistory({
      source: "browser_extension_login_report",
      decision: "WARN",
      pageUrl: page.origin,
      destination: report.actionHost || page.host,
      service: "Untrusted login form",
      observedParams: [
        ...(message.hasEmail ? ["email field present"] : []),
        ...(message.hasPassword ? ["password field present"] : [])
      ],
      reason: "Login form detected on a domain outside the user's Trusted list. Field values were not inspected."
    });
  }
  return report;
}

async function registerOAuthReturn(sender, page, flow) {
  if (!page || !flow || sender?.tab?.id < 0) return null;
  const state = await getState();
  const trusted = TwinTraceClassifier.domainMatches(page.host, state.rules.trustedDomains);
  if (trusted) return null;
  return persistAuthReport({
    tabId: sender.tab.id,
    page,
    kind: "oauth_return",
    trusted,
    flow,
    evidence: {
      eventId: `oauth-return-${flow.eventId}`,
      type: "oauth_redirect_observed",
      source: "browser_tab_navigation",
      timestamp: Date.now()
    }
  });
}

async function recordObservedAuthRequest(details, paramNames) {
  const categories = [...new Set(paramNames
    .map((name) => TwinTraceClassifier.classifyParamName(name))
    .filter(Boolean)
    .map((hit) => hit.categoryName))];
  if (!categories.length) return;
  const target = safeReportUrl(details.url);
  if (!target) return;
  const stored = await ext.storage.local.get("authReports");
  const reports = Array.isArray(stored.authReports) ? stored.authReports : [];
  const report = reports.find((item) =>
    item.tabId === details.tabId && Date.now() - item.updatedAt < OAUTH_FOLLOWUP_TTL_MS
  );
  if (!report) return;
  const thirdParty = !TwinTraceClassifier.isSameSite(target.host, report.host);
  if (!thirdParty) return;
  await addAuthEvidence(details.tabId, report.host, {
    eventId: `web_${details.requestId}`,
    type: "web_request",
    source: "browser_webRequest",
    timestamp: Number.isFinite(details.timeStamp) ? details.timeStamp : Date.now(),
    destinationHost: target.host,
    method: details.method || "GET",
    thirdParty: true,
    categories
  });
}

async function persistOAuthFollowup(flow) {
  if (!flow.redirectHost || flow.redirectHost.startsWith("(")) return;
  const stored = await ext.storage.local.get("oauthFollowups");
  const existing = Array.isArray(stored.oauthFollowups) ? stored.oauthFollowups : [];
  const retained = existing.filter((item) =>
    item.eventId !== flow.eventId && Date.now() - item.createdAt < OAUTH_FOLLOWUP_TTL_MS
  );
  await ext.storage.local.set({ oauthFollowups: [flow, ...retained].slice(0, MAX_OAUTH_FOLLOWUPS) });
}

ext.runtime.onInstalled.addListener(async () => {
  const state = await getState();
  await ext.storage.local.set({ mode: state.mode, rules: state.rules, history: state.history });
  await applyDnrRules(state.mode, state.rules);
});

ext.runtime.onStartup?.addListener(async () => {
  const state = await getState();
  await applyDnrRules(state.mode, state.rules);
});

ext.tabs?.onRemoved?.addListener((tabId) => {
  tabUrls.delete(tabId);
  tabRequests.delete(tabId);
});

// Observe request metadata; canary values are inspected only by the local-route guard below.
if (ext.webRequest?.onBeforeRequest) {
  ext.webRequest.onBeforeRequest.addListener(
    (details) => {
      if (!details.url || !/^https?:/i.test(details.url)) return;
      if (details.tabId < 0) return;

      const pageUrl = details.initiator || details.originUrl || tabUrls.get(details.tabId) || details.url;
      const demoPageUrl = tabUrls.get(details.tabId) || pageUrl;
      void recordCanaryRequest(details, demoPageUrl).catch((error) => {
        console.warn("TwinTrace could not inspect the controlled canary request:", error?.message || error);
      });
      let queryParams = [];
      try {
        queryParams = [...new URL(details.url).searchParams.keys()];
      } catch {
        queryParams = [];
      }
      const bodyKeys = extractBodyFieldNames(details.requestBody);
      const paramNames = [...new Set([...queryParams, ...bodyKeys])];
      void recordObservedAuthRequest(details, paramNames).catch((error) => {
        console.warn("TwinTrace could not add browser-observed activity to the login report:", error?.message || error);
      });

      getState().then(async (state) => {
        const result = TwinTraceClassifier.evaluateAction({
          pageUrl,
          targetUrl: details.url,
          paramNames,
          mode: state.mode,
          rules: state.rules
        });

        const obs = {
          url: details.url.split("?")[0],
          destination: result.destHost,
          service: result.dest.service,
          thirdParty: result.dest.thirdParty,
          method: details.method || "GET",
          type: details.type || "other",
          observedParams: paramNames,
          decision: result.decision,
          reason: result.reason,
          ts: Date.now()
        };

        const list = tabRequests.get(details.tabId) || [];
        list.unshift(obs);
        tabRequests.set(details.tabId, list.slice(0, MAX_TAB_REQS));

        if (result.decision === "BLOCK" || result.decision === "WARN") {
          updateBadge(details.tabId, result.decision);
          await appendHistory({
            source: "browser_extension_webrequest",
            decision: result.decision,
            pageUrl: pageUrl.split("?")[0],
            destination: result.destHost,
            service: result.dest.service,
            observedParams: paramNames,
            reason: result.reason
          });
        }
      });
    },
    { urls: ["http://*/*", "https://*/*"] },
    ["requestBody"]
  );
}

ext.runtime.onMessage.addListener((message, sender, sendResponse) => {
  (async () => {
    if (message?.type === "GET_STATE") {
      const state = await getState();
      sendResponse({ ok: true, ...state });
      return;
    }

    if (message?.type === "SET_MODE") {
      const nextMode = ["monitoring", "warning", "protection"].includes(message.mode) ? message.mode : "warning";
      const state = await getState();
      await ext.storage.local.set({ mode: nextMode });
      await applyDnrRules(nextMode, state.rules);
      sendResponse({ ok: true, mode: nextMode });
      return;
    }

    if (message?.type === "SET_RULES") {
      const state = await getState();
      const nextRules = { ...TwinTraceClassifier.DEFAULT_RULES, ...(message.rules || {}) };
      await ext.storage.local.set({ rules: nextRules });
      await applyDnrRules(state.mode, nextRules);
      sendResponse({ ok: true, rules: nextRules });
      return;
    }

    if (message?.type === "GET_TAB_REPORT") {
      const tabId = message.tabId;
      const stored = await ext.storage.local.get(["canaryEvidence", "authReports"]);
      const evidence = Array.isArray(stored.canaryEvidence) ? stored.canaryEvidence : [];
      const reports = Array.isArray(stored.authReports) ? stored.authReports : [];
      sendResponse({
        ok: true,
        observations: tabRequests.get(tabId) || [],
        canaryEvidence: evidence.filter((event) => event.tabId === tabId),
        authReports: reports.filter((report) => report.tabId === tabId)
      });
      return;
    }

    if (message?.type === "REGISTER_LOGIN_PAGE") {
      const report = await registerLoginPage(sender, message);
      sendResponse({ ok: true, report: report || null });
      return;
    }

    if (message?.type === "GET_LOGIN_MONITOR_CONTEXT") {
      const page = safeReportUrl(sender?.tab?.url);
      if (!page || sender.tab.id < 0) {
        sendResponse({ ok: false, error: "Login monitoring context requires a normal web tab." });
        return;
      }
      const flow = await getOAuthFollowup(sender.tab.id, page);
      const report = flow ? await registerOAuthReturn(sender, page, flow) : null;
      sendResponse({ ok: true, flow: report ? {
        eventId: report.flowEventId,
        clientId: report.clientId,
        redirectHost: report.redirectHost,
        scopes: report.scopes
      } : null, report: report || null });
      return;
    }

    if (message?.type === "RECORD_AUTH_ACTIVITY") {
      const page = safeReportUrl(sender?.tab?.url);
      const activity = sanitizePageActivity(message.activity);
      if (!page || sender.tab.id < 0 || !activity) {
        sendResponse({ ok: false, error: "Client-side activity was invalid or unavailable." });
        return;
      }
      const evidence = await addAuthEvidence(sender.tab.id, page.host, activity);
      sendResponse({ ok: true, report: evidence });
      return;
    }

    if (message?.type === "GET_CANARY_EVIDENCE") {
      const page = sender?.tab?.url;
      let allowedPage = false;
      try {
        const parsed = new URL(page);
        allowedPage = parsed.protocol === "http:" &&
          ["localhost", "127.0.0.1"].includes(parsed.hostname) &&
          parsed.pathname.startsWith("/extension-demo/");
      } catch {
        allowedPage = false;
      }
      if (!allowedPage || typeof message.eventId !== "string") {
        sendResponse({ ok: false, error: "Canary evidence is available only to the local demo page." });
        return;
      }
      const stored = await ext.storage.local.get("canaryEvidence");
      const evidenceList = Array.isArray(stored.canaryEvidence) ? stored.canaryEvidence : [];
      const evidence = evidenceList.find((event) =>
        event.tabId === sender.tab.id && event.eventId === message.eventId
      );
      sendResponse({ ok: true, evidence: evidence || null });
      return;
    }

    if (message?.type === "EVALUATE_FORM") {
      const state = await getState();
      const result = TwinTraceClassifier.evaluateAction({
        pageUrl: message.pageUrl || sender?.tab?.url || "",
        targetUrl: message.targetUrl || "",
        paramNames: message.paramNames || [],
        mode: state.mode,
        rules: state.rules
      });
      if (result.decision === "BLOCK" || result.decision === "WARN") {
        if (sender?.tab?.id >= 0) updateBadge(sender.tab.id, result.decision);
        await appendHistory({
          source: "browser_extension_form_guard",
          decision: result.decision,
          pageUrl: (message.pageUrl || "").split("?")[0],
          destination: result.destHost,
          service: result.dest.service,
          observedParams: message.paramNames || [],
          reason: result.reason
        });
      }
      sendResponse({ ok: true, mode: state.mode, ...result });
      return;
    }

    if (message?.type === "RECORD_EVENT") {
      await appendHistory(message.event || {});
      sendResponse({ ok: true });
      return;
    }

    if (message?.type === "OAUTH_AUTHORIZATION_DECISION") {
      const event = message.event || {};
      await appendHistory({
        eventId: event.eventId,
        eventKey: event.eventKey,
        status: event.userDecision === "cancelled" ? "cancelled" : "user_approved",
        paused: Boolean(event.paused),
        userDecision: event.userDecision,
        clientId: event.clientId,
        source: "browser_extension_oauth_gate",
        decision: event.userDecision === "cancelled" ? "BLOCK" : "ALLOW",
        pageUrl: "accounts.google.com (authorization request)",
        destination: event.redirectHost,
        service: "Google OAuth",
        observedParams: ["scope"],
        reason: event.detectionExplanation,
        scopes: event.scopes
      });
      await updateOAuthFollowupDecision(event.eventId, event.userDecision);
      const sync = await syncToAccount({
        type: "oauth_authorization_decision",
        eventId: event.eventId,
        eventKey: event.eventKey,
        timestamp: event.timestamp || Date.now(),
        provider: "Google",
        clientId: event.clientId,
        redirectHost: event.redirectHost,
        destinationExternal: Boolean(event.destinationExternal),
        responseType: event.responseType,
        mode: event.mode,
        paused: Boolean(event.paused),
        userDecision: event.userDecision,
        detectionExplanation: event.detectionExplanation,
        scopes: event.scopes
      });
      sendResponse({ ok: true, sync });
      return;
    }

    if (message?.type === "CLEAR_HISTORY") {
      await ext.storage.local.set({ history: [], canaryEvidence: [], authReports: [], oauthFollowups: [] });
      sendResponse({ ok: true });
      return;
    }

    sendResponse({ ok: false, error: "Unknown message type" });
  })().catch((err) => {
    sendResponse({ ok: false, error: err?.message || String(err) });
  });
  return true; // keep channel open for async response
});
