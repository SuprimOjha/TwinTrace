/* TwinTrace MV3 Background Service Worker
 * - Observes outgoing HTTP(S) request metadata per tab via webRequest (non-blocking)
 * - Never stores raw passwords, tokens, or card values (only parameter/key names)
 * - Dynamically toggles declarativeNetRequest static & custom domain rules based on mode
 * - Detects Google OAuth authorization requests and classifies scopes locally
 * - Syncs OAuth detections to the user's TwinTrace account when configured (Premium)
 * - Records warning & block events in chrome.storage.local
 */
importScripts("catalogue.js");
importScripts("classifier.js");

const ext = typeof browser !== "undefined" ? browser : chrome;
const MAX_HISTORY = 200;
const MAX_TAB_REQS = 80;
const DYNAMIC_RULE_BASE_ID = 5000;

const tabRequests = new Map(); // tabId -> Array<observation>
const tabUrls = new Map(); // tabId -> last known page URL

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

// Observe outgoing requests in real time (names only — never raw secrets!)
if (ext.webRequest?.onBeforeRequest) {
  ext.webRequest.onBeforeRequest.addListener(
    (details) => {
      if (!details.url || !/^https?:/i.test(details.url)) return;
      if (details.tabId < 0) return;

      const pageUrl = details.initiator || details.originUrl || tabUrls.get(details.tabId) || details.url;
      let queryParams = [];
      try {
        queryParams = [...new URL(details.url).searchParams.keys()];
      } catch {
        queryParams = [];
      }
      const bodyKeys = extractBodyFieldNames(details.requestBody);
      const paramNames = [...new Set([...queryParams, ...bodyKeys])];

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
      sendResponse({ ok: true, observations: tabRequests.get(tabId) || [] });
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
      await ext.storage.local.set({ history: [] });
      sendResponse({ ok: true });
      return;
    }

    sendResponse({ ok: false, error: "Unknown message type" });
  })().catch((err) => {
    sendResponse({ ok: false, error: err?.message || String(err) });
  });
  return true; // keep channel open for async response
});
