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
    if (url.hostname !== "accounts.google.com") return null;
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
    if (!serverUrl || !apiKey) return { synced: false };
    const res = await fetch(`${serverUrl}/api/extension/events`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-TwinTrace-Key": apiKey },
      body: JSON.stringify(payload)
    });
    return { synced: res.ok, status: res.status };
  } catch {
    return { synced: false };
  }
}

let lastOAuthDetectionAt = 0;

async function handleOAuthNavigation(tabId, rawUrl) {
  const parsed = detectOAuthAuthorization(rawUrl);
  if (!parsed || typeof TWINTRACE_SCOPES === "undefined") return;

  // Debounce repeated navigation events for the same page.
  if (Date.now() - lastOAuthDetectionAt < 1500) return;
  lastOAuthDetectionAt = Date.now();

  const scopes = TWINTRACE_SCOPES.splitScopes(parsed.searchParams.get("scope") || "");
  const entries = scopes.map((s) => TWINTRACE_SCOPES.classifyScope(s));
  const worst = scopeRiskLevel(entries);
  const sanitizedUrl = sanitizeOAuthUrl(new URL(parsed.toString()));
  const sensitiveCallback = [...parsed.searchParams.keys()].some((k) => SENSITIVE_URL_PARAMS.has(k.toLowerCase()));

  const badgeFor = { critical: "BLOCK", high: "WARN", medium: "WARN" };
  if (badgeFor[worst]) updateBadge(tabId, badgeFor[worst]);

  await appendHistory({
    source: "browser_extension_oauth",
    decision: sensitiveCallback ? "WARN" : worst === "high" || worst === "critical" ? "WARN" : "ALLOW",
    pageUrl: "accounts.google.com (authorization request)",
    destination: parsed.searchParams.get("redirect_uri")?.split("/")[2] || "(unspecified)",
    service: "Google OAuth",
    observedParams: ["scope"],
    reason: sensitiveCallback
      ? "Callback URL with authorization secrets was opened - values were never stored."
      : `Authorization request detected: ${scopes.length} scope(s), highest sensitivity: ${worst}`,
    scopes: entries.map((e) => ({ id: e.id, service: e.service, sensitivity: e.sensitivity, known: e.known }))
  });

  // Premium account sync - never sends the raw URL, only the sanitized one.
  syncToAccount({ type: "oauth_detected", url: sanitizedUrl });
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
