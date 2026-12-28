const api = typeof browser !== "undefined" ? browser : typeof chrome !== "undefined" ? chrome : null;

let RULES = {
  standardScopes: {
    openid: "Verify your identity",
    email: "View your email address",
    profile: "View your basic profile info"
  },
  reviewScopes: {
    offline_access: "Keep access when you are offline",
    "https://www.googleapis.com/auth/drive.readonly": "View all your Google Drive files",
    "https://www.googleapis.com/auth/gmail.readonly": "Read your Gmail messages"
  },
  knownTrackers: {},
  knownAuthPatterns: []
};

const OAUTH_EXAMPLE_URL =
  "https://accounts.google.com/o/oauth2/v2/auth?client_id=example-app.apps.googleusercontent.com&redirect_uri=https%3A%2F%2Fapp.example.test%2Foauth%2Fcallback&response_type=code&scope=openid%20email%20profile%20https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fdrive.readonly";

const SIGNIN_EXAMPLE_URL =
  "https://help.guard.io/auth/v3/signin?brand_id=360001521091&locale=en-us&return_to=https%3A%2F%2Fhelp.guard.io%2Fhc%2Fen-us%2Farticles%2F29539004043156&role=end_user";

const urlInput = document.getElementById("url-input");
const resultBox = document.getElementById("result");
const modePill = document.getElementById("mode-pill");
const liveList = document.getElementById("live-list");
const historyList = document.getElementById("history-list");

let currentHistory = [];

async function loadRules() {
  try {
    const res = await fetch("rules.json");
    if (res.ok) RULES = await res.json();
  } catch {
    /* keep built-in fallback rules */
  }
}

function escapeHtml(str) {
  return String(str).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function sendMsg(msg) {
  return new Promise((resolve) => {
    if (!api?.runtime?.sendMessage) {
      resolve(null);
      return;
    }
    api.runtime.sendMessage(msg, (res) => resolve(res || null));
  });
}

function updateModeUI(mode) {
  const label = mode === "protection" ? "Protect" : mode === "monitoring" ? "Monitor" : "Warning";
  modePill.textContent = label;
  modePill.className = `pill ${mode === "protection" ? "pill-protect" : mode === "monitoring" ? "pill-monitor" : ""}`;
  document.querySelectorAll(".mode-btn").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.mode === mode);
  });
  const firewallState = document.getElementById("oauth-firewall-state");
  if (firewallState) {
    firewallState.textContent = mode === "protection"
      ? "Active: high-risk and unknown Google OAuth permissions are paused for review."
      : mode === "warning"
        ? "Warning mode: risky permissions are identified, but consent is not paused."
        : "Monitor mode: detections are recorded without pausing consent.";
  }
}

async function hydrateExtensionState() {
  const state = await sendMsg({ type: "GET_STATE" });
  if (!state?.ok) return;
  updateModeUI(state.mode);
  const rules = state.rules || {};
  document.getElementById("blocked-domains").value = (rules.blockedDomains || []).join(", ");
  document.getElementById("trusted-domains").value = (rules.trustedDomains || []).join(", ");
  document.getElementById("rule-secrets").checked = rules.blockThirdPartySecrets !== false;
  document.getElementById("rule-pii").checked = rules.warnOnThirdPartyPii !== false;
  document.getElementById("rule-http").checked = rules.warnOnInsecurePassword !== false;
  document.getElementById("rule-oauth-sensitive").checked = rules.blockHighRiskOAuth !== false;
  currentHistory = state.history || [];
  renderHistory(currentHistory);
}

function renderHistory(items) {
  if (!items.length) {
    historyList.innerHTML = `<div class="muted">No warnings or blocks recorded yet.</div>`;
    return;
  }
  historyList.innerHTML = items
    .slice(0, 25)
    .map(
      (ev) => `
    <div class="scope-row">
      <div>
        <div style="font-weight:600">${escapeHtml(ev.destination || "unknown")} <span class="badge ${ev.decision === "BLOCK" ? "badge-block" : "badge-warn"}">${escapeHtml(ev.decision || "WARN")}</span></div>
        <div style="color:#555;font-size:11px">${escapeHtml(ev.reason || "")}</div>
        <div style="color:#756d69;font-size:10px">${escapeHtml(ev.source || "")} · ${new Date(ev.ts || Date.now()).toLocaleTimeString()}</div>
      </div>
    </div>`
    )
    .join("");
}

function renderLiveTab(observations, canaryEvidence = [], authReports = []) {
  if (!observations?.length && !canaryEvidence?.length && !authReports?.length) {
    liveList.innerHTML = `<div class="muted">No requests observed for this tab yet. Reload the page or interact with its sign-in flow, then reopen Live Tab.</div>`;
    return;
  }
  const requests = observations || [];
  const evidenceItems = canaryEvidence || [];
  const reports = authReports || [];
  const thirdPartyCount = requests.filter((o) => o.thirdParty).length;
  const firstPartyCount = requests.length - thirdPartyCount;
  const summary = `
    <div class="live-summary">
      <div><strong>${requests.length}</strong><span>Requests</span></div>
      <div><strong>${thirdPartyCount}</strong><span>Cross-site</span></div>
      <div><strong>${firstPartyCount}</strong><span>First-party</span></div>
    </div>
    <p class="live-disclaimer">General request values are not stored. Only the three exact local demo routes are inspected for the fixed synthetic canary; no raw body is retained.</p>`;
  const rows = requests.slice(0, 40).map((o) => `
    <div class="scope-row">
      <div class="live-row-main">
        <div class="live-destination">${escapeHtml(o.destination || "unknown")}
          <span class="badge ${o.decision === "BLOCK" ? "badge-block" : o.decision === "WARN" ? "badge-warn" : "badge-ok"}">${escapeHtml(o.decision || "ALLOW")}</span>
          <span class="badge ${o.thirdParty ? "badge-warn" : "badge-ok"}">${o.thirdParty ? "Cross-site" : "First-party"}</span>
        </div>
        <div class="live-meta">${escapeHtml(o.method || "GET")} · ${escapeHtml(o.type || "request")} · ${escapeHtml(o.service || "Unknown service")}</div>
        <div class="live-meta">${o.observedParams?.length ? "Field / parameter names: " + escapeHtml(o.observedParams.join(", ")) : "No query or body field names observed"}</div>
        <div class="live-meta">${escapeHtml(o.url || "")}</div>
      </div>
    </div>`).join("");
  const evidence = evidenceItems.slice(0, 10).map((item) => `
    <div class="scope-row">
      <div class="live-row-main">
        <div class="live-destination">Canary ${escapeHtml(item.status || "INCONCLUSIVE")}
          <span class="badge ${item.status === "DETECTED" ? "badge-ok" : item.status === "NOT DETECTED" ? "badge-warn" : "badge-unknown"}">${escapeHtml(item.method || "No verified match")}</span>
        </div>
        <div class="live-meta">${escapeHtml(item.destinationHostname || "unknown")} · ${escapeHtml(item.requestMethod || "POST")} · ${escapeHtml(item.timestamp || "")}</div>
        <div class="live-meta">Evidence source: ${escapeHtml(item.evidenceSource || "webRequest requestBody")}; ${item.verified === true ? "verified exact match" : item.verified === false ? "inspected; no exact match" : "body visibility inconclusive"}</div>
        <div class="live-meta">${escapeHtml(item.matchingValue || item.inconclusiveReason || item.detectionExplanation || "")}</div>
      </div>
    </div>`).join("");
  const authCards = reports.slice(0, 10).map((report) => {
    const verdictClass = report.verdict === "UNSAFE" ? "badge-block" : "badge-unknown";
    const findings = (report.findings || []).map((finding) =>
      `<li>${escapeHtml(finding)}</li>`
    ).join("");
    const activities = (report.evidence || []).slice(0, 20).map((item) => {
      let description = item.type.replace(/_/g, " ");
      if (item.type === "network") {
        description = `${item.kind || "network"} ${item.method || ""} to ${item.destinationHost || "unknown host"}${item.categories?.length ? ` · ${item.categories.join(", ")} field names` : ""}`;
      } else if (item.type === "web_request") {
        description = `Browser-observed ${item.method || "request"} to ${item.destinationHost || "unknown host"} · ${item.categories?.join(", ") || "sensitive"} field names`;
      } else if (item.type === "storage_activity") {
        description = `${item.area || "storage"} ${item.operation || "change"} · ${item.keyClass || "key"} (value not inspected)`;
      } else if (item.type === "form_submit_attempt") {
        description = `Form submit attempt to ${item.destinationHost || "unknown host"} · ${item.fieldKinds?.join(", ") || "no credential fields identified"}`;
      } else if (item.type === "credential_field_interaction") {
        description = `Interaction with ${item.fieldKinds?.join(", ") || "credential"} field (value not inspected)`;
      } else if (item.type === "oauth_redirect_observed") {
        description = `Redirect after Google authorization was observed; approval is not inferred`;
      }
      const source = item.source === "browser_webRequest"
        ? "MV3 browser request observation"
        : item.source === "page_main_world_hook_unverified"
          ? "Page API hook (best effort; page-controlled)"
          : item.source === "browser_tab_navigation"
            ? "Browser tab navigation"
            : "Extension content script";
      return `<li><strong>${escapeHtml(description)}</strong><small>${escapeHtml(source)} · ${new Date(item.timestamp || report.updatedAt).toLocaleTimeString()}</small></li>`;
    }).join("");
    const scopes = (report.scopes || []).map((scope) =>
      `${scope.sensitivity || "unknown"}: ${scope.service || scope.id}`
    ).join("; ");
    return `
      <div class="auth-report">
        <div class="auth-report-title">${escapeHtml(report.kind === "oauth_return" ? "After Google sign-in" : "Untrusted login form")}
          <span class="badge ${verdictClass}">${escapeHtml(report.verdict || "INCONCLUSIVE")}</span>
        </div>
        <div class="live-meta">Site: ${escapeHtml(report.host || "unknown")} · ${report.https ? "HTTPS" : "HTTP"} · ${report.monitorReady ? "best-effort client monitor enabled" : "monitor status unavailable"}</div>
        ${report.clientId ? `<div class="live-meta">Google OAuth client: ${escapeHtml(report.clientId)} · redirect: ${escapeHtml(report.redirectHost || "unknown")}</div>` : ""}
        ${scopes ? `<div class="live-meta">Requested capabilities: ${escapeHtml(scopes)}</div>` : ""}
        <ul class="auth-findings">${findings}</ul>
        ${activities ? `<ul class="auth-activity">${activities}</ul>` : `<div class="live-meta">No client-side activity events recorded yet.</div>`}
        <p class="auth-report-limit">This is a risk recommendation from browser-visible evidence—not proof that a site is malicious or safe. Credentials and field values are never collected.</p>
      </div>`;
  }).join("");
  liveList.innerHTML = summary +
    (reports.length ? `<h3 class="live-evidence-heading">Login Safety Report</h3>${authCards}` : "") +
    (evidenceItems.length ? `<h3 class="live-evidence-heading">Local canary evidence</h3>${evidence}` : "") +
    (rows || `<div class="muted">No request metadata is currently available for this tab.</div>`);
}

function classifyScope(scope) {
  // Prefer the generated TwinTrace catalogue (62 Google scopes with
  // sensitivity levels); fall back to the minimal rules.json list.
  if (typeof TWINTRACE_SCOPES !== "undefined") {
    const entry = TWINTRACE_SCOPES.classifyScope(scope);
    const cls =
      entry.sensitivity === "high" || entry.sensitivity === "critical"
        ? "badge-block"
        : entry.sensitivity === "medium"
          ? "badge-warn"
          : entry.sensitivity === "unknown"
            ? "badge-unknown"
            : "badge-ok";
    const label = entry.known
      ? entry.service
      : "Unknown";
    const text = entry.known
      ? `${entry.summary}`
      : "Unrecognized scope - TwinTrace does not guess what it permits";
    return { scope, text, cls, label };
  }
  if (Object.prototype.hasOwnProperty.call(RULES.standardScopes, scope)) {
    return { scope, text: RULES.standardScopes[scope], cls: "badge-ok", label: "Standard" };
  }
  if (Object.prototype.hasOwnProperty.call(RULES.reviewScopes, scope)) {
    return { scope, text: RULES.reviewScopes[scope], cls: "badge-warn", label: "Review needed" };
  }
  return { scope, text: "Unknown", cls: "badge-unknown", label: "Unknown" };
}

function detectPlatform(fullUrl) {
  let parsed;
  try {
    parsed = new URL(fullUrl);
  } catch {
    return null;
  }
  const host = parsed.hostname.toLowerCase();
  const path = parsed.pathname.toLowerCase();
  const match = (RULES.knownAuthPatterns || []).find((pattern) => {
    const token = String(pattern.match || "").toLowerCase();
    if (!token) return false;
    if (token.includes("/")) {
      const [patternHost, ...patternPath] = token.split("/");
      const pathPart = patternPath.join("/");
      if (patternHost) {
        const hostMatches = host === patternHost || host.endsWith("." + patternHost);
        return hostMatches && path.includes("/" + pathPart);
      }
      return path.includes(token);
    }
    return host === token || host.endsWith("." + token);
  });
  return match ? match.label : null;
}

function findReturnUrl(parsed) {
  const keys = ["redirect_uri", "return_to", "next", "continue", "callback", "redirect", "goto"];
  for (const key of keys) {
    const val = parsed.searchParams.get(key);
    if (val) return { key, value: val };
  }
  return null;
}

function sameSiteOrHost(baseHost, targetUrl) {
  try {
    const base = new URL(`https://${baseHost}`);
    const target = new URL(targetUrl, base);
    if (target.protocol !== "https:" && target.protocol !== "http:") return false;
    // Be conservative: only the same host or a subdomain of the current host
    // is treated as first-party. Parent domains and protocol-relative externals
    // are not silently trusted.
    return target.hostname === base.hostname || target.hostname.endsWith("." + base.hostname);
  } catch {
    return false;
  }
}

function render(rawUrl, pageAudit = null) {
  const trimmed = (rawUrl || "").trim();
  if (!trimmed) {
    resultBox.classList.add("hidden");
    return;
  }

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    resultBox.classList.remove("hidden");
    resultBox.innerHTML = `<p style="margin:0;color:#9c1f1c">Enter a valid http:// or https:// URL.</p>`;
    return;
  }

  const isHttps = parsed.protocol === "https:";
  const platform = detectPlatform(trimmed);
  const isGoogleOAuth = parsed.protocol === "https:" &&
    parsed.hostname === "accounts.google.com" &&
    ["/o/oauth2/auth", "/o/oauth2/v2/auth", "/signin/oauth"].includes(parsed.pathname);
  const scopes = isGoogleOAuth
    ? [...new Set((parsed.searchParams.getAll("scope").join(" ") || "").trim().split(/\s+/).filter(Boolean))].map(classifyScope)
    : [];
  const returnInfo = findReturnUrl(parsed);
  const returnMatchesSite = returnInfo ? sameSiteOrHost(parsed.hostname, returnInfo.value) : true;

  let html = `
    <div class="meta">
      <strong>Sign-in / Page Host</strong>
      <span>${escapeHtml(parsed.hostname)}${escapeHtml(parsed.pathname)}</span>
      <span class="badge ${isHttps ? "badge-ok" : "badge-warn"}" style="margin-left:6px">
        ${isHttps ? "HTTPS Secure" : "Not HTTPS"}
      </span>
      ${platform ? `<span class="badge badge-unknown" style="margin-left:4px">${escapeHtml(platform)}</span>` : ""}
    </div>
  `;

  if (returnInfo) {
    html += `
      <div class="meta">
        <strong>After sign-in, goes to (${escapeHtml(returnInfo.key)})</strong>
        <span>${escapeHtml(returnInfo.value)}</span>
        <div style="margin-top:4px">
          <span class="badge ${returnMatchesSite ? "badge-ok" : "badge-warn"}">
            ${isGoogleOAuth && returnInfo.key === "redirect_uri" ? "OAuth callback destination" : returnMatchesSite ? "Same website" : "External redirect — review"}
          </span>
        </div>
      </div>
    `;
  }

  if (scopes.length > 0) {
    html += `<div class="meta"><strong>Google OAuth Permissions</strong></div>`;
    html += scopes
      .map(
        (s) => `
      <div class="scope-row">
        <div>
          <div style="font-weight:600">${escapeHtml(s.text)}</div>
          <div style="color:#756d69;font-size:11px;word-break:break-all">${escapeHtml(s.scope)}</div>
        </div>
        <span class="badge ${s.cls}">${s.label}</span>
      </div>`
      )
      .join("");
  } else {
    html += `
      <div class="scope-row">
        <div>
          <div style="font-weight:600">${isGoogleOAuth ? "Google sign-in only" : "No Google OAuth scopes detected"}</div>
          <div style="color:#756d69;font-size:11px">${isGoogleOAuth
            ? "No Google data scopes were found in this authorization request."
            : "This URL does not prove which permissions the login provider uses. Some providers use a different authorization format."}</div>
        </div>
        <span class="badge ${isGoogleOAuth ? "badge-ok" : "badge-unknown"}">${isGoogleOAuth ? "Identity only" : "Provider not verified"}</span>
      </div>
    `;
  }

  if (pageAudit) {
    const trackerNames = pageAudit.thirdPartyScripts.map(
      (h) => (RULES.knownTrackers?.[h] ? `${RULES.knownTrackers[h]} (${h})` : h)
    );
    html += `
      <div class="meta" style="margin-top:10px;padding-top:8px;border-top:1px solid #eae5e1">
        <strong>Live Page Form Check</strong>
        <div>Email fields: ${pageAudit.emailInputs} · Password fields: ${pageAudit.passwordInputs}</div>
        <div>Form target: ${escapeHtml(pageAudit.formAction || "Same page")}</div>
        <div>Third-party scripts (${trackerNames.length}): ${
          trackerNames.length ? escapeHtml(trackerNames.join(", ")) : "None detected"
        }</div>
      </div>
    `;
  }

  resultBox.classList.remove("hidden");
  resultBox.innerHTML = html;
}

function inspectPageDom() {
  const emailInputs = document.querySelectorAll('input[type="email"], input[name*="email" i]').length;
  const passwordInputs = document.querySelectorAll('input[type="password"]').length;
  const form = document.querySelector("form");
  const formAction = form ? form.getAttribute("action") || window.location.hostname : null;
  const host = window.location.hostname;
  const thirdPartyScripts = [...document.querySelectorAll("script[src]")]
    .map((s) => {
      try {
        return new URL(s.src, window.location.href).hostname;
      } catch {
        return null;
      }
    })
    .filter((h) => h && h !== host);
  return { emailInputs, passwordInputs, formAction, thirdPartyScripts: [...new Set(thirdPartyScripts)] };
}

async function checkActiveTab() {
  if (!api?.tabs?.query) return;
  const tabs = await new Promise((resolve) => api.tabs.query({ active: true, currentWindow: true }, resolve));
  const tab = tabs?.[0];
  if (!tab) return;

  const live = await sendMsg({ type: "GET_TAB_REPORT", tabId: tab.id });
  if (live?.ok) renderLiveTab(live.observations, live.canaryEvidence, live.authReports);

  if (!tab.url || !/^https?:/i.test(tab.url)) return;
  urlInput.value = tab.url;

  let pageAudit = null;
  if (api.scripting?.executeScript && tab.id) {
    try {
      const results = await api.scripting.executeScript({
        target: { tabId: tab.id },
        func: inspectPageDom
      });
      pageAudit = results?.[0]?.result || null;
    } catch {
      /* Page may restrict scripting */
    }
  }
  render(tab.url, pageAudit);
}

// Tab switching
document.querySelectorAll(".tab").forEach((btn) => {
  btn.addEventListener("click", () => {
    const target = btn.dataset.tab;
    document.querySelectorAll(".tab").forEach((b) => b.classList.toggle("active", b === btn));
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.toggle("hidden", p.id !== `tab-${target}`));
    if (target === "live" || target === "history") {
      hydrateExtensionState();
      checkActiveTab();
    }
  });
});

// Protection mode toggle
document.querySelectorAll(".mode-btn").forEach((btn) => {
  btn.addEventListener("click", async () => {
    const mode = btn.dataset.mode;
    const res = await sendMsg({ type: "SET_MODE", mode });
    if (res?.ok) updateModeUI(res.mode);
  });
});

// Rules save
document.getElementById("save-rules").addEventListener("click", async () => {
  const rules = {
    blockedDomains: document.getElementById("blocked-domains").value.split(",").map((s) => s.trim()).filter(Boolean),
    trustedDomains: document.getElementById("trusted-domains").value.split(",").map((s) => s.trim()).filter(Boolean),
    blockThirdPartySecrets: document.getElementById("rule-secrets").checked,
    warnOnThirdPartyPii: document.getElementById("rule-pii").checked,
    warnOnInsecurePassword: document.getElementById("rule-http").checked,
    blockHighRiskOAuth: document.getElementById("rule-oauth-sensitive").checked
  };
  const res = await sendMsg({ type: "SET_RULES", rules });
  document.getElementById("rules-msg").textContent = res?.ok ? "Rules saved & DNR rules updated." : "Could not save rules.";
});

// History controls
document.getElementById("clear-history").addEventListener("click", async () => {
  await sendMsg({ type: "CLEAR_HISTORY" });
  currentHistory = [];
  renderHistory([]);
});

document.getElementById("export-history").addEventListener("click", () => {
  const blob = new Blob([JSON.stringify({ source: "twintrace-extension-v2", exportedAt: Date.now(), history: currentHistory }, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "twintrace-extension-history.json";
  a.click();
  URL.revokeObjectURL(url);
});

const siteTestUrl = document.getElementById("site-test-url");
const siteTestConsent = document.getElementById("site-test-authorized");
const siteTestStatus = document.getElementById("site-test-status");

document.getElementById("open-monitor-site").addEventListener("click", async () => {
  const raw = siteTestUrl.value.trim();
  if (!siteTestConsent.checked) {
    siteTestStatus.textContent = "Confirm that you own the site or have permission before testing.";
    siteTestStatus.className = "site-test-status status-warn";
    return;
  }
  let target;
  try {
    target = new URL(raw);
  } catch {
    siteTestStatus.textContent = "Enter a complete website URL, including https://.";
    siteTestStatus.className = "site-test-status status-warn";
    return;
  }
  const localHost = ["localhost", "127.0.0.1", "[::1]"].includes(target.hostname);
  if ((target.protocol !== "https:" && !(localHost && target.protocol === "http:")) || target.username || target.password) {
    siteTestStatus.textContent = "Use an HTTPS URL. HTTP is allowed only for localhost testing.";
    siteTestStatus.className = "site-test-status status-warn";
    return;
  }
  try {
    await api.tabs.create({ url: target.href, active: true });
    siteTestStatus.textContent = "Test tab opened. Use only synthetic data, complete the test flow, then open TwinTrace → Live Tab to review observed requests.";
    siteTestStatus.className = "site-test-status status-good";
  } catch {
    siteTestStatus.textContent = "Could not open the test tab. Check browser permissions and try again.";
    siteTestStatus.className = "site-test-status status-warn";
  }
});

urlInput.addEventListener("input", () => render(urlInput.value));
document.getElementById("check-tab").addEventListener("click", checkActiveTab);
document.getElementById("load-example").addEventListener("click", () => {
  urlInput.value = OAUTH_EXAMPLE_URL;
  render(OAUTH_EXAMPLE_URL);
});
document.getElementById("load-signin").addEventListener("click", () => {
  urlInput.value = SIGNIN_EXAMPLE_URL;
  render(SIGNIN_EXAMPLE_URL);
});

// ---- Account tab: connect to your TwinTrace account (Premium) --------------
const serverUrlInput = document.getElementById("server-url");
const apiKeyInput = document.getElementById("api-key");
const accountMsg = document.getElementById("account-msg");
const ext_store = api?.storage?.local;

async function loadAccountConfig() {
  if (!ext_store) return;
  const data = await new Promise((resolve) => ext_store.get(["serverUrl", "apiKey"], resolve));
  serverUrlInput.value = data.serverUrl || "";
  apiKeyInput.value = data.apiKey || "";
}

async function saveAccountConfig() {
  if (!ext_store) return;
  const serverUrl = serverUrlInput.value.trim().replace(/\/$/, "");
  const apiKey = apiKeyInput.value.trim();
  await ext_store.set({ serverUrl, apiKey });
  if (!serverUrl || !apiKey) {
    accountMsg.textContent = "Saved locally. Extension works offline; account sync disabled.";
    accountMsg.style.color = "#7a7a7a";
    return;
  }
  // Verify the key against the backend before claiming it is connected.
  try {
    const res = await fetch(`${serverUrl}/api/extension/assess`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-TwinTrace-Key": apiKey },
      body: JSON.stringify({ url: "https://accounts.google.com/o/oauth2/v2/auth?client_id=check&scope=openid" })
    });
    if (res.status === 403) {
      accountMsg.textContent = "Key accepted but TwinTrace Premium is required for account sync.";
      accountMsg.style.color = "#b25e09";
    } else if (res.ok) {
      accountMsg.textContent = "Connected to your TwinTrace account. OAuth detections will sync to your Security Reports.";
      accountMsg.style.color = "#1e7e34";
    } else {
      const data = await res.json().catch(() => null);
      accountMsg.textContent = data?.error || `Verification failed (${res.status}).`;
      accountMsg.style.color = "#c9302c";
    }
  } catch {
    accountMsg.textContent = "Saved locally, but the server could not be reached.";
    accountMsg.style.color = "#b25e09";
  }
}

if (document.getElementById("save-account")) {
  document.getElementById("save-account").addEventListener("click", saveAccountConfig);
}

loadRules().then(hydrateExtensionState).then(checkActiveTab).then(() => {
  if (ext_store) loadAccountConfig();
});
