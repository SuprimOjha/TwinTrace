/* TwinTrace Content Script — Protected Form Submission Guard
 * Intercepts form submissions BEFORE they leave the browser:
 *  - Allows legitimate first-party HTTPS logins without nagging.
 *  - Blocks high-confidence third-party secret submissions or blocked domains in Protection Mode.
 *  - Warns and requires explicit user review in Warning Mode.
 *  - Never reads or transmits raw password/card values — inspects field names/types & form action only.
 */
(function () {
  const ext = typeof browser !== "undefined" ? browser : typeof chrome !== "undefined" ? chrome : null;
  if (!ext?.runtime?.sendMessage) return;

  let cachedState = { mode: "warning", rules: TwinTraceClassifier.DEFAULT_RULES };
  let approvedForms = new WeakSet();

  function syncState() {
    try {
      ext.runtime.sendMessage({ type: "GET_STATE" }, (res) => {
        if (res?.ok) {
          cachedState = { mode: res.mode, rules: res.rules || TwinTraceClassifier.DEFAULT_RULES };
        }
      });
    } catch {
      /* extension context may be reloaded */
    }
  }

  syncState();
  ext.storage?.onChanged?.addListener(() => syncState());

  function collectFormFieldNames(form) {
    const names = [];
    const controls = form.querySelectorAll("input, select, textarea");
    for (const el of controls) {
      if (el.name) names.push(el.name);
      else if (el.type === "password") names.push("password");
      else if (el.type === "email") names.push("email");
    }
    return [...new Set(names)];
  }

  function showOverlay({ decision, reason, destHost, onProceed, onCancel }) {
    const existing = document.getElementById("twintrace-gate-overlay");
    if (existing) existing.remove();

    const overlay = document.createElement("div");
    overlay.id = "twintrace-gate-overlay";
    overlay.setAttribute("data-twintrace-decision", decision);
    overlay.style.cssText =
      "position:fixed;inset:0;z-index:2147483647;background:rgba(15,15,20,0.68);display:flex;align-items:center;justify-content:center;font-family:system-ui,sans-serif;";

    const box = document.createElement("div");
    box.style.cssText =
      "background:#fff;color:#222;max-width:440px;width:92%;border-radius:14px;padding:20px;box-shadow:0 20px 50px rgba(0,0,0,0.3);";

    const badgeColor = decision === "BLOCK" ? "#b91c1c" : "#b45309";
    const heading =
      decision === "BLOCK"
        ? "TwinTrace Blocked Protected Submission"
        : "TwinTrace Warning — Review Required";

    const badge = document.createElement("div");
    badge.textContent = decision;
    badge.style.cssText = `display:inline-block;padding:3px 10px;border-radius:999px;font-size:11px;font-weight:700;color:#fff;background:${badgeColor};margin-bottom:8px;`;

    const h = document.createElement("h2");
    h.textContent = heading;
    h.style.cssText = "margin:0 0 8px;font-size:18px;";

    const p1 = document.createElement("p");
    p1.textContent = reason;
    p1.style.cssText = "margin:0 0 8px;font-size:13.5px;line-height:1.45;";

    const p2 = document.createElement("p");
    p2.textContent = `Destination: ${destHost}`;
    p2.style.cssText = "margin:0 0 16px;font-size:12px;color:#555;font-family:monospace;";

    const actions = document.createElement("div");
    actions.style.cssText = "display:flex;gap:8px;justify-content:flex-end;";

    const cancelBtn = document.createElement("button");
    cancelBtn.type = "button";
    cancelBtn.textContent = decision === "BLOCK" ? "Close (Keep Blocked)" : "Cancel Submission";
    cancelBtn.style.cssText =
      "padding:8px 14px;border-radius:999px;border:1px solid #ccc;background:#fff;color:#222;font-weight:600;cursor:pointer;";
    cancelBtn.addEventListener("click", () => {
      overlay.remove();
      onCancel();
    });
    actions.appendChild(cancelBtn);

    if (decision === "WARN") {
      const proceedBtn = document.createElement("button");
      proceedBtn.type = "button";
      proceedBtn.textContent = "Continue Anyway";
      proceedBtn.style.cssText =
        "padding:8px 14px;border-radius:999px;border:0;background:#0064f0;color:#fff;font-weight:600;cursor:pointer;";
      proceedBtn.addEventListener("click", () => {
        overlay.remove();
        onProceed();
      });
      actions.appendChild(proceedBtn);
    }

    box.append(badge, h, p1, p2, actions);
    overlay.appendChild(box);
    document.documentElement.appendChild(overlay);
  }

  document.addEventListener(
    "submit",
    (event) => {
      const form = event.target;
      if (!(form instanceof HTMLFormElement)) return;
      if (approvedForms.has(form)) return;

      const paramNames = collectFormFieldNames(form);
      const rawAction = form.getAttribute("action") || window.location.href;
      let targetUrl = window.location.href;
      try {
        targetUrl = new URL(rawAction, window.location.href).href;
      } catch {
        targetUrl = window.location.href;
      }

      const evaluation = TwinTraceClassifier.evaluateAction({
        pageUrl: window.location.href,
        targetUrl,
        paramNames,
        mode: cachedState.mode,
        rules: cachedState.rules
      });

      const passwordField = [...form.querySelectorAll("input, textarea")]
        .some((field) => field.type === "password" || TwinTraceClassifier.classifyParamName(field.name)?.category === "Category B");
      const untrustedLoginHost = passwordField &&
        !TwinTraceClassifier.domainMatches(window.location.hostname, cachedState.rules.trustedDomains);
      const target = new URL(targetUrl);
      const fieldKinds = [...new Set([...form.querySelectorAll("input, textarea")]
        .flatMap((field) => {
          const parameterCategory = TwinTraceClassifier.classifyParamName(field.name)?.category;
          const kind = field.type === "password" || parameterCategory === "Category B"
            ? "password"
            : field.type === "email" || /email/i.test(field.name)
              ? "email"
              : /user|login/i.test(field.name)
                ? "username"
                : null;
          return kind ? [kind] : [];
        }))];
      try {
        ext.runtime.sendMessage({
          type: "RECORD_AUTH_ACTIVITY",
          activity: {
            type: "form_submit_attempt",
            source: "extension_isolated_content_script",
            eventId: `form-submit-${crypto.randomUUID()}`,
            details: {
              destinationHost: target.hostname,
              destinationHttps: target.protocol === "https:",
              method: form.method.toUpperCase(),
              fieldKinds
            }
          }
        });
      } catch {
        /* extension context may be reloaded */
      }
      if (untrustedLoginHost && cachedState.mode !== "monitoring" && evaluation.decision === "ALLOW") {
        evaluation.decision = "WARN";
        evaluation.reason = `Password form is on ${window.location.hostname}, which is not in your Trusted domains list. TwinTrace cannot verify this site's legitimacy; do not enter credentials unless you trust it.`;
      }

      // Legitimate first-party HTTPS auth or ALLOW -> let submit naturally
      if (evaluation.decision === "ALLOW") return;

      // Prevent the submission BEFORE it leaves the browser!
      event.preventDefault();
      event.stopImmediatePropagation();

      try {
        ext.runtime.sendMessage({
          type: "RECORD_EVENT",
          event: {
            source: "browser_extension_form_guard",
            decision: evaluation.decision,
            pageUrl: window.location.href.split("?")[0],
            destination: evaluation.destHost,
            service: evaluation.dest.service,
            observedParams: paramNames,
            reason: evaluation.reason
          }
        });
      } catch {
        /* ignore */
      }

      showOverlay({
        decision: evaluation.decision,
        reason: evaluation.reason,
        destHost: evaluation.destHost,
        onProceed: () => {
          approvedForms.add(form);
          form.submit();
        },
        onCancel: () => {}
      });
    },
    true
  );
})();

(function monitorUnknownLoginAndOAuthReturn() {
  const ext = typeof browser !== "undefined" ? browser : typeof chrome !== "undefined" ? chrome : null;
  if (!ext?.runtime?.sendMessage || typeof TwinTraceClassifier === "undefined") return;

  let state = { mode: "warning", rules: TwinTraceClassifier.DEFAULT_RULES };
  let monitorEnabled = false;
  let loginSignalKey = "";

  function isTrustedHost() {
    return TwinTraceClassifier.domainMatches(window.location.hostname, state.rules.trustedDomains);
  }

  function send(message, callback) {
    try {
      ext.runtime.sendMessage(message, (response) => {
        void ext.runtime.lastError;
        callback?.(response || null);
      });
    } catch {
      callback?.(null);
    }
  }

  function formMetadata() {
    const password = document.querySelector('input[type="password"],input[name*="password" i],input[name*="passwd" i]');
    const email = document.querySelector('input[type="email"],input[name*="email" i],input[autocomplete="username"]');
    if (!password && !email) return null;
    let actionHost = window.location.hostname;
    let actionHttps = window.location.protocol === "https:";
    const form = password?.form || email?.form || document.querySelector("form");
    if (form) {
      try {
        const action = new URL(form.getAttribute("action") || window.location.href, window.location.href);
        actionHost = action.hostname;
        actionHttps = action.protocol === "https:";
      } catch {
        actionHost = window.location.hostname;
      }
    }
    return { hasEmail: Boolean(email), hasPassword: Boolean(password), actionHost, actionHttps };
  }

  function enableMonitor(reason) {
    if (monitorEnabled || isTrustedHost()) return;
    monitorEnabled = true;
    window.postMessage({
      source: "twintrace-extension-content",
      type: "ENABLE_AUTH_ACTIVITY_MONITOR",
      reason
    }, window.location.origin);
    send({
      type: "RECORD_AUTH_ACTIVITY",
      activity: {
        type: "monitor_enabled",
        eventId: `content-monitor-${crypto.randomUUID()}`
      }
    }, (response) => {
      if (!response?.ok || !response.report) {
        console.warn("TwinTrace could not confirm Login Safety monitor readiness.");
      }
    });
  }

  function inspectLoginForm() {
    if (isTrustedHost()) return;
    const metadata = formMetadata();
    if (!metadata) return;
    const signalKey = JSON.stringify(metadata);
    if (signalKey === loginSignalKey) return;
    loginSignalKey = signalKey;
    send({ type: "REGISTER_LOGIN_PAGE", ...metadata }, (response) => {
      if (response?.report) enableMonitor("unknown_login");
      else if (!response?.ok) loginSignalKey = "";
    });
  }

  function checkOAuthReturn() {
    send({ type: "GET_LOGIN_MONITOR_CONTEXT" }, (response) => {
      if (response?.ok && response.flow && response.report) {
        enableMonitor("oauth_return");
      }
    });
  }

  window.addEventListener("message", (event) => {
    const message = event.data;
    if (
      event.source !== window ||
      event.origin !== window.location.origin ||
      !monitorEnabled ||
      message?.source !== "twintrace-page-monitor" ||
      typeof message.type !== "string"
    ) return;
    send({
      type: "RECORD_AUTH_ACTIVITY",
      activity: { ...message, source: "page_main_world_hook_unverified" }
    });
  });

  function syncState() {
    send({ type: "GET_STATE" }, (response) => {
      if (!response?.ok) return;
      state = { mode: response.mode, rules: response.rules || TwinTraceClassifier.DEFAULT_RULES };
      if (isTrustedHost()) {
        monitorEnabled = false;
        loginSignalKey = "";
        window.postMessage({
          source: "twintrace-extension-content",
          type: "DISABLE_AUTH_ACTIVITY_MONITOR"
        }, window.location.origin);
        return;
      }
      inspectLoginForm();
      checkOAuthReturn();
    });
  }

  syncState();
  ext.storage?.onChanged?.addListener(syncState);
  const observer = new MutationObserver(inspectLoginForm);
  let observingDom = false;
  function observeDom() {
    if (document.documentElement && !observingDom) {
      observer.observe(document.documentElement, { childList: true, subtree: true });
      observingDom = true;
    }
    inspectLoginForm();
  }
  if (document.documentElement) {
    observeDom();
  }
  document.addEventListener("readystatechange", observeDom);
  window.addEventListener("pageshow", () => {
    inspectLoginForm();
    checkOAuthReturn();
  });
  window.addEventListener("popstate", checkOAuthReturn);
})();

/* ---------------------------------------------------------------------------
 * Google OAuth consent-page inspection and protection gate.
 * Scope analysis is local. In Protection mode, high/critical or unknown
 * permissions pause the consent UI until the user cancels or explicitly
 * chooses to continue once. This is a UI gate, not a network-level guarantee.
 * ------------------------------------------------------------------------- */
(function inspectGoogleConsentPage() {
  const ext = typeof browser !== "undefined" ? browser : typeof chrome !== "undefined" ? chrome : null;
  if (!ext?.runtime?.sendMessage) return;

  const OAUTH_PATHS = ["/o/oauth2/auth", "/o/oauth2/v2/auth", "/signin/oauth"];
  let activeOverlay = null;
  let gateActive = false;
  let gatePending = false;
  let lastInspectionHref = "";
  const continuedKeyPrefix = "twintrace-oauth-continued:";
  let currentEventKey = "";
  let currentEventId = "";

  function currentAuthUrl() {
    try {
      const url = new URL(window.location.href);
      if (url.protocol !== "https:" || url.hostname !== "accounts.google.com") return null;
      if (!OAUTH_PATHS.includes(url.pathname)) return null;
      return url;
    } catch {
      return null;
    }
  }

  function send(message) {
    try {
      ext.runtime.sendMessage(message, () => void ext.runtime.lastError);
    } catch {
      // The extension may be reloaded while this page is open.
    }
  }

  function record(decision, reason, entries, redirectHost) {
    send({
      type: "RECORD_EVENT",
      event: {
        source: "browser_extension_oauth_gate",
        decision,
        pageUrl: "accounts.google.com (authorization request)",
        destination: redirectHost,
        service: "Google OAuth",
        observedParams: ["scope"],
        reason,
        scopes: entries.map((entry) => ({
          id: entry.id,
          service: entry.service,
          sensitivity: entry.sensitivity,
          known: entry.known
        }))
      }
    });
  }

  function getEventKey(url) {
    const key = [
      url.hostname,
      url.pathname,
      url.searchParams.get("client_id") || "(missing)",
      url.searchParams.get("redirect_uri") || "(missing)",
      url.searchParams.get("response_type") || "(missing)",
      url.searchParams.getAll("scope").join(" ")
    ].join("|");
    let digest = 0;
    for (let i = 0; i < key.length; i += 1) digest = ((digest << 5) - digest + key.charCodeAt(i)) | 0;
    return `oauth_${Math.abs(digest).toString(36)}`;
  }

  function recordAuthorizationDecision(userDecision, entries, clientId, redirectHost, responseType, mode, reason) {
    const payload = {
      eventId: currentEventId,
      eventKey: currentEventKey,
      timestamp: Date.now(),
      provider: "Google",
      clientId,
      redirectHost,
      responseType,
      mode,
      paused: true,
      userDecision,
      destinationExternal: !["accounts.google.com", "localhost", "127.0.0.1"].includes(redirectHost),
      detectionExplanation: reason,
      scopes: entries.map((entry) => ({
        id: entry.id,
        known: entry.known,
        service: entry.service,
        sensitivity: entry.sensitivity,
        summary: entry.summary,
        detail: entry.detail
      }))
    };
    send({ type: "OAUTH_AUTHORIZATION_DECISION", event: payload });
  }

  function makeText(tag, text) {
    const node = document.createElement(tag);
    node.textContent = text;
    return node;
  }

  function removeGate() {
    gateActive = false;
    if (activeOverlay) activeOverlay.remove();
    activeOverlay = null;
  }

  function holdConsentInteraction(event) {
    if ((!gateActive && !gatePending) || activeOverlay?.contains(event.target)) return;
    event.preventDefault();
    event.stopImmediatePropagation();
  }

  document.addEventListener("click", holdConsentInteraction, true);
  document.addEventListener("submit", holdConsentInteraction, true);
  document.addEventListener("keydown", holdConsentInteraction, true);

  function showProtectionGate(entries, clientId, redirectHost, responseType, mode) {
    if (activeOverlay) activeOverlay.remove();
    gateActive = true;

    const overlay = document.createElement("div");
    overlay.id = "twintrace-oauth-gate";
    overlay.setAttribute("role", "dialog");
    overlay.setAttribute("aria-modal", "true");
    overlay.setAttribute("aria-labelledby", "twintrace-oauth-gate-title");
    overlay.tabIndex = -1;
    overlay.style.cssText = "position:fixed;inset:0;z-index:2147483647;background:rgba(12,18,32,.78);display:flex;align-items:center;justify-content:center;padding:18px;font-family:system-ui,sans-serif;color:#182230;";

    const card = document.createElement("section");
    card.style.cssText = "width:min(620px,100%);max-height:88vh;overflow:auto;background:#fff;border-radius:16px;padding:22px;box-shadow:0 24px 70px rgba(0,0,0,.35);";

    const badge = makeText("span", "PROTECTION MODE · AUTHORIZATION PAUSED");
    badge.style.cssText = "display:inline-block;padding:5px 9px;border-radius:999px;background:#fff0ed;color:#a52a20;font-size:11px;font-weight:800;letter-spacing:.03em;";
    const title = makeText("h2", "Review these Google permissions before continuing");
    title.id = "twintrace-oauth-gate-title";
    title.style.cssText = "font-size:21px;line-height:1.25;margin:12px 0 8px;";
    const intro = makeText("p", "TwinTrace has paused this consent page because the request includes high-risk or unrecognized permissions. No approval action has been taken by TwinTrace.");
    intro.style.cssText = "font-size:13px;line-height:1.5;color:#4b5563;margin:0 0 12px;";
    const target = makeText("p", `Requested redirect destination: ${redirectHost}`);
    target.style.cssText = "font:12px ui-monospace,monospace;overflow-wrap:anywhere;color:#586273;margin:0 0 12px;";
    const application = makeText("p", `Requesting application / client ID: ${clientId}`);
    application.style.cssText = "font:12px ui-monospace,monospace;overflow-wrap:anywhere;color:#586273;margin:0 0 8px;";
    const list = document.createElement("ul");
    list.style.cssText = "padding-left:20px;margin:8px 0 14px;";
    for (const entry of entries) {
      const item = document.createElement("li");
      item.style.cssText = "margin:7px 0;font-size:13px;line-height:1.4;";
      const level = entry.known ? entry.sensitivity.toUpperCase() : "UNKNOWN SCOPE";
      item.textContent = `${level} · ${entry.service}: ${entry.known ? entry.summary : "TwinTrace cannot determine what this permission allows."}`;
      list.appendChild(item);
    }
    const note = makeText("p", "A requested permission describes what an app could access; it does not prove the app has read or misused that data. If you continue, Google may ask you to grant the listed access.");
    note.style.cssText = "font-size:12px;line-height:1.5;color:#586273;background:#f5f7fa;padding:10px;border-radius:9px;margin:0 0 16px;";

    const actions = document.createElement("div");
    actions.style.cssText = "display:flex;justify-content:flex-end;gap:8px;flex-wrap:wrap;";
    const cancel = makeText("button", "Cancel authorization");
    cancel.id = "twintrace-oauth-cancel";
    cancel.type = "button";
    cancel.style.cssText = "border:1px solid #cbd5e1;border-radius:999px;padding:9px 14px;background:#fff;color:#1f2937;font-weight:700;cursor:pointer;";
    cancel.addEventListener("click", () => {
      record("BLOCK", "User cancelled the paused Google authorization before granting this request.", entries, redirectHost);
      recordAuthorizationDecision("cancelled", entries, clientId, redirectHost, responseType, mode, "User cancelled the paused Google OAuth authorization.");
      try { sessionStorage.setItem(`${continuedKeyPrefix}${currentEventKey}`, "cancelled"); } catch {}
      removeGate();
      window.location.assign("https://myaccount.google.com/");
    });

    const proceed = makeText("button", "Continue once");
    proceed.id = "twintrace-oauth-continue-once";
    proceed.type = "button";
    proceed.style.cssText = "border:0;border-radius:999px;padding:9px 14px;background:#1d4ed8;color:#fff;font-weight:700;cursor:pointer;";
    proceed.addEventListener("click", () => {
      record("ALLOW", "User explicitly chose to continue once after reviewing the requested Google permissions.", entries, redirectHost);
      recordAuthorizationDecision("continued_once", entries, clientId, redirectHost, responseType, mode, "User explicitly chose to continue once after reviewing the requested Google permissions.");
      try { sessionStorage.setItem(`${continuedKeyPrefix}${currentEventKey}`, "continued_once"); } catch {}
      removeGate();
    });

    actions.append(cancel, proceed);
    card.append(badge, title, intro, application, target, list, note, actions);
    overlay.appendChild(card);
    activeOverlay = overlay;
    document.documentElement.appendChild(overlay);
    overlay.focus();
  }

  function showPermissionBanner(entries, clientId, redirectHost, mode) {
    document.getElementById("twintrace-oauth-banner")?.remove();
    const banner = document.createElement("aside");
    banner.id = "twintrace-oauth-banner";
    banner.setAttribute("aria-live", "polite");
    banner.style.cssText = "position:fixed;top:0;left:0;right:0;z-index:2147483646;background:#fffdf8;border-bottom:2px solid #d4c9be;font:13px system-ui,sans-serif;color:#33302e;box-shadow:0 2px 12px rgba(0,0,0,.15);";
    const inner = document.createElement("div");
    inner.style.cssText = "max-width:780px;margin:0 auto;padding:10px 14px;";
    const heading = makeText("strong", "TwinTrace · Google permission check");
    const meta = makeText("p", `Application client ID: ${clientId} · Redirect destination: ${redirectHost}`);
    meta.style.cssText = "margin:6px 0;color:#586273;overflow-wrap:anywhere;font-size:11px;";
    const list = document.createElement("ul");
    list.style.cssText = "margin:6px 0;padding-left:18px;";
    if (!entries.length) {
      list.appendChild(makeText("li", "No Google data scopes were found in this request. This does not prove the app has no other data access."));
    } else {
      for (const entry of entries) {
        const item = makeText("li", `${entry.known ? entry.sensitivity.toUpperCase() : "UNKNOWN"} · ${entry.service}: ${entry.known ? entry.summary : "Unrecognized permission; meaning not verified"}`);
        item.style.cssText = "margin:4px 0;";
        list.appendChild(item);
      }
    }
    const explanation = makeText("p", mode === "protection"
      ? "Protection mode is active. High-risk or unknown scopes are paused for review."
      : "This shows requested capabilities, not proof of actual data access or misuse.");
    explanation.style.cssText = "margin:6px 0 0;color:#6b7280;font-size:11px;line-height:1.4;";
    const dismiss = makeText("button", "Hide");
    dismiss.type = "button";
    dismiss.style.cssText = "float:right;border:0;background:transparent;color:#64748b;cursor:pointer;font-weight:700;";
    dismiss.addEventListener("click", () => banner.remove());
    inner.append(dismiss, heading, meta, list, explanation);
    banner.appendChild(inner);
    document.documentElement.appendChild(banner);
  }

  function inspect() {
    const parsed = currentAuthUrl();
    if (!parsed) {
      gatePending = false;
      lastInspectionHref = "";
      removeGate();
      document.getElementById("twintrace-oauth-banner")?.remove();
      return;
    }
    if (typeof TWINTRACE_SCOPES === "undefined" || parsed.href === lastInspectionHref) return;

    lastInspectionHref = parsed.href;
    gatePending = true;
    const pendingFallback = setTimeout(() => { gatePending = false; }, 1500);

    const scopeValue = parsed.searchParams.getAll("scope").join(" ");
    const scopes = TWINTRACE_SCOPES.splitScopes(scopeValue);
    const entries = scopes.map((scope) => TWINTRACE_SCOPES.classifyScope(scope));
    let redirectHost = "(not specified)";
    try {
      const redirect = parsed.searchParams.get("redirect_uri");
      if (redirect) redirectHost = new URL(redirect).hostname;
    } catch {
      redirectHost = "(invalid redirect URI)";
    }
    const clientId = parsed.searchParams.get("client_id") || "(not provided)";
    const responseType = parsed.searchParams.get("response_type") || "(not provided)";
    currentEventKey = getEventKey(parsed);
    currentEventId = `evt_${currentEventKey}`;

    ext.runtime.sendMessage({ type: "GET_STATE" }, (state) => {
      clearTimeout(pendingFallback);
      gatePending = false;
      void ext.runtime.lastError;
      const mode = ["monitoring", "warning", "protection"].includes(state?.mode) ? state.mode : "warning";
      const rules = state?.rules || {};
      const risky = entries.some((entry) =>
        !entry.known || entry.sensitivity === "high" || entry.sensitivity === "critical"
      );
      showPermissionBanner(entries, clientId, redirectHost, mode);

      if (mode === "protection" && rules.blockHighRiskOAuth !== false && risky) {
        let priorDecision = null;
        try { priorDecision = sessionStorage.getItem(`${continuedKeyPrefix}${currentEventKey}`); } catch {}
        if (priorDecision === "continued_once" || priorDecision === "cancelled") {
          removeGate();
          record("ALLOW", `Previous local ${priorDecision} decision preserved for this authorization instance; protection remains enabled.`, entries, redirectHost);
        } else {
          record("WARN", "Authorization paused by TwinTrace Protection mode because high-risk or unknown scopes were requested.", entries, redirectHost);
          recordAuthorizationDecision("detected", entries, clientId, redirectHost, responseType, mode, "Authorization paused by TwinTrace Protection mode for high-risk or unknown scopes.");
          showProtectionGate(entries, clientId, redirectHost, responseType, mode);
        }
      } else {
        removeGate();
      }
    });
  }

  inspect();
  window.addEventListener("popstate", inspect);
  window.addEventListener("pageshow", inspect);
})();

(function bridgeLocalCanaryEvidence() {
  const ext = typeof browser !== "undefined" ? browser : typeof chrome !== "undefined" ? chrome : null;
  if (!ext?.runtime?.sendMessage) return;

  function isDemoPage() {
    return window.location.protocol === "http:" &&
      ["localhost", "127.0.0.1"].includes(window.location.hostname) &&
      window.location.pathname.startsWith("/extension-demo/");
  }

  window.addEventListener("message", (event) => {
    const message = event.data;
    if (
      event.source !== window ||
      event.origin !== window.location.origin ||
      !isDemoPage() ||
      message?.source !== "twintrace-demo-page" ||
      message?.type !== "GET_CANARY_EVIDENCE" ||
      typeof message.eventId !== "string" ||
      !/^[A-Za-z0-9-]{1,80}$/.test(message.eventId)
    ) return;

    ext.runtime.sendMessage({ type: "GET_CANARY_EVIDENCE", eventId: message.eventId }, (response) => {
      if (ext.runtime.lastError || !response?.ok) return;
      window.postMessage({
        source: "twintrace-extension",
        type: "CANARY_EVIDENCE",
        eventId: message.eventId,
        evidence: response.evidence
      }, window.location.origin);
    });
  });
})();
