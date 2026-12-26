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

/* ---------------------------------------------------------------------------
 * Google OAuth consent-page inspection (Premium feature, local analysis).
 * When the browser is on a Google authorization endpoint, TwinTrace classifies
 * every requested scope with the shared catalogue and shows a banner BEFORE
 * the user approves - it informs, it never blocks or alters the consent flow.
 * ------------------------------------------------------------------------- */
(function inspectGoogleConsentPage() {
  const OAUTH_PATHS = ["/o/oauth2/auth", "/o/oauth2/v2/auth", "/signin/oauth"];
  function currentAuthUrl() {
    try {
      const url = new URL(window.location.href);
      if (url.hostname !== "accounts.google.com") return null;
      if (!OAUTH_PATHS.some((p) => url.pathname === p)) return null;
      return url;
    } catch {
      return null;
    }
  }

  function sensitivityBadge(sensitivity) {
    if (sensitivity === "high" || sensitivity === "critical") return { label: "High risk", color: "#fdf2f2", text: "#c9302c", border: "#f2c2c0" };
    if (sensitivity === "medium") return { label: "Review", color: "#fef8ec", text: "#b25e09", border: "#f3d8a3" };
    if (sensitivity === "unknown") return { label: "Unknown", color: "#f3f0ed", text: "#7a7a7a", border: "#e0ddd9" };
    return { label: "Basic", color: "#edf7f0", text: "#1e7e34", border: "#b7dfc2" };
  }

  function ensureBanner(parsedUrl) {
    if (document.getElementById("twintrace-oauth-banner")) return;
    if (typeof TWINTRACE_SCOPES === "undefined") return;

    const scopes = TWINTRACE_SCOPES.splitScopes(parsedUrl.searchParams.get("scope") || "");
    const entries = scopes.map((s) => TWINTRACE_SCOPES.classifyScope(s));
    const order = { informational: 0, low: 1, medium: 2, high: 3, critical: 4 };
    const worst = entries.reduce(
      (best, e) => ((order[e.sensitivity] ?? 2) > (order[best.sensitivity] ?? 0) ? e : best),
      { sensitivity: "informational", known: true }
    );

    const host = parsedUrl.searchParams.get("redirect_uri") || "(no redirect specified)";
    const clientId = parsedUrl.searchParams.get("client_id") || "(missing client_id)";

    const banner = document.createElement("div");
    banner.id = "twintrace-oauth-banner";
    banner.style.cssText =
      "position:fixed;top:0;left:0;right:0;z-index:2147483647;background:#fffdf8;border-bottom:2px solid #d4c9be;font-family:system-ui,sans-serif;font-size:13px;color:#33302e;box-shadow:0 2px 12px rgba(0,0,0,0.15);";
    const rows = entries.length
      ? entries
          .map((e) => {
            const b = sensitivityBadge(e.sensitivity);
            return `<li style="margin:4px 0">
              <span style="background:${b.color};color:${b.text};border:1px solid ${b.border};border-radius:999px;padding:1px 8px;font-size:11px;margin-right:6px">${b.label}</span>
              <b>${e.known ? e.service : "Unknown service"}</b> - ${e.known ? e.summary : "Unrecognized scope; not in the TwinTrace catalogue"}
            </li>`;
          })
          .join("")
      : '<li style="margin:4px 0">No Google data scopes requested - sign-in only.</li>';

    banner.innerHTML = `
      <div style="max-width:760px;margin:0 auto;padding:10px 14px">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px">
          <strong>TwinTrace - OAuth permission check (local analysis, nothing sent anywhere)</strong>
          <button id="twintrace-oauth-dismiss" style="border:none;background:none;cursor:pointer;font-size:14px;color:#7a7a7a">hide</button>
        </div>
        <div style="margin-top:6px">
          Requested Google permissions for <span class="mono" style="word-break:break-all">${clientId}</span>
          - redirect target: <span style="word-break:break-all">${host}</span>
        </div>
        <ul style="margin:6px 0 0;padding-left:18px">${rows}</ul>
        <div style="margin-top:6px;color:#7a7a7a">
          Findings describe what the permission <b>could</b> allow - not what the app does.
          Approve only if these permissions make sense for the product you are signing into.
        </div>
      </div>`;

    document.documentElement.appendChild(banner);
    banner.querySelector("#twintrace-oauth-dismiss")?.addEventListener("click", () => banner.remove());
  }

  function check() {
    const parsed = currentAuthUrl();
    if (parsed) ensureBanner(parsed);
  }

  check();
  window.addEventListener("popstate", check);
  document.addEventListener("DOMContentLoaded", check);
})();
