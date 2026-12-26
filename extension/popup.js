const api = typeof browser !== "undefined" ? browser : typeof chrome !== "undefined" ? chrome : null;

const STANDARD_SCOPES = {
  openid: "Verify your identity",
  email: "View your email address",
  profile: "View your basic profile info"
};

const REVIEW_SCOPES = {
  offline_access: "Keep access when you are offline",
  "https://www.googleapis.com/auth/userinfo.email": "View your email address",
  "https://www.googleapis.com/auth/userinfo.profile": "View your basic profile info",
  "https://www.googleapis.com/auth/gmail.readonly": "Read your Gmail messages",
  "https://www.googleapis.com/auth/gmail.send": "Send emails as you",
  "https://www.googleapis.com/auth/drive": "Full access to your Google Drive",
  "https://www.googleapis.com/auth/drive.readonly": "View all your Google Drive files",
  "https://www.googleapis.com/auth/calendar.readonly": "View your Google Calendar events",
  "https://www.googleapis.com/auth/contacts.readonly": "View your Google Contacts"
};

const OAUTH_EXAMPLE_URL =
  "https://accounts.google.com/o/oauth2/v2/auth?client_id=example-app.apps.googleusercontent.com&redirect_uri=https%3A%2F%2Fapp.example.test%2Foauth%2Fcallback&response_type=code&scope=openid%20email%20profile%20https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fdrive.readonly";

const SIGNIN_EXAMPLE_URL =
  "https://help.guard.io/auth/v3/signin?brand_id=360001521091&locale=en-us&return_to=https%3A%2F%2Fhelp.guard.io%2Fhc%2Fen-us%2Farticles%2F29539004043156-Google-permissions-What-are-they-and-when-are-they-asked-for&role=end_user";

const urlInput = document.getElementById("url-input");
const resultBox = document.getElementById("result");

function escapeHtml(str) {
  return String(str).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function classifyScope(scope) {
  if (Object.prototype.hasOwnProperty.call(STANDARD_SCOPES, scope)) {
    return { scope, text: STANDARD_SCOPES[scope], cls: "badge-ok", label: "Standard" };
  }
  if (Object.prototype.hasOwnProperty.call(REVIEW_SCOPES, scope)) {
    return { scope, text: REVIEW_SCOPES[scope], cls: "badge-warn", label: "Review needed" };
  }
  return { scope, text: "Unknown", cls: "badge-unknown", label: "Unknown" };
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
    const u = new URL(targetUrl);
    return u.hostname === baseHost || u.hostname.endsWith("." + baseHost) || baseHost.endsWith("." + u.hostname);
  } catch {
    return targetUrl.startsWith("/");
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
  const scopes = [...new Set((parsed.searchParams.get("scope") || "").trim().split(/\s+/).filter(Boolean))].map(classifyScope);
  const returnInfo = findReturnUrl(parsed);
  const returnMatchesSite = returnInfo ? sameSiteOrHost(parsed.hostname, returnInfo.value) : true;

  let html = `
    <div class="meta">
      <strong>Sign-in / Page Host</strong>
      <span>${escapeHtml(parsed.hostname)}${escapeHtml(parsed.pathname)}</span>
      <span class="badge ${isHttps ? "badge-ok" : "badge-warn"}" style="margin-left:6px">
        ${isHttps ? "HTTPS Secure" : "Not HTTPS"}
      </span>
    </div>
  `;

  if (returnInfo) {
    html += `
      <div class="meta">
        <strong>After sign-in, goes to (${escapeHtml(returnInfo.key)})</strong>
        <span>${escapeHtml(returnInfo.value)}</span>
        <div style="margin-top:4px">
          <span class="badge ${returnMatchesSite ? "badge-ok" : "badge-warn"}">
            ${returnMatchesSite ? "Same website" : "External redirect — review"}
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
          <div style="font-weight:600">Standard Sign-In Page</div>
          <div style="color:#756d69;font-size:11px">No third-party OAuth scopes requested in this URL.</div>
        </div>
        <span class="badge badge-ok">Password / Direct</span>
      </div>
    `;
  }

  if (pageAudit) {
    html += `
      <div class="meta" style="margin-top:10px;padding-top:8px;border-top:1px solid #eae5e1">
        <strong>Live Page Form Check</strong>
        <div>Email inputs: ${pageAudit.emailInputs} · Password inputs: ${pageAudit.passwordInputs}</div>
        <div>Form target: ${escapeHtml(pageAudit.formAction || "Same page")}</div>
        <div>Third-party scripts on page: ${pageAudit.thirdPartyScripts.length}</div>
      </div>
    `;
  }

  resultBox.classList.remove("hidden");
  resultBox.innerHTML = html;
}

urlInput.addEventListener("input", () => render(urlInput.value));

document.getElementById("load-example").addEventListener("click", () => {
  urlInput.value = OAUTH_EXAMPLE_URL;
  render(OAUTH_EXAMPLE_URL);
});

document.getElementById("load-signin").addEventListener("click", () => {
  urlInput.value = SIGNIN_EXAMPLE_URL;
  render(SIGNIN_EXAMPLE_URL);
});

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

document.getElementById("check-tab").addEventListener("click", async () => {
  if (typeof api === "undefined" || !api.tabs?.query) return;
  const tabs = await new Promise((resolve) => api.tabs.query({ active: true, currentWindow: true }, resolve));
  const tab = tabs?.[0];
  if (!tab?.url) return;
  urlInput.value = tab.url;

  let pageAudit = null;
  if (api.scripting?.executeScript && tab.id && /^https?:/i.test(tab.url)) {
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
});
