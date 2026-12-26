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

const EXAMPLE_URL =
  "https://accounts.google.com/o/oauth2/v2/auth?client_id=example-app.apps.googleusercontent.com&redirect_uri=https%3A%2F%2Fapp.example.test%2Foauth%2Fcallback&response_type=code&scope=openid%20email%20profile%20https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fdrive.readonly";

const urlInput = document.getElementById("url-input");
const resultBox = document.getElementById("result");

function classify(scope) {
  if (Object.prototype.hasOwnProperty.call(STANDARD_SCOPES, scope)) {
    return { scope, text: STANDARD_SCOPES[scope], cls: "badge-ok", label: "Standard" };
  }
  if (Object.prototype.hasOwnProperty.call(REVIEW_SCOPES, scope)) {
    return { scope, text: REVIEW_SCOPES[scope], cls: "badge-warn", label: "Review needed" };
  }
  return { scope, text: "Unknown", cls: "badge-unknown", label: "Unknown" };
}

function render(rawUrl) {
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

  const redirect = parsed.searchParams.get("redirect_uri") || "Not specified";
  const scopes = [...new Set((parsed.searchParams.get("scope") || "").trim().split(/\s+/).filter(Boolean))].map(classify);

  resultBox.classList.remove("hidden");
  resultBox.innerHTML = `
    <div class="meta">
      <strong>Redirect address</strong>
      <span>${redirect.replace(/</g, "&lt;")}</span>
    </div>
    ${
      scopes.length === 0
        ? `<p style="margin:0;color:#756d69;font-size:12px">No OAuth scopes found in this URL.</p>`
        : scopes
            .map(
              (s) => `
          <div class="scope-row">
            <div>
              <div style="font-weight:600">${s.text}</div>
              <div style="color:#756d69;font-size:11px;word-break:break-all">${s.scope}</div>
            </div>
            <span class="badge ${s.cls}">${s.label}</span>
          </div>`
            )
            .join("")
    }
  `;
}

urlInput.addEventListener("input", () => render(urlInput.value));

document.getElementById("load-example").addEventListener("click", () => {
  urlInput.value = EXAMPLE_URL;
  render(EXAMPLE_URL);
});

document.getElementById("check-tab").addEventListener("click", () => {
  if (typeof chrome !== "undefined" && chrome.tabs?.query) {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      const tabUrl = tabs?.[0]?.url || "";
      urlInput.value = tabUrl;
      render(tabUrl);
    });
  }
});
