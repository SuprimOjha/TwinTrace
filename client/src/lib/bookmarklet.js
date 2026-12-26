/**
 * Generates a self-contained, zero-download Bookmarklet that works in
 * Chrome, Edge, Brave, Firefox, and Safari on any sign-in or OAuth page.
 */

function bookmarkletRunner() {
  const ID = "twintrace-inline-inspector";
  const existing = document.getElementById(ID);
  if (existing) {
    existing.remove();
    return;
  }

  const STD = { openid: "Verify identity", email: "View email", profile: "View profile" };
  const REV = {
    offline_access: "Offline access",
    "https://www.googleapis.com/auth/gmail.readonly": "Read Gmail",
    "https://www.googleapis.com/auth/gmail.send": "Send Gmail",
    "https://www.googleapis.com/auth/drive": "Full Google Drive access",
    "https://www.googleapis.com/auth/drive.readonly": "View Google Drive files",
    "https://www.googleapis.com/auth/calendar.readonly": "View Google Calendar"
  };

  const u = new URL(window.location.href);
  const https = u.protocol === "https:";
  const retKey = ["redirect_uri", "return_to", "next", "continue", "callback"].find((k) =>
    u.searchParams.get(k)
  );
  const retVal = retKey ? u.searchParams.get(retKey) : null;
  let sameHost = true;
  if (retVal) {
    try {
      const r = new URL(retVal, u.href);
      sameHost = r.hostname === u.hostname || r.hostname.endsWith("." + u.hostname);
    } catch {
      sameHost = false;
    }
  }

  const scopes = [...new Set((u.searchParams.get("scope") || "").trim().split(/\s+/).filter(Boolean))];
  const emailInputs = document.querySelectorAll('input[type="email"],input[name*="email" i]').length;
  const passInputs = document.querySelectorAll('input[type="password"]').length;
  const form = document.querySelector("form");
  const formAction = form ? form.getAttribute("action") || u.hostname : "Same page";
  const thirdParty = [
    ...new Set(
      [...document.querySelectorAll("script[src]")]
        .map((s) => {
          try {
            return new URL(s.src, u.href).hostname;
          } catch {
            return null;
          }
        })
        .filter((h) => h && h !== u.hostname)
    )
  ];

  const box = document.createElement("div");
  box.id = ID;
  box.style.cssText =
    "position:fixed;top:16px;right:16px;z-index:2147483647;width:360px;max-width:calc(100vw - 32px);background:#fff;color:#33302e;border:1px solid #d8d1cc;border-radius:14px;box-shadow:0 18px 48px rgba(0,0,0,0.18);font:13px/1.45 system-ui,-apple-system,sans-serif;padding:14px;";

  const badge = (text, bg, fg) =>
    `<span style="display:inline-block;padding:2px 8px;border-radius:999px;background:${bg};color:${fg};font-size:11px;font-weight:600">${text}</span>`;

  box.innerHTML = `
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;border-bottom:1px solid #eae5e1;padding-bottom:8px">
      <strong style="font-size:14px">TwinTrace Inspector</strong>
      <button id="${ID}-close" style="border:0;background:#faf8f7;border-radius:999px;width:26px;height:26px;cursor:pointer;font-size:15px">&times;</button>
    </div>
    <div style="margin-bottom:8px">
      <div style="font-size:11px;color:#756d69;font-weight:600">HOST</div>
      <div>${u.hostname}${u.pathname} ${badge(https ? "HTTPS Secure" : "Not HTTPS", https ? "#edf7f0" : "#fdf2f2", https ? "#155724" : "#9c1f1c")}</div>
    </div>
    ${
      retVal
        ? `<div style="margin-bottom:8px"><div style="font-size:11px;color:#756d69;font-weight:600">AFTER SIGN-IN (${retKey})</div><div style="word-break:break-all;font-size:12px">${retVal.replace(/</g, "&lt;")}</div><div style="margin-top:3px">${badge(sameHost ? "Same website" : "External redirect", sameHost ? "#edf7f0" : "#fef8ec", sameHost ? "#155724" : "#854405")}</div></div>`
        : ""
    }
    <div style="margin-bottom:8px">
      <div style="font-size:11px;color:#756d69;font-weight:600">FORM & TRACKERS</div>
      <div>Email fields: ${emailInputs} · Password fields: ${passInputs}</div>
      <div>Form target: ${String(formAction).replace(/</g, "&lt;")}</div>
      <div>Third-party scripts: ${thirdParty.length}</div>
    </div>
    ${
      scopes.length
        ? `<div><div style="font-size:11px;color:#756d69;font-weight:600">OAUTH SCOPES</div>${scopes
            .map((s) => {
              const info = STD[s]
                ? badge("Standard", "#edf7f0", "#155724")
                : REV[s]
                  ? badge("Review needed", "#fef8ec", "#854405")
                  : badge("Unknown", "#faf8f7", "#4a4441");
              return `<div style="display:flex;justify-content:space-between;gap:6px;padding:4px 0;border-top:1px solid #eae5e1;font-size:12px"><span>${STD[s] || REV[s] || s}</span>${info}</div>`;
            })
            .join("")}</div>`
        : ""
    }
  `;

  document.body.appendChild(box);
  document.getElementById(ID + "-close").onclick = () => box.remove();
}

export const BOOKMARKLET_URL = `javascript:(${bookmarkletRunner.toString()})();`;
