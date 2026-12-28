# TwinTrace Premium Browser Extension

The extension is the paid part of TwinTrace. The free website stays fully usable without it.

## What it does

| Capability | How it works | Honest boundaries |
| --- | --- | --- |
| OAuth consent inspection | Content script detects `accounts.google.com/o/oauth2/*` pages and renders a banner listing every requested scope with its service, sensitivity and meaning - before you approve. | It cannot verify who owns the client_id (the consent screen shows the verified app name). |
| Google Permission Firewall | In Protection mode, high/critical or unknown scopes pause the consent-page UI until the user cancels or explicitly chooses to continue once. The setting can be disabled in Rules. | This is a browser UI gate, not a guaranteed network-level block. A page update or a separate authorization route may evade it; it does not revoke previously granted access. |
| Automatic OAuth monitoring | The service worker matches authorization navigations, classifies scopes with the bundled catalogue, sets a badge, and records an event. | Callback URLs carrying codes/tokens are stripped and never stored; the raw URL is never persisted or synced. |
| Account sync (Premium) | With a server URL + extension key (popup → Account), detections POST to `/api/extension/events` and appear in your Security Reports. | Works fully offline without it; only sanitized URLs are transmitted; the key never leaves your browser except to your own server. |
| Warning mode | Risky third-party requests and sensitive form submissions raise a visible warning requiring review. | A warning is a warning. It is not a block and is never reported as one. |
| Protection mode | Your blocked domains are enforced with `declarativeNetRequest` rules; the bundled tracker ruleset activates. | Only requests actually prevented by DNR are reported as BLOCK. Unknown or encrypted payloads are labeled unknown, never "safe". |
| Form guard | Before submission, field **names** (never values) are inspected; third-party secret submissions are gated per mode. | Field names are a heuristic - the extension cannot read what it does not store, by design. |
| Login Safety report | On a page with a password form outside the Trusted list, Live Tab records form metadata and whether it was served/submitted over HTTPS. A correlated Google OAuth return gets a local report with requested scopes and observed sensitive request metadata. | Verdicts are `UNSAFE`, `SAFER`, or `INCONCLUSIVE`, not proof a site is malicious or safe. Main-world fetch/XHR/beacon and storage hooks are best-effort, page-controlled metadata only; values are never inspected. `SAFER` means no high-risk signal was observed, not that no data was sent. |

## Install (development)

1. Build nothing - the extension runs from source:
   ```
   extension/
   ```
2. Chrome/Edge: `chrome://extensions` → enable **Developer mode** → **Load unpacked** → select the
   `extension/` folder.
3. Firefox: `about:debugging#/runtime/this-firefox` → **Load Temporary Add-on** → `manifest.json`.

## Connect it to your account

1. In TwinTrace → **Settings → Browser extension key**, create a key (Premium required).
   The full key is shown once.
2. In the extension popup → **Account** tab, enter your TwinTrace server URL (e.g. your deployed
   API) and paste the key. **Save & verify** checks the key against your server before claiming a
   connection.
3. From then on, detected OAuth requests appear in **Security Reports** with source `extension`.

## Testing

```bash
npx playwright install chromium       # once
node scripts/test-extension.mjs
```

The login URL inspector uses known host/path patterns as hints, not identity verification; generic paths are labeled as unverified. OAuth callback destinations are distinguished from ordinary external return redirects.

The smoke test loads the unpacked extension in real headless Chromium (full `chromium` channel -
the headless shell cannot run MV3 extensions) and verifies: service worker start, popup tabs,
catalogue classification (`gmail.readonly` = high; `openid` = informational), OAuth inspection,
login-provider detection, external return-URL warnings, and the synthetic consent-page protection gate.
The gate test uses a mocked Google consent page; it is not a live Google account test. It also serves
a controlled login form and OAuth callback on loopback, verifies browser-observed requests and
metadata-only Login Safety evidence, and checks that the Live Tab renders the same persisted report.
No real account, credentials, or external OAuth request is used.

Login Safety is scoped to the active tab and kept in `chrome.storage.local`. Password form reports
record field kinds, destination host/protocol, and the user's Trusted-list status, never field values.
The main-world monitor is enabled only for an untrusted password form or a correlated OAuth return;
it records API/storage operation metadata and reports readiness separately. Browser-observed
`webRequest` evidence remains distinct from unverified page-hook events. These controls cannot see
arbitrary JavaScript activity, encrypted values, or requests outside the extension's permissions.

## Privacy

- No passwords, form values, cookies, or page text. Login Safety stores only field kinds,
  destination host/protocol, API method/destination/category metadata, and storage-operation/key
  categories; page-main-world hook events are explicitly marked unverified.
- Analysis is local; account sync is opt-in and transmits sanitized URLs only.
- History lives in `chrome.storage.local`; clear it from the popup at any time.

## Packaging for distribution

From the repository root:

```bash
cd extension && zip -r ../client/public/twintrace-extension.zip .
```

Publish the resulting zip through your own distribution channel (Chrome Web Store for automatic
updates). The repository does not ship a pre-built zip; store listings require their own review.
