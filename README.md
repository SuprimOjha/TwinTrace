<div align="center">

<img src="assets/twintrace-logo-white.png" alt="TwinTrace white logo" width="360">

# TwinTrace

**Know what you share. Know where it goes.**

</div>

**Know what applications can access. Understand what you share. Protect your digital identity.**

TwinTrace is a privacy platform focused on Google OAuth permission intelligence. It helps you
understand what a website's Google sign-in really requests **before** you approve it, keep review
records of the applications connected to your Google account, and - with the premium browser
extension - inspect OAuth requests while you browse.

Every assessment is evidence-based: findings are computed by a rule engine from the parameters
actually present in an authorization URL, against a scope catalogue built from Google's official
OAuth documentation. TwinTrace never generates fake security results.

- **Product site (frontend):** https://twintraceog.netlify.app
- **Architecture:** [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · **API:** [docs/API.md](docs/API.md)
- **Privacy:** [PRIVACY.md](PRIVACY.md) · **Deployment:** [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)
- **Extension:** [docs/EXTENSION.md](docs/EXTENSION.md) · **Repository audit:** [docs/AUDIT.md](docs/AUDIT.md)

---

## What TwinTrace does

### Free - the website

- **OAuth URL scanner.** Paste the Google authorization URL a site sends you to before you approve.
  TwinTrace parses it **locally** (the URL is never opened, fetched, or shared), extracts the
  authorization endpoint, client ID, redirect URI, requested scopes, response type, access type,
  prompt, `include_granted_scopes`, state, and PKCE parameters, and classifies every requested
  permission with a plain-language explanation. Callback URLs that contain authorization codes or
  tokens are detected, stripped, and never stored.
- **Google scope catalogue.** ~60 scopes across Gmail, Drive, Calendar, Contacts, Photos, Tasks,
  Sheets, Docs, Meet, YouTube, Google Cloud, Workspace Admin, AdSense and more - each with its
  data category, access type, sensitivity, capabilities, and a link to Google's documentation.
- **Explainable risk engine.** Findings state their risk level, the permission concerned, the
  reason, the potential impact, the evidence, and a recommended action. Each finding is labeled
  `verified` (derived from parameters present in the URL) or `inferred` (concluded from what is
  missing or combined). A broad Gmail permission does not score like basic email identity access;
  "Sign in with Google" is never reported as Gmail access.
- **Connected Applications.** Your own review records of apps connected to your Google account,
  with risk computed from the permissions you record. A direct link to
  [Google's official connected-apps page](https://myaccount.google.com/connections) shows the real
  grants; TwinTrace never claims complete account coverage.
- **Security Reports.** Saved assessments with full findings, JSON export, and deletion.

### Premium - the browser extension (paid)

- Detects Google OAuth authorization pages while you browse, classifies the requested scopes
  locally, and shows a warning banner **before** you approve.
- Monitoring / Warning / Protection modes with user-configured trusted and blocked domains
  (blocked domains are enforced with `declarativeNetRequest` - a request must actually be
  prevented before the UI reports BLOCK).
- Detects sensitive form submissions leaving for third parties (parameter names only - raw values
  are never read or stored).
- History of detections, warnings, verified blocks, and your decisions. OAuth detections can sync
  to your account's Security Reports with a per-account extension key.

The extension is optional: the website is fully usable without it.

---

## Product principles

1. **Evidence, not guesses.** Every finding carries its evidence. Unknown scopes are reported as
   unknown. Absence of findings never means an application is safe.
2. **Permissions are not behavior.** A finding describes what a permission *could* allow - never a
   claim that an application misuses data.
3. **Minimal access for TwinTrace itself.** No Gmail scopes, no inbox reading, no Google passwords,
   no browser cookies. The optional Google account connection uses only `openid email profile`.
4. **Local analysis stays local.** The scanner and the extension classify in your browser. Only
   sanitized assessments (never raw secrets) are stored or synced, and only when you ask.
5. **Honest boundaries.** Where a capability is not implemented or a payment provider is not
   configured, the UI says so instead of pretending.

## Quick start

Requirements: Node.js 22.5+.

```bash
npm install
npm run build          # builds the client into client/dist
npm start              # Express API on http://127.0.0.1:4000 (serves the built client)
npm run dev            # API + Vite dev server with hot reload
```

Then register an account at http://127.0.0.1:4000 and start scanning. The SQLite database is
created and migrated automatically.

### Tests

```bash
npm test               # unit + integration (server API, isolation, entitlements)
npm run test:e2e       # Playwright end-to-end flows
npm run test:all       # everything
npx playwright install chromium   # once, before e2e tests
node scripts/test-extension.mjs   # extension smoke test in real Chromium
```

The differential experiment engine and the Authentication Lab (simulated OAuth provider, magic
links, OTP, passkeys, SSO - all against local `.test` fixtures) are preserved as development and
testing capabilities with their own test suites, but are intentionally not part of the primary
product navigation.

## Repository layout

```
client/            React 19 + Vite SPA (light theme, blue accents)
  src/pages/       Overview, ScanOAuth, ConnectedApps, SecurityReports, Upgrade, Settings
extension/         MV3 extension (service worker, content scripts, popup, DNR rules)
server/
  src/oauth/       Scope catalogue, URL parser, risk engine (single source of truth)
  src/routes/      auth, scans, apps, overview, subscription, extension, keys, account
  src/engine/      Preserved differential experiment engine (Playwright, .test fixtures)
  src/fixtures/    Local simulated auth flows for the engine and lab
  src/db/          node:sqlite adapter + SQL migrations (PostgreSQL path documented)
scripts/           gen-catalogue.mjs (syncs catalogue to extension), test-extension.mjs
docs/              Architecture, API, deployment, extension, audit
```

## Deployment

The frontend and backend deploy **separately**:

- **Frontend:** Netlify (static SPA). Set `VITE_API_URL` to your backend URL.
- **Backend:** any Node host - `render.yaml` (Render) and a `Dockerfile` are included. Netlify's
  static hosting cannot run the Express API.
- **Payments:** optional. Set `STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`, `STRIPE_PRICE_ID`
  server-side to enable upgrades. Without them, checkout answers `501` and nothing is faked.

See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

## Visual assets

### Brand assets

The repository includes these logo variants:

| Asset | Preview |
|---|---|
| Primary logo | ![TwinTrace logo](assets/twintrace-logo.png) |
| White logo | ![TwinTrace white logo](assets/twintrace-logo-white.png) |
| Cluster mark | ![TwinTrace cluster logo](assets/cluster_logo.png) |
| SVG logo | [View twintrace-logo.svg](assets/twintrace-logo.svg) |

### Screenshots from the earlier interface

The following screenshots are preserved in the repository from the earlier controlled differential-testing build. They are historical project assets, not screenshots of the current OAuth-focused interface.

<details>
<summary>View archived interface screenshots</summary>

**Landing page**

![Earlier TwinTrace landing page](docs/screenshots/landing.png)

**Dashboard**

![Earlier TwinTrace dashboard](docs/screenshots/dashboard.png)

**Authentication Lab**

![Earlier TwinTrace Authentication Lab](docs/screenshots/auth-lab.png)

**OAuth scenario detail**

![Earlier TwinTrace OAuth scenario detail](docs/screenshots/lab-oauth-detail.png)

**Experiment result**

![Earlier TwinTrace experiment result](docs/screenshots/experiment-result.png)

**Experiment history**

![Earlier TwinTrace history](docs/screenshots/history.png)

**Reports**

![Earlier TwinTrace reports](docs/screenshots/reports.png)

</details>

## Known limitations

- The OAuth scanner analyzes the request URL, not the application behind it. It cannot see what an
  app does *after* you approve, and it cannot verify a client_id's owner (the consent screen itself
  shows the app's verified name).
- The connected-applications review records what **you** record (or what the extension detects);
  TwinTrace does not read your Google account's grant list and does not claim complete coverage.
- The catalogue is generated from Google's public documentation; Google may add or deprecate
  scopes at any time, and unrecognized scopes are reported honestly as unknown.
- Payments require server-side Stripe configuration; the bundled code verifies webhooks with
  HMAC signatures and never trusts the frontend.
- The differential experiment engine needs Playwright's Chromium (`npx playwright install chromium`).
- PostgreSQL support is documented as a migration path; the default persistence is SQLite.

## Security disclosures and history

Commit history in this repository has been normalized to a single account-attributed identity
(a GitHub noreply address). Code provenance questions should be raised through repository issues.
