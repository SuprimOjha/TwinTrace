# TwinTrace

TwinTrace is a controlled privacy-flow experiment for a built-in signup demo.
It varies synthetic email and phone values across isolated browser sessions,
captures requests, and reports observable differences. It is a prototype, not
a general-purpose website scanner or a guarantee that an application is safe.

## Current scope

- Three built-in variants: `leaky`, `fixed`, and `noisy`.
- Four isolated runs: A1 baseline, A2 repeatability, B email change, and C phone
  change.
- Captured JSON body fields are compared across destination, path, and field.
- Email-dependent traffic is approved only for `mail.test`; phone-dependent
  traffic only for `sms.test`.
- The browser runner allows the local demo and fulfills the reserved `.test`
  destinations. Unexpected destinations are blocked.

The current prototype has no user accounts, project workspace, persistent run
history, or report export. Its web page is the controlled signup fixture; the
comparison APIs are served separately by Express.

## Architecture

```mermaid
flowchart LR
  UI[React + Vite signup fixture] --> API[Express API]
  API --> Runner[Playwright isolated contexts]
  Runner --> Demo[Built-in signup variants]
  Runner --> Capture[Intercepted request records]
  Capture --> Compare[Four-run differential comparison]
  Compare --> Result[PASS / FAIL / CANNOT DECIDE]
```

## Run locally

Requirements: Node.js 20 or newer.

```sh
npm install
npx playwright install chromium
npm run dev
```

Vite serves the controlled demo at `http://127.0.0.1:5173`; the API listens at
`http://127.0.0.1:4000`. The server can be started separately with
`npm start --workspace=server`. Run the backend tests with
`npm test --workspace=server` and build the frontend with
`npm run build --workspace=client`.

The API includes `POST /api/capture`, `POST /api/runs`, and `POST /api/compare`.
Each accepts a JSON `version` of `leaky`, `fixed`, or `noisy`.

## Safety and limitations

Only the bundled controlled application is tested. Runs use synthetic `.test`
values, block service workers, close WebSockets, and intercept outbound
requests. No arbitrary URL testing or real third-party destinations are part
of the supported workflow.

TwinTrace detects observable request-field differences and a small set of
direct representations. Stable encryption or other transformations may evade
detection; random behavior can make an experiment inconclusive. A dependency
is evidence of changed behavior, not proof of malicious intent. A PASS means
only that no unapproved dependency was observed in these scenarios.
