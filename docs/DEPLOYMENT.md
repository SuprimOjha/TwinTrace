# Deploying TwinTrace

TwinTrace deploys as **two independent services**. Netlify's static hosting cannot run the
Express API - do not point the product at a static deploy and expect scans to save.

## 1. Frontend (Netlify)

`netlify.toml` builds `client/` and publishes `client/dist` with an SPA fallback.

1. Connect the repository to Netlify (build command `npm run build`, publish `client/dist`,
   Node 22).
2. Set the environment variable **`VITE_API_URL`** to your backend's API base, e.g.
   `https://twintrace-api.example.com/api`. Without it the app assumes same-origin `/api`, which
   only works when the backend serves the built client itself.
3. Deploy. Register an account, and the workspace connects to the backend.

## 2. Backend

Pick one:

**Render (included):** `render.yaml` defines a Docker web service with a persistent disk and
auto-generated session secrets. `Dashboard → New → Blueprint`, then set the `sync: false` env vars
you want (Stripe, Google client id).

**Docker anywhere:**
```bash
docker build -t twintrace-api .
docker run -p 4000:4000 \
  -e NODE_ENV=production \
  -e SESSION_SECRET=$(openssl rand -hex 32) \
  -e IDP_SIGNING_SECRET=$(openssl rand -hex 32) \
  -v twintrace-data:/var/lib/twintrace \
  twintrace-api
```

**Bare Node 22:**
```bash
npm install --omit=dev
NODE_ENV=production npm start        # serves API + built client from client/dist
```

### Environment variables

See `.env.example` for the full list. Highlights:

| Variable | Purpose |
| --- | --- |
| `SESSION_SECRET`, `IDP_SIGNING_SECRET` | Server-side secrets (required in production, or sessions reset on restart). |
| `DB_PATH` | SQLite file location. Mount a persistent volume (Render disk `/var/lib/twintrace`). |
| `VITE_API_URL` (frontend build) | Backend API base for the SPA. |
| `STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`, `STRIPE_PRICE_ID` | Optional. Enables the upgrade flow. Without them checkout answers `501`. |
| `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` | Optional. Minimal identity connection (`openid email profile` only). |
| `SCAN_RATE_WINDOW_MS`, `SCAN_RATE_MAX` | Scan API rate limiting. |

Production mode requires HTTPS for the session cookie - terminate TLS at your platform's proxy.

## 3. Stripe webhook (when billing is enabled)

1. Create a monthly price for Premium and copy its `price_...` id into `STRIPE_PRICE_ID`.
2. Add an endpoint pointing to `https://<your-api>/api/subscription/billing/webhook`.
3. Subscribe it to `checkout.session.completed`, `customer.subscription.updated`,
   `customer.subscription.deleted`.
4. Copy the signing secret into `STRIPE_WEBHOOK_SECRET`.

The webhook verifies Stripe's HMAC signature with `timingSafeEqual` and rejects replays older than
5 minutes. Premium entitlement is only ever granted server-side.

## 4. Database

Default persistence is SQLite (WAL) - a single file, safe for single-instance deployments.

**PostgreSQL migration path.** The data-access wrapper (`server/src/db/index.js`) mirrors the
better-sqlite3 surface (`run/get/all/exec/transaction`) precisely so a PostgreSQL adapter can be
substituted without touching repositories. Migration plan:

1. Implement `openDatabase()` against `postgres` (or `pg`) with prepared-statement equivalents.
2. Translate the SQL in `server/src/db/migrations/*.sql` (types: `TEXT→TEXT`, `INTEGER→BIGINT`,
   `AUTOINCREMENT`-free ids are already UUID-style text; add `ON DELETE CASCADE` as written).
3. Keep `schema_migrations` semantics; run the same numbered files.
4. Set `DATABASE_URL` in the adapter and deploy behind a feature flag; SQLite files can be moved
   with any standard migration tooling (data volumes are small).

## 5. Checks after deploy

- `GET /health` returns `{"status":"ok"}`.
- Register → login → `GET /api/overview` returns honest zero-state counts.
- The scanner page works even if the backend is unreachable (local engine) - saving a report then
  shows an explicit "backend not connected" message instead of pretending.
- If billing configured: `/app/upgrade` shows a working checkout button; otherwise it explains
  that payments are not configured.
