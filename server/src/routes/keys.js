import { Router } from "express";

const MAX_ACTIVE_KEYS = 5;

/**
 * Extension API keys. Created in Settings, used by the premium browser
 * extension as X-TwinTrace-Key. Only a prefix is ever displayed again;
 * the full key is returned exactly once at creation time.
 */
export function createKeyRoutes({ repos, auth, entitlements }) {
  const router = Router();

  router.use(auth.requireAuth);

  router.get("/", auth.withValidation(async (req, res) => {
    res.json({ keys: repos.keys.list(req.user.id) });
  }));

  router.post("/", auth.withValidation(async (req, res) => {
    const userEntitlements = entitlements.forUser(req.user.id);
    if (!userEntitlements.premium) {
      res.status(403).json({
        error: "Extension keys require TwinTrace Premium.",
        upgradeRequired: true,
      });
      return;
    }
    const active = repos.keys.list(req.user.id);
    if (active.length >= MAX_ACTIVE_KEYS) {
      res.status(409).json({ error: `You can have at most ${MAX_ACTIVE_KEYS} active extension keys. Revoke one first.` });
      return;
    }
    const name = typeof req.body?.name === "string" && req.body.name.trim()
      ? req.body.name.trim().slice(0, 60)
      : "Browser extension";
    const key = repos.keys.create({ userId: req.user.id, name });
    res.status(201).json({ key });
  }));

  router.post("/:id/revoke", auth.withValidation(async (req, res) => {
    repos.keys.revoke(req.params.id, req.user.id);
    res.json({ ok: true });
  }));

  return router;
}
