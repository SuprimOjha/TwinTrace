import { Router } from "express";

/**
 * Account deletion (privacy requirement, spec section 12).
 * Deletes every record that belongs to the user across all tables, then the
 * account itself and its sessions. The operation is irreversible.
 */
export function createAccountRoutes({ database, repos, auth }) {
  const router = Router();

  router.use(auth.requireAuth);

  router.delete("/", auth.withValidation(async (req, res) => {
    if (req.body?.confirm !== "DELETE") {
      res.status(400).json({
        error: 'Account deletion requires { "confirm": "DELETE" } in the request body.',
      });
      return;
    }
    const userId = req.user.id;

    database.transaction(() => {
      // Feature tables owned by this user.
      database.run("DELETE FROM oauth_scans WHERE user_id = ?", userId);
      database.run("DELETE FROM connected_apps WHERE user_id = ?", userId);
      database.run("DELETE FROM billing_history WHERE user_id = ?", userId);
      database.run("DELETE FROM subscriptions WHERE user_id = ?", userId);
      database.run("DELETE FROM api_keys WHERE user_id = ?", userId);
      database.run("DELETE FROM privacy_guard_scans WHERE user_id = ?", userId);
      database.run("DELETE FROM privacy_guard_settings WHERE user_id = ?", userId);
      database.run("DELETE FROM validation_entries WHERE user_id = ?", userId);
      // Core tables (experiments reference projects).
      database.run("DELETE FROM experiments WHERE user_id = ?", userId);
      database.run("DELETE FROM projects WHERE user_id = ?", userId);
      database.run("DELETE FROM sessions WHERE user_id = ?", userId);
      database.run("DELETE FROM users WHERE id = ?", userId);
    });

    res.json({ ok: true, deleted: true });
  }));

  return router;
}
