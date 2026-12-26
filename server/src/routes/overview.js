import { Router } from "express";

/**
 * Workspace overview. Every number comes from records the user actually
 * created - no fabricated counts, no invented findings.
 */
export function createOverviewRoutes({ repos, auth, config }) {
  const router = Router();

  router.use(auth.requireAuth);

  router.get("/", auth.withValidation(async (req, res) => {
    const userId = req.user.id;
    const appCounts = repos.apps.counts(userId);
    const scanCounts = repos.scans.counts(userId);

    res.json({
      apps: appCounts,
      scans: {
        total: scanCounts.total,
        highRisk: scanCounts.highRisk,
        byLevel: scanCounts.byLevel,
      },
      recentScans: repos.scans.recent(userId, 5).map((scan) => ({
        id: scan.id,
        host: scan.host,
        provider: scan.provider,
        overallLevel: scan.overallLevel,
        summary: scan.summary,
        createdAt: scan.createdAt,
      })),
      permissionChanges: repos.apps.recentPermissionChanges(userId, 5),
      googleConnection: {
        // Honest state: Google account connection is implemented only when
        // GOOGLE_CLIENT_ID is configured, and it uses minimal identity
        // permissions (openid email profile) - never Gmail scopes.
        connected: false,
        available: Boolean(config.googleOAuth?.clientId),
        scopesWhenConnected: ["openid", "email", "profile"],
      },
    });
  }));

  return router;
}
