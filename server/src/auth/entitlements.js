const FREE_SCAN_LIMIT_DEFAULT = 10;

/**
 * Server-side entitlement model. The client receives this object but the
 * server independently enforces every flag - frontend checks are advisory.
 */
export function getEntitlements(subscription) {
  const notExpired =
    !subscription?.current_period_end ||
    subscription.current_period_end > Date.now();
  const premium = subscription?.plan === "premium" && subscription?.status === "active" && notExpired;

  return {
    plan: premium ? "premium" : "free",
    premium,
    features: {
      oauthUrlScanner: true, // free
      basicScopeExplanations: true, // free
      savedScanReports: true, // free: capped
      connectedAppRecords: true, // free
      extensionAccess: premium,
      automaticOauthMonitoring: premium,
      advancedProtectionControls: premium,
      detailedSecurityHistory: premium,
      advancedReports: premium,
    },
    limits: {
      savedScanReports: premium ? 200 : Number(process.env.FREE_SCAN_LIMIT || FREE_SCAN_LIMIT_DEFAULT),
    },
    currentPeriodEnd: subscription?.current_period_end ?? null,
  };
}

export function createEntitlements({ repos }) {
  return {
    forUser(userId) {
      const subscription = repos.billing.ensureSubscription(userId);
      return getEntitlements(subscription);
    },
    // Express middleware: 403 with upgradeRequired when not premium.
    requirePremium() {
      return (req, res, next) => {
        const entitlements = this.forUser(req.user.id);
        if (!entitlements.premium) {
          res.status(403).json({
            error: "This feature requires a TwinTrace Premium subscription.",
            upgradeRequired: true,
          });
          return;
        }
        req.entitlements = entitlements;
        next();
      };
    },
  };
}
