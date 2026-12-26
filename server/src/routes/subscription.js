import { Router } from "express";
import { createHmac, timingSafeEqual } from "node:crypto";

const PRICE_CENTS = 490; // TwinTrace Premium - $4.90/month

/**
 * Subscription and billing endpoints.
 *
 * Payment provider integration is Stripe-compatible through their REST API
 * using only node's built-in fetch (no SDK dependency). When STRIPE_SECRET_KEY
 * is not configured the endpoints respond honestly that billing is not
 * available - the platform never fakes a successful payment.
 */
export function createSubscriptionRoutes({ repos, auth, entitlements, config }) {
  const router = Router();

  // ---- Stripe webhook ---------------------------------------------------------
  // Registered BEFORE the session-auth middleware: webhooks authenticate via
  // their signature, never via user cookies. The route is mounted with
  // express.raw() at app level so req.body holds the exact bytes Stripe signed.
  async function webhookHandler(req, res) {
    const secret = config.stripe?.webhookSecret;
    const signatureHeader = req.get("stripe-signature");
    const rawBody = Buffer.isBuffer(req.body)
      ? req.body.toString("utf8")
      : typeof req.body === "string"
        ? req.body
        : JSON.stringify(req.body ?? {});

    if (!secret || !signatureHeader) {
      res.status(503).json({ error: "Webhooks are not configured on this deployment." });
      return;
    }

    const parts = Object.fromEntries(
      signatureHeader.split(",").map((kv) => {
        const [k, v] = kv.split("=");
        return [k.trim(), v];
      })
    );
    const timestamp = parts.t;
    const provided = parts.v1;
    if (!timestamp || !provided) {
      res.status(400).json({ error: "Malformed signature header." });
      return;
    }
    // Reject replays older than 5 minutes.
    if (Math.abs(Date.now() / 1000 - Number(timestamp)) > 300) {
      res.status(400).json({ error: "Signature timestamp outside tolerance." });
      return;
    }
    const expected = createHmac("sha256", secret).update(`${timestamp}.${rawBody}`).digest("hex");
    const a = Buffer.from(expected);
    const b = Buffer.from(provided);
    if (a.length !== b.length || !timingSafeEqual(a, b)) {
      res.status(400).json({ error: "Signature verification failed." });
      return;
    }

    let event;
    try {
      event = JSON.parse(rawBody);
    } catch {
      res.status(400).json({ error: "Invalid payload." });
      return;
    }

    const userIdFrom = (object) =>
      object?.metadata?.twintrace_user_id || object?.client_reference_id || null;

    switch (event.type) {
      case "checkout.session.completed": {
        const session = event.data?.object ?? {};
        const userId = userIdFrom(session);
        if (userId) {
          repos.billing.setPlan({
            userId,
            plan: "premium",
            status: "active",
            provider: "stripe",
            providerCustomerId: session.customer ?? null,
            providerSubscriptionId: session.subscription ?? null,
            currentPeriodEnd: null,
          });
          repos.billing.addHistory({
            userId,
            type: "payment",
            description: "TwinTrace Premium subscription started",
            amountCents: session.amount_total ?? PRICE_CENTS,
            currency: session.currency ?? "usd",
            provider: "stripe",
            providerRef: session.id ?? null,
          });
        }
        break;
      }
      case "customer.subscription.updated":
      case "customer.subscription.deleted": {
        const subscription = event.data?.object ?? {};
        const existing = repos.billing.findByProviderSubscription(subscription.id) ??
          (subscription.customer ? repos.billing.findByProviderCustomer(subscription.customer) : null);
        if (existing) {
          const active = subscription.status === "active" && event.type !== "customer.subscription.deleted";
          repos.billing.setPlan({
            userId: existing.user_id,
            plan: active ? "premium" : "free",
            status: subscription.status ?? "canceled",
            provider: "stripe",
            providerCustomerId: existing.provider_customer_id,
            providerSubscriptionId: subscription.id,
            currentPeriodEnd: subscription.current_period_end ? subscription.current_period_end * 1000 : null,
          });
          repos.billing.addHistory({
            userId: existing.user_id,
            type: "subscription_change",
            description: `Subscription status changed to ${subscription.status ?? "unknown"}`,
            provider: "stripe",
            providerRef: subscription.id ?? null,
          });
        }
        break;
      }
      default:
        break; // Unhandled event types are acknowledged silently.
    }

    res.json({ received: true });
  }

  router.post("/billing/webhook", webhookHandler);

  // Everything below requires an authenticated session.
  router.use(auth.requireAuth);

  router.get("/", auth.withValidation(async (req, res) => {
    const userEntitlements = entitlements.forUser(req.user.id);
    const subscription = repos.billing.getSubscription(req.user.id);
    res.json({
      plan: userEntitlements.plan,
      premium: userEntitlements.premium,
      status: subscription?.status ?? "active",
      entitlements: userEntitlements,
      currentPeriodEnd: userEntitlements.currentPeriodEnd,
      paymentProviderConfigured: Boolean(config.stripe?.secretKey),
      priceCents: PRICE_CENTS,
    });
  }));

  router.get("/billing/history", auth.withValidation(async (req, res) => {
    res.json({ items: repos.billing.history(req.user.id) });
  }));

  router.post("/billing/checkout", auth.withValidation(async (req, res) => {
    if (!config.stripe?.secretKey || !config.stripe?.priceId) {
      res.status(501).json({
        error:
          "Payments are not configured on this TwinTrace deployment. Subscription upgrades require STRIPE_SECRET_KEY and STRIPE_PRICE_ID to be set server-side.",
        paymentProviderConfigured: false,
      });
      return;
    }

    const origin = req.headers.origin || `${req.protocol}://${req.get("host")}`;
    const params = new URLSearchParams();
    params.set("mode", "subscription");
    params.set("line_items[0][price]", config.stripe.priceId);
    params.set("line_items[0][quantity]", "1");
    params.set("success_url", `${origin}/app/upgrade?checkout=success`);
    params.set("cancel_url", `${origin}/app/upgrade?checkout=cancelled`);
    params.set("client_reference_id", req.user.id);
    params.set("metadata[twintrace_user_id]", req.user.id);
    params.set("customer_email", req.user.email);

    const response = await fetch("https://api.stripe.com/v1/checkout/sessions", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${config.stripe.secretKey}`,
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: params.toString(),
    });
    const data = await response.json().catch(() => null);
    if (!response.ok || !data?.url) {
      console.error("[billing] checkout session creation failed");
      res.status(502).json({ error: "Payment provider rejected the checkout request. No payment was taken." });
      return;
    }
    res.json({ checkoutUrl: data.url, sessionId: data.id });
  }));

  return router;
}
