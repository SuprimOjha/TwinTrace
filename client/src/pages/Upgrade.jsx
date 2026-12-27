import { useEffect, useState } from "react";
import { api, formatDateTime } from "../api.js";
import { useAuth } from "../AuthContext.jsx";
import { Spinner, EmptyState, ErrorBanner } from "../components/ui.jsx";

const FREE_FEATURES = [
  "Manual OAuth URL scanner (fully local, works offline)",
  "Plain-language explanations for every recognized Google permission",
  "Saved security reports (up to 10)",
  "Connected-application records with risk assessment",
  "Basic workspace dashboard",
];

const PREMIUM_FEATURES = [
  "Browser extension (Chrome, Edge, Firefox) with live OAuth consent inspection",
  "Automatic OAuth monitoring while you browse",
  "Warning and protection modes with trusted/blocked domains",
  "Detailed protection history: detections, warnings, verified blocks, decisions",
  "Advanced reports and unlimited saved scan reports",
];

export default function Upgrade() {
  const { premium, refreshPremium } = useAuth();
  const [subscription, setSubscription] = useState(null);
  const [history, setHistory] = useState(null);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    Promise.all([api.subscription(), api.billingHistory()])
      .then(([sub, hist]) => {
        setSubscription(sub);
        setHistory(hist.items);
      })
      .catch((err) => setError(err.message));
  }, []);

  async function startCheckout() {
    setBusy(true);
    setError(null);
    try {
      const result = await api.startCheckout();
      if (result?.checkoutUrl) {
        window.location.href = result.checkoutUrl;
        return;
      }
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  if (error && !subscription) {
    return (
      <div>
        <div className="page-head"><div><h1>Upgrade to Premium</h1></div></div>
        <div className="banner banner-error">{error}</div>
      </div>
    );
  }
  if (!subscription) return <Spinner />;

  const configured = subscription.paymentProviderConfigured;

  return (
    <div>
      <div className="page-head">
        <div>
          <h1>Upgrade to Premium</h1>
          <p className="lead">
            The website is free. Premium adds the browser extension that watches OAuth requests
            while you browse and gives you control over what happens before you approve.
          </p>
        </div>
        <span className={`badge ${premium ? "badge-pass" : "badge-neutral"}`}>
          Current plan: {subscription.plan}
        </span>
      </div>

      <div className="grid grid-2">
        <div className="card">
          <h2>Free</h2>
          <p className="lead"><strong>$0</strong></p>
          <ul className="check-list">
            {FREE_FEATURES.map((f) => <li key={f}>{f}</li>)}
          </ul>
          <p className="small muted" style={{ marginTop: 12 }}>
            Everything you need to inspect an authorization URL before approving it.
          </p>
        </div>

        <div className="card card-featured">
          <h2>Premium</h2>
          <p className="lead"><strong>${(subscription.priceCents / 100).toFixed(2)}</strong> / month</p>
          <ul className="check-list">
            {PREMIUM_FEATURES.map((f) => <li key={f}>{f}</li>)}
          </ul>
          {premium ? (
            <div className="banner banner-info" style={{ marginTop: 12 }}>
              You are on Premium. Thank you for supporting honest security tooling.
              {subscription.currentPeriodEnd
                ? ` Current period ends ${formatDateTime(subscription.currentPeriodEnd)}.`
                : ""}
            </div>
          ) : configured ? (
            <button className="btn btn-primary" style={{ marginTop: 12 }} onClick={startCheckout} disabled={busy}>
              {busy ? "Redirecting…" : `Upgrade for $${(subscription.priceCents / 100).toFixed(2)}/month`}
            </button>
          ) : (
            <div className="banner banner-warn" style={{ marginTop: 12 }}>
              <strong>Payments are not configured on this deployment.</strong> Subscription checkout
              requires the TwinTrace backend to run with STRIPE_SECRET_KEY, STRIPE_WEBHOOK_SECRET and
              STRIPE_PRICE_ID set server-side. Nothing on this page can fake a purchase - when
              payments are enabled, upgrades are verified by the backend before Premium activates.
            </div>
          )}
        </div>
      </div>

      <div className="card" style={{ marginTop: 18 }}>
        <h2>Billing history</h2>
        {history === null ? (
          <p className="small muted">Loading…</p>
        ) : history.length === 0 ? (
          <p className="small muted">No billing events yet. Records appear here after your first payment.</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr><th>Date</th><th>Type</th><th>Description</th><th>Amount</th></tr>
              </thead>
              <tbody>
                {history.map((item) => (
                  <tr key={item.id}>
                    <td className="small muted">{formatDateTime(item.occurredAt)}</td>
                    <td>{item.type}</td>
                    <td>{item.description}</td>
                    <td>
                      {item.amountCents != null
                        ? `${(item.amountCents / 100).toFixed(2)} ${(item.currency || "usd").toUpperCase()}`
                        : "-"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="card" style={{ marginTop: 18 }}>
        <h2>How the premium extension works</h2>
        <div className="grid grid-3">
          <div className="feature-card">
            <h3>Observe</h3>
            <p>When you open a Google authorization page, the extension reads the request URL locally and classifies every requested permission.</p>
          </div>
          <div className="feature-card">
            <h3>Explain</h3>
            <p>Before you approve, it shows what the application could access - using the same classification engine as this website.</p>
          </div>
          <div className="feature-card">
            <h3>Protect</h3>
            <p>Warning mode alerts you on risky requests. Protection mode can block requests to domains you mark as blocked. A warning is a warning; only verified enforcement is reported as a block.</p>
          </div>
        </div>
        <p className="small muted">
          The extension runs locally, never collects Google passwords or cookies, and syncs only
          anonymized OAuth assessments into your security history.
        </p>
      </div>
    </div>
  );
}
