import { useEffect, useRef, useState } from "react";
import { WarnBanner } from "../components/ui.jsx";
import { BOOKMARKLET_URL } from "../lib/bookmarklet.js";

const PLAN_STORAGE_KEY = "twintrace_plan_v1";

const PLANS = [
  {
    id: "starter",
    name: "Starter",
    monthlyPrice: 0,
    yearlyPrice: 0,
    tagline: "For students and personal privacy checks.",
    features: [
      "Up to 3 audit projects",
      "Built-in 4-run signup & login tests",
      "Browser Permission Inspector",
      "JSON report downloads"
    ]
  },
  {
    id: "pro",
    name: "Pro Auditor",
    monthlyPrice: 19,
    yearlyPrice: 15,
    popular: true,
    tagline: "For developers and security researchers.",
    features: [
      "Unlimited audit projects & history",
      "Server-flow + Browser-flow comparison",
      "PDF & JSON compliance reports",
      "Browser extension sync & priority queue"
    ]
  },
  {
    id: "team",
    name: "Team Compliance",
    monthlyPrice: 79,
    yearlyPrice: 64,
    tagline: "For QA teams and privacy audits at scale.",
    features: [
      "Up to 10 team seats",
      "Automated CI/CD privacy regression checks",
      "Custom approved-destination policies",
      "Dedicated audit logs & support"
    ]
  }
];

function loadSavedPlan() {
  try {
    return localStorage.getItem(PLAN_STORAGE_KEY) || "starter";
  } catch {
    return "starter";
  }
}

export default function Billing() {
  const [yearly, setYearly] = useState(true);
  const [currentPlan, setCurrentPlan] = useState(loadSavedPlan);
  const [checkoutPlan, setCheckoutPlan] = useState(null);
  const [cardLast4, setCardLast4] = useState("4242");
  const [successMessage, setSuccessMessage] = useState("");
  const [copied, setCopied] = useState(false);
  const bookmarkletRef = useRef(null);

  useEffect(() => {
    if (bookmarkletRef.current) {
      bookmarkletRef.current.setAttribute("href", BOOKMARKLET_URL);
    }
  }, []);

  async function copyBookmarklet() {
    try {
      await navigator.clipboard.writeText(BOOKMARKLET_URL);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      setCopied(false);
    }
  }

  function confirmUpgrade(event) {
    event.preventDefault();
    if (!checkoutPlan) return;
    try {
      localStorage.setItem(PLAN_STORAGE_KEY, checkoutPlan.id);
    } catch {
      /* ignore storage error */
    }
    setCurrentPlan(checkoutPlan.id);
    setSuccessMessage(`Switched to ${checkoutPlan.name} (demo mode).`);
    setCheckoutPlan(null);
  }

  return (
    <div>
      <div className="page-head">
        <div>
          <h1>Plans &amp; Billing</h1>
          <p className="lead">
            Choose a plan for your privacy audits. Upgrade anytime as your testing grows.
          </p>
        </div>
        <div className="inline-actions" data-tour="billing-toggle">
          <button
            type="button"
            className={`btn btn-sm ${!yearly ? "btn-primary" : "btn-ghost"}`}
            onClick={() => setYearly(false)}
          >
            Monthly
          </button>
          <button
            type="button"
            className={`btn btn-sm ${yearly ? "btn-primary" : "btn-ghost"}`}
            onClick={() => setYearly(true)}
          >
            Yearly (Save 20%)
          </button>
        </div>
      </div>

      <WarnBanner>
        <b>Demo checkout (illustrative prices only):</b> Prices displayed below are illustrative
        placeholders for previewing the billing UI — no real money is charged here. Connect Stripe
        or Razorpay keys when you are ready to accept live payments.
      </WarnBanner>

      {successMessage && <div className="banner banner-info">{successMessage}</div>}

      <div className="grid grid-3" data-tour="billing-plans">
        {PLANS.map((plan) => {
          const price = yearly ? plan.yearlyPrice : plan.monthlyPrice;
          const isCurrent = currentPlan === plan.id;
          return (
            <div
              key={plan.id}
              className="card"
              style={{
                display: "flex",
                flexDirection: "column",
                borderColor: plan.popular ? "var(--primary)" : undefined,
                borderWidth: plan.popular ? 2 : 1
              }}
            >
              <div className="inline-actions" style={{ justifyContent: "space-between", marginBottom: 8 }}>
                <h2 style={{ margin: 0 }}>{plan.name}</h2>
                {isCurrent ? (
                  <span className="badge badge-pass">Current plan</span>
                ) : plan.popular ? (
                  <span className="badge badge-cyan">Most popular</span>
                ) : null}
              </div>
              <p className="small muted">{plan.tagline}</p>
              <div style={{ margin: "14px 0 18px" }}>
                <span style={{ fontSize: 38, fontWeight: 600, color: "var(--ink)" }}>${price}</span>
                <span className="small muted"> / month</span>
              </div>
              <ul style={{ margin: "0 0 22px", paddingLeft: 18, display: "grid", gap: 8, fontSize: 14, flex: 1 }}>
                {plan.features.map((feat) => (
                  <li key={feat}>{feat}</li>
                ))}
              </ul>
              <button
                type="button"
                className={`btn btn-block ${isCurrent ? "btn-ghost" : "btn-primary"}`}
                disabled={isCurrent}
                onClick={() => {
                  setSuccessMessage("");
                  setCheckoutPlan(plan);
                }}
              >
                {isCurrent ? "Active" : price === 0 ? "Switch to Starter" : `Upgrade to ${plan.name}`}
              </button>
            </div>
          );
        })}
      </div>

      <div className="card" style={{ marginTop: 22 }} data-tour="billing-bookmarklet">
        <div className="inline-actions" style={{ justifyContent: "space-between", alignItems: "center" }}>
          <div>
            <h2 style={{ margin: 0 }}>Use Without Downloading (1-Click Bookmarklet)</h2>
            <p className="small muted" style={{ marginTop: 6, maxWidth: 640 }}>
              No ZIP file needed. Drag the blue button below to your browser&apos;s{" "}
              <strong>Bookmarks Bar</strong>, then click it on any sign-in page (like Guardio) or
              Google login page to inspect it instantly. Works in Chrome, Edge, Brave, Firefox, and Safari.
            </p>
          </div>
          <div className="inline-actions">
            <a
              ref={bookmarkletRef}
              href="#bookmarklet"
              className="btn btn-primary"
              title="Drag me to your Bookmarks Bar"
              onClick={(e) => {
                e.preventDefault();
                copyBookmarklet();
              }}
            >
              TwinTrace Inspect
            </a>
            <button type="button" className="btn btn-ghost" onClick={copyBookmarklet}>
              {copied ? "Copied!" : "Copy Bookmarklet"}
            </button>
          </div>
        </div>
      </div>

      <div className="card" style={{ marginTop: 18 }} data-tour="billing-extension">
        <div className="inline-actions" style={{ justifyContent: "space-between", alignItems: "center" }}>
          <div>
            <h2 style={{ margin: 0 }}>Browser Extension (All Browsers)</h2>
            <p className="small muted" style={{ marginTop: 6, maxWidth: 640 }}>
              Works in Google Chrome, Microsoft Edge, Brave, Opera, and Mozilla Firefox. Checks
              both normal sign-in pages (like Guardio) and Google login links right in your browser.
            </p>
          </div>
          {currentPlan === "pro" || currentPlan === "team" ? (
            <a
              href="/twintrace-extension.zip"
              download="twintrace-extension.zip"
              className="btn btn-primary"
            >
              Download Extension (.zip)
            </a>
          ) : (
            <button
              type="button"
              className="btn btn-soft"
              onClick={() => {
                setSuccessMessage("");
                setCheckoutPlan(PLANS[1]);
              }}
            >
              Unlock with Pro Auditor
            </button>
          )}
        </div>
        <p className="small muted" style={{ marginTop: 12, marginBottom: 0 }}>
          <strong>How to install:</strong> Unzip the downloaded file, open{" "}
          <code>chrome://extensions</code> (or <code>edge://extensions</code> /{" "}
          <code>about:debugging</code> in Firefox), enable Developer mode, and load the folder.
        </p>
      </div>

      {checkoutPlan && (
        <div className="onboarding-backdrop" role="dialog" aria-modal="true" aria-labelledby="checkout-title">
          <div className="onboarding-dialog card">
            <span className="badge badge-cyan">Demo Subscription Checkout</span>
            <h2 id="checkout-title" style={{ marginTop: 10 }}>
              {checkoutPlan.name} (${yearly ? checkoutPlan.yearlyPrice : checkoutPlan.monthlyPrice}/mo)
            </h2>
            <p className="small muted" style={{ marginBottom: 16 }}>
              Simulated payment preview. No real card is billed.
            </p>
            <form onSubmit={confirmUpgrade}>
              <div className="field">
                <label htmlFor="demo-card">Test card number (last 4 digits)</label>
                <input
                  id="demo-card"
                  value={cardLast4}
                  onChange={(e) => setCardLast4(e.target.value.slice(0, 4))}
                  maxLength={4}
                  required
                />
              </div>
              <div className="onboarding-actions">
                <button type="submit" className="btn btn-primary">
                  Confirm subscription
                </button>
                <button type="button" className="btn btn-ghost" onClick={() => setCheckoutPlan(null)}>
                  Cancel
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
