import { useState } from "react";
import { api } from "../api.js";
import { ErrorBanner, InfoBanner } from "../components/ui.jsx";

const DEFAULT_PLANS = [
  {
    name: "Pro",
    tier: "pro",
    monthlyPrice: 20,
    annualPrice: 180,
    includedSeats: 1,
    extraSeatPrice: 15,
    storageLimit: "50 GB",
    usageLimit: "10,000 events/mo",
    extraChargesNote: "Additional seats billed at $15/user/month.",
    renewalConditions: "Auto-renews annually unless canceled before renewal date.",
    cancellationTerms: "Cancel anytime in billing settings.",
    trialDuration: "14 days",
    annualPresentedAsMonthly: true,
    autoRenewTrial: true,
    features: ["Custom domains", "Priority email support", "Exportable reports"]
  },
  {
    name: "Premium",
    tier: "premium",
    monthlyPrice: 49,
    annualPrice: 480,
    includedSeats: 5,
    extraSeatPrice: 12,
    storageLimit: "250 GB",
    usageLimit: "100,000 events/mo",
    extraChargesNote: "Includes 5 seats; extra seats $12/mo.",
    renewalConditions: "Auto-renews monthly or annually.",
    cancellationTerms: "Cancel anytime; prorated credits not disclosed.",
    trialDuration: "14 days",
    annualPresentedAsMonthly: false,
    autoRenewTrial: false,
    features: ["SSO / SAML", "Audit logs", "Team collaboration", "Dedicated support"]
  }
];

export default function PricingIntelligence() {
  const [targetName, setTargetName] = useState("Example SaaS");
  const [sourceUrl, setSourceUrl] = useState("https://example.test/pricing");
  const [teamSeats, setTeamSeats] = useState(5);
  const [proMonthly, setProMonthly] = useState(20);
  const [proAnnual, setProAnnual] = useState(180);
  const [premiumMonthly, setPremiumMonthly] = useState(49);
  const [premiumAnnual, setPremiumAnnual] = useState(480);
  const [analysis, setAnalysis] = useState(null);
  const [error, setError] = useState(null);

  async function handleAnalyze(event) {
    event.preventDefault();
    setError(null);
    try {
      const plans = [
        { ...DEFAULT_PLANS[0], monthlyPrice: Number(proMonthly), annualPrice: Number(proAnnual) },
        { ...DEFAULT_PLANS[1], monthlyPrice: Number(premiumMonthly), annualPrice: Number(premiumAnnual) }
      ];
      const data = await api.analyzePricing({
        targetName,
        sourceUrl,
        teamSeats: Number(teamSeats) || 1,
        plans
      });
      setAnalysis(data.analysis);
    } catch (err) {
      setError(err.message);
    }
  }

  return (
    <div>
      <div className="page-head">
        <div>
          <h1>Pricing Intelligence</h1>
          <p className="lead">
            Compare Pro and Premium plans, calculate real monthly, annual, and team costs, and spot
            hidden billing conditions.
          </p>
        </div>
      </div>

      <ErrorBanner message={error} />

      <InfoBanner>
        Verified costs are separated from estimates. Undisclosed terms are shown as &ldquo;Not
        disclosed&rdquo; instead of guessed.
      </InfoBanner>

      <div className="card">
        <h2>Calculate Total Subscription Cost</h2>
        <form onSubmit={handleAnalyze}>
          <div className="grid grid-3">
            <div className="field">
              <label htmlFor="pi-name">Product / Website</label>
              <input id="pi-name" value={targetName} onChange={(e) => setTargetName(e.target.value)} required />
            </div>
            <div className="field">
              <label htmlFor="pi-url">Pricing Source URL</label>
              <input id="pi-url" type="url" value={sourceUrl} onChange={(e) => setSourceUrl(e.target.value)} />
            </div>
            <div className="field">
              <label htmlFor="pi-seats">Team Size (Seats)</label>
              <input id="pi-seats" type="number" min={1} max={500} value={teamSeats} onChange={(e) => setTeamSeats(e.target.value)} />
            </div>
          </div>
          <div className="grid grid-4">
            <div className="field">
              <label htmlFor="pro-m">Pro Monthly ($)</label>
              <input id="pro-m" type="number" min={0} value={proMonthly} onChange={(e) => setProMonthly(e.target.value)} />
            </div>
            <div className="field">
              <label htmlFor="pro-a">Pro Annual Total ($)</label>
              <input id="pro-a" type="number" min={0} value={proAnnual} onChange={(e) => setProAnnual(e.target.value)} />
            </div>
            <div className="field">
              <label htmlFor="prem-m">Premium Monthly ($)</label>
              <input id="prem-m" type="number" min={0} value={premiumMonthly} onChange={(e) => setPremiumMonthly(e.target.value)} />
            </div>
            <div className="field">
              <label htmlFor="prem-a">Premium Annual Total ($)</label>
              <input id="prem-a" type="number" min={0} value={premiumAnnual} onChange={(e) => setPremiumAnnual(e.target.value)} />
            </div>
          </div>
          <button type="submit" className="btn btn-primary">Compare Pro vs Premium</button>
        </form>
      </div>

      {analysis && (
        <>
          <div className="card">
            <div className="inline-actions" style={{ justifyContent: "space-between", marginBottom: 12 }}>
              <h2 style={{ margin: 0 }}>{analysis.targetName}: Pro vs Premium</h2>
              <span className="badge badge-cyan">Transparency Score: {analysis.transparencyScore}%</span>
            </div>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Information</th>
                    {analysis.plans.map((p) => (
                      <th key={p.name}>{p.name}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  <tr>
                    <td>Base monthly price</td>
                    {analysis.plans.map((p) => <td key={p.name}>${p.baseMonthlyPrice ?? "Not disclosed"}</td>)}
                  </tr>
                  <tr>
                    <td>Annual total (12 mo)</td>
                    {analysis.plans.map((p) => <td key={p.name}>${p.annualTotal12Mo ?? "Not disclosed"} ({p.annualDiscountPct ?? 0}% off)</td>)}
                  </tr>
                  <tr>
                    <td>Team monthly total ({teamSeats} seats)</td>
                    {analysis.plans.map((p) => <td key={p.name}><strong>${p.teamMonthlyTotal ?? "Unable to verify"}</strong></td>)}
                  </tr>
                  <tr>
                    <td>Team annual total</td>
                    {analysis.plans.map((p) => <td key={p.name}><strong>${p.teamAnnualTotal ?? "Unable to verify"}</strong></td>)}
                  </tr>
                  <tr>
                    <td>Included users</td>
                    {analysis.plans.map((p) => <td key={p.name}>{p.includedSeats}</td>)}
                  </tr>
                  <tr>
                    <td>Storage / Usage limits</td>
                    {analysis.plans.map((p) => <td key={p.name}>{p.storageLimit} / {p.usageLimit}</td>)}
                  </tr>
                  <tr>
                    <td>Renewal conditions</td>
                    {analysis.plans.map((p) => <td key={p.name} className="small">{p.renewalConditions}</td>)}
                  </tr>
                </tbody>
              </table>
            </div>
          </div>

          <div className="card">
            <h2>Hidden Cost Indicators ({analysis.hiddenCostWarnings.length})</h2>
            {analysis.hiddenCostWarnings.length === 0 ? (
              <p className="small muted">No hidden-cost warnings detected in the provided details.</p>
            ) : (
              <ul style={{ margin: 0, paddingLeft: 20, display: "grid", gap: 8 }}>
                {analysis.hiddenCostWarnings.map((w, i) => (
                  <li key={i}>
                    <strong>{w.plan}:</strong> {w.indicator} <span className="small muted">({w.evidence})</span>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </>
      )}
    </div>
  );
}
