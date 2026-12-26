import { useState } from "react";
import { api, formatDateTime } from "../api.js";
import { ErrorBanner, InfoBanner, WarnBanner } from "../components/ui.jsx";

function emptyPlan(name, tier) {
  return {
    name,
    tier,
    monthlyPrice: "",
    annualPrice: "",
    billingPeriod: "unknown",
    seatModel: "unknown",
    includedSeats: "",
    extraSeatPriceMonthly: "",
    extraSeatPriceAnnual: "",
    annualPresentedAsMonthly: false,
    autoRenewTrial: false,
    seatPriceClear: true,
    mandatoryCharges: [],
    optionalAddOns: [],
    usageBasedCharges: [],
    storageLimit: "",
    usageLimit: "",
    extraChargesNote: "",
    renewalConditions: "",
    cancellationTerms: "",
    trialDuration: "",
    illustrative: false
  };
}

function fmtMoney(val, currencyCode) {
  if (val === null || val === undefined || !Number.isFinite(Number(val))) return "Not verified";
  const code = currencyCode || "USD";
  const symMap = { USD: "$", EUR: "€", GBP: "£", NPR: "NPR ", INR: "₹", CAD: "CA$", AUD: "A$", JPY: "¥", CHF: "CHF " };
  const sym = symMap[code] || `${code} `;
  return `${sym}${Number(val).toFixed(code === "JPY" ? 0 : 2)}`;
}

function verificationBadge(status) {
  if (status === "verified") return "badge-pass";
  if (status === "user_supplied") return "badge-cyan";
  if (status === "illustrative") return "badge-neutral";
  if (status === "conflicting") return "badge-fail";
  return "badge-inconclusive";
}

function parseChargeLines(raw) {
  // Format per line: Label | Amount | Period (monthly|annual|one_time|per_unit) | Unit (optional)
  return String(raw || "")
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line) => {
      const [label, amount, period, unit] = line.split("|").map((s) => (s || "").trim());
      return {
        label: label || "Unnamed charge",
        amount: amount === "" || amount === undefined ? null : amount,
        period: period || "unknown",
        unit: unit || null
      };
    });
}

export default function PricingIntelligence() {
  const [targetName, setTargetName] = useState("");
  const [sourceUrl, setSourceUrl] = useState("");
  const [currency, setCurrency] = useState("");
  const [teamSeats, setTeamSeats] = useState(5);
  const [sourceText, setSourceText] = useState("");
  const [extraction, setExtraction] = useState(null);
  const [plans, setPlans] = useState([emptyPlan("Pro", "pro"), emptyPlan("Premium", "premium")]);
  const [chargeDrafts, setChargeDrafts] = useState([
    { mandatory: "", optional: "", usage: "" },
    { mandatory: "", optional: "", usage: "" }
  ]);
  const [analysis, setAnalysis] = useState(null);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);

  function updatePlan(idx, patch) {
    setPlans((prev) => prev.map((p, i) => (i === idx ? { ...p, ...patch } : p)));
  }

  function updateChargeDraft(idx, field, val) {
    setChargeDrafts((prev) => prev.map((c, i) => (i === idx ? { ...c, [field]: val } : c)));
  }

  function loadIllustrativeExample() {
    setTargetName("Illustrative Demo Only (NOT a real vendor)");
    setSourceUrl("");
    setCurrency("USD");
    setTeamSeats(5);
    setPlans([
      {
        ...emptyPlan("Pro (Illustrative)", "pro"),
        monthlyPrice: "20",
        annualPrice: "180",
        billingPeriod: "both",
        seatModel: "included_plus_extra",
        includedSeats: "1",
        extraSeatPriceMonthly: "15",
        annualPresentedAsMonthly: true,
        autoRenewTrial: true,
        seatPriceClear: false,
        storageLimit: "50 GB",
        usageLimit: "10,000 events/mo",
        extraChargesNote: "Illustrative example only",
        renewalConditions: "Auto-renews annually unless canceled",
        cancellationTerms: "Cancel before renewal date",
        illustrative: true
      },
      {
        ...emptyPlan("Premium (Illustrative)", "premium"),
        monthlyPrice: "49",
        annualPrice: "480",
        billingPeriod: "both",
        seatModel: "included_plus_extra",
        includedSeats: "5",
        extraSeatPriceMonthly: "12",
        storageLimit: "250 GB",
        usageLimit: "100,000 events/mo",
        extraChargesNote: "Illustrative example only",
        renewalConditions: "Auto-renews monthly or annually",
        cancellationTerms: "Cancel anytime",
        illustrative: true
      }
    ]);
    setChargeDrafts([
      { mandatory: "Onboarding | 25 | one_time", optional: "Priority SLA | 10 | monthly", usage: "Overage events | 2 | per_unit | 1k events" },
      { mandatory: "", optional: "Dedicated IP | 30 | monthly", usage: "" }
    ]);
    setAnalysis(null);
    setError(null);
  }

  function clearAll() {
    setTargetName("");
    setSourceUrl("");
    setCurrency("");
    setSourceText("");
    setExtraction(null);
    setPlans([emptyPlan("Pro", "pro"), emptyPlan("Premium", "premium")]);
    setChargeDrafts([
      { mandatory: "", optional: "", usage: "" },
      { mandatory: "", optional: "", usage: "" }
    ]);
    setAnalysis(null);
    setError(null);
  }

  async function handleExtract() {
    setError(null);
    setBusy(true);
    try {
      const data = await api.extractPricing({ text: sourceText, sourceUrl });
      setExtraction(data.extraction);
      if (data.extraction?.currency && !currency) {
        setCurrency(data.extraction.currency);
      }
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleAnalyze(event) {
    event.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const payloadPlans = plans.map((p, idx) => ({
        ...p,
        currency: currency || null,
        sourceUrl: sourceUrl || "",
        sourceType: p.illustrative ? "illustrative" : sourceUrl.trim() ? "official_page" : "unverified",
        monthlyPrice: p.monthlyPrice === "" ? null : p.monthlyPrice,
        annualPrice: p.annualPrice === "" ? null : p.annualPrice,
        includedSeats: p.includedSeats === "" ? null : p.includedSeats,
        extraSeatPriceMonthly: p.extraSeatPriceMonthly === "" ? null : p.extraSeatPriceMonthly,
        extraSeatPriceAnnual: p.extraSeatPriceAnnual === "" ? null : p.extraSeatPriceAnnual,
        mandatoryCharges: parseChargeLines(chargeDrafts[idx]?.mandatory),
        optionalAddOns: parseChargeLines(chargeDrafts[idx]?.optional),
        usageBasedCharges: parseChargeLines(chargeDrafts[idx]?.usage)
      }));

      const data = await api.analyzePricing({
        targetName: targetName.trim() || "Unspecified Product",
        sourceUrl: sourceUrl.trim(),
        currency: currency || null,
        teamSeats: teamSeats === "" ? null : Number(teamSeats),
        sourceText,
        checkedAt: Date.now(),
        plans: payloadPlans
      });
      setAnalysis(data.analysis);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div>
      <div className="page-head">
        <div>
          <h1>Pricing Intelligence</h1>
          <p className="lead">
            Calculate subscription totals strictly from verified official pricing pages or supplied
            source details. No random, assumed, or AI-invented prices are ever used.
          </p>
        </div>
        <div className="inline-actions">
          <button type="button" className="btn btn-ghost btn-sm" onClick={loadIllustrativeExample}>
            Load Illustrative Example
          </button>
          <button type="button" className="btn btn-ghost btn-sm" onClick={clearAll}>
            Clear Form
          </button>
        </div>
      </div>

      <ErrorBanner message={error} />

      <InfoBanner>
        Leave any unknown field blank — TwinTrace will display <strong>&ldquo;Not verified&rdquo;</strong>{" "}
        instead of inventing prices or assuming 0. Optional add-ons and usage-based charges are
        always separated from verified mandatory totals.
      </InfoBanner>

      <div className="card">
        <h2>1. Official Source &amp; Extraction</h2>
        <div className="grid grid-4">
          <div className="field">
            <label htmlFor="pi-name">Product / Vendor</label>
            <input
              id="pi-name"
              value={targetName}
              onChange={(e) => setTargetName(e.target.value)}
              placeholder="Vendor name"
            />
          </div>
          <div className="field">
            <label htmlFor="pi-url">Official Pricing Source URL</label>
            <input
              id="pi-url"
              type="url"
              value={sourceUrl}
              onChange={(e) => setSourceUrl(e.target.value)}
              placeholder="https://vendor.com/pricing"
            />
          </div>
          <div className="field">
            <label htmlFor="pi-currency">Currency (explicit)</label>
            <select id="pi-currency" value={currency} onChange={(e) => setCurrency(e.target.value)}>
              <option value="">Not verified / Select…</option>
              <option value="USD">USD ($)</option>
              <option value="EUR">EUR (€)</option>
              <option value="GBP">GBP (£)</option>
              <option value="NPR">NPR</option>
              <option value="INR">INR (₹)</option>
              <option value="CAD">CAD (CA$)</option>
              <option value="AUD">AUD (A$)</option>
              <option value="JPY">JPY (¥)</option>
              <option value="CHF">CHF</option>
            </select>
          </div>
          <div className="field">
            <label htmlFor="pi-seats">Team Size (Seats)</label>
            <input
              id="pi-seats"
              type="number"
              min={1}
              max={10000}
              value={teamSeats}
              onChange={(e) => setTeamSeats(e.target.value)}
            />
          </div>
        </div>

        <div className="field">
          <label htmlFor="pi-source-text">Optional: Paste Official Pricing Page Text to Extract &amp; Check Conflicts</label>
          <textarea
            id="pi-source-text"
            rows={3}
            value={sourceText}
            onChange={(e) => setSourceText(e.target.value)}
            placeholder="Paste verbatim pricing lines from the official page (e.g. Pro $20/month or $180/year billed annually)..."
          />
        </div>
        <button type="button" className="btn btn-ghost btn-sm" onClick={handleExtract} disabled={busy || !sourceText.trim()}>
          Extract Candidates &amp; Check Conflicts
        </button>

        {extraction && (
          <div style={{ marginTop: 12 }}>
            <span className={`badge ${extraction.status === "conflicting" ? "badge-fail" : extraction.status === "not_verified" ? "badge-inconclusive" : "badge-cyan"}`}>
              Extraction: {extraction.status}
            </span>
            <p className="small muted" style={{ marginTop: 6 }}>{extraction.reason}</p>
            {extraction.conflicts?.length > 0 && (
              <WarnBanner>
                <strong>Conflicting prices detected:</strong>
                <ul style={{ margin: "6px 0 0", paddingLeft: 18 }}>
                  {extraction.conflicts.map((c, i) => <li key={i}>{c.message}</li>)}
                </ul>
              </WarnBanner>
            )}
            {extraction.candidates?.length > 0 && (
              <div className="table-wrap" style={{ marginTop: 8 }}>
                <table>
                  <thead>
                    <tr><th>Tier</th><th>Amount</th><th>Currency</th><th>Period</th><th>Per Seat</th><th>Source Excerpt</th></tr>
                  </thead>
                  <tbody>
                    {extraction.candidates.map((c, i) => (
                      <tr key={i}>
                        <td>{c.tier}</td>
                        <td className="mono">{c.amount}</td>
                        <td>{c.currency}</td>
                        <td>{c.period}</td>
                        <td>{c.perSeat ? "Yes" : "No"}</td>
                        <td className="small">{c.rawExcerpt}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}
      </div>

      <form onSubmit={handleAnalyze}>
        <div className="grid grid-2">
          {plans.map((plan, idx) => (
            <div className="card" key={idx}>
              <div className="inline-actions" style={{ justifyContent: "space-between", marginBottom: 10 }}>
                <h2 style={{ margin: 0 }}>Plan {idx + 1}: {plan.name}</h2>
                <label className="small" style={{ display: "flex", alignItems: "center", gap: 6, margin: 0 }}>
                  <input
                    type="checkbox"
                    checked={plan.illustrative}
                    onChange={(e) => updatePlan(idx, { illustrative: e.target.checked })}
                  />
                  Illustrative only
                </label>
              </div>
              {plan.illustrative && (
                <WarnBanner>Marked illustrative — totals will NOT be calculated as real subscription prices.</WarnBanner>
              )}
              <div className="grid grid-2">
                <div className="field">
                  <label>Plan Name</label>
                  <input value={plan.name} onChange={(e) => updatePlan(idx, { name: e.target.value })} />
                </div>
                <div className="field">
                  <label>Billing Period</label>
                  <select value={plan.billingPeriod} onChange={(e) => updatePlan(idx, { billingPeriod: e.target.value })}>
                    <option value="unknown">Unknown / Not verified</option>
                    <option value="monthly">Monthly only</option>
                    <option value="annual">Annual only</option>
                    <option value="both">Both monthly &amp; annual</option>
                  </select>
                </div>
                <div className="field">
                  <label>Verified Monthly Price (blank = Not verified)</label>
                  <input
                    value={plan.monthlyPrice}
                    onChange={(e) => updatePlan(idx, { monthlyPrice: e.target.value })}
                    placeholder="Not verified"
                  />
                </div>
                <div className="field">
                  <label>Verified Annual Total (billed upfront)</label>
                  <input
                    value={plan.annualPrice}
                    onChange={(e) => updatePlan(idx, { annualPrice: e.target.value })}
                    placeholder="Not verified"
                  />
                </div>
                <div className="field">
                  <label>Seat Pricing Structure</label>
                  <select value={plan.seatModel} onChange={(e) => updatePlan(idx, { seatModel: e.target.value })}>
                    <option value="unknown">Unknown / Not verified</option>
                    <option value="flat">Flat rate (fixed seats)</option>
                    <option value="per_seat">Per-seat / per-user</option>
                    <option value="included_plus_extra">Included seats + extra seat fee</option>
                  </select>
                </div>
                <div className="field">
                  <label>Included Seats</label>
                  <input
                    value={plan.includedSeats}
                    onChange={(e) => updatePlan(idx, { includedSeats: e.target.value })}
                    placeholder="Not verified"
                  />
                </div>
                <div className="field">
                  <label>Extra Seat Price / mo</label>
                  <input
                    value={plan.extraSeatPriceMonthly}
                    onChange={(e) => updatePlan(idx, { extraSeatPriceMonthly: e.target.value })}
                    placeholder="Not verified"
                  />
                </div>
                <div className="field">
                  <label>Extra Seat Price / yr</label>
                  <input
                    value={plan.extraSeatPriceAnnual}
                    onChange={(e) => updatePlan(idx, { extraSeatPriceAnnual: e.target.value })}
                    placeholder="Not verified"
                  />
                </div>
                <div className="field">
                  <label>Usage Limit</label>
                  <input
                    value={plan.usageLimit}
                    onChange={(e) => updatePlan(idx, { usageLimit: e.target.value })}
                    placeholder="Not disclosed"
                  />
                </div>
                <div className="field">
                  <label>Renewal Conditions</label>
                  <input
                    value={plan.renewalConditions}
                    onChange={(e) => updatePlan(idx, { renewalConditions: e.target.value })}
                    placeholder="Not disclosed"
                  />
                </div>
              </div>
              <div className="field">
                <label>Verified Mandatory Charges (one per line: <code>Label | Amount | monthly/annual/one_time</code>)</label>
                <textarea
                  rows={2}
                  value={chargeDrafts[idx].mandatory}
                  onChange={(e) => updateChargeDraft(idx, "mandatory", e.target.value)}
                  placeholder="Required setup fee | 25 | one_time"
                />
              </div>
              <div className="field">
                <label>Optional Add-ons (excluded from mandatory total)</label>
                <textarea
                  rows={2}
                  value={chargeDrafts[idx].optional}
                  onChange={(e) => updateChargeDraft(idx, "optional", e.target.value)}
                  placeholder="SSO add-on | 15 | monthly"
                />
              </div>
              <div className="field">
                <label>Usage-Based Charges (excluded from fixed total: <code>Label | Amount | per_unit | Unit</code>)</label>
                <textarea
                  rows={2}
                  value={chargeDrafts[idx].usage}
                  onChange={(e) => updateChargeDraft(idx, "usage", e.target.value)}
                  placeholder="Extra API calls | 5 | per_unit | 10k calls"
                />
              </div>
              <div className="inline-actions" style={{ flexWrap: "wrap", gap: 14 }}>
                <label className="small" style={{ display: "flex", gap: 6, alignItems: "center" }}>
                  <input
                    type="checkbox"
                    checked={plan.annualPresentedAsMonthly}
                    onChange={(e) => updatePlan(idx, { annualPresentedAsMonthly: e.target.checked })}
                  />
                  Annual shown as monthly rate
                </label>
                <label className="small" style={{ display: "flex", gap: 6, alignItems: "center" }}>
                  <input
                    type="checkbox"
                    checked={plan.autoRenewTrial}
                    onChange={(e) => updatePlan(idx, { autoRenewTrial: e.target.checked })}
                  />
                  Trial auto-renews
                </label>
              </div>
            </div>
          ))}
        </div>

        <div style={{ marginTop: 14, marginBottom: 20 }}>
          <button type="submit" className="btn btn-primary" disabled={busy}>
            {busy ? "Analyzing…" : "Analyze Verified Pricing"}
          </button>
        </div>
      </form>

      {analysis && (
        <>
          <div className="card">
            <div className="inline-actions" style={{ justifyContent: "space-between", marginBottom: 12, flexWrap: "wrap" }}>
              <div>
                <h2 style={{ margin: 0 }}>{analysis.targetName}: Verified Comparison</h2>
                <p className="small muted" style={{ margin: "4px 0 0" }}>
                  Source: <span className="mono">{analysis.sourceUrl}</span> · Last checked:{" "}
                  {formatDateTime(analysis.lastCheckedAt)}
                </p>
              </div>
              <span className="badge badge-cyan">Transparency Score: {analysis.transparencyScore}%</span>
            </div>

            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Metric</th>
                    {analysis.plans.map((p) => (
                      <th key={p.name}>
                        {p.name}{" "}
                        <span className={`badge ${verificationBadge(p.verificationStatus)}`} style={{ marginLeft: 6 }}>
                          {p.verificationLabel}
                        </span>
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  <tr>
                    <td>Currency</td>
                    {analysis.plans.map((p) => <td key={p.name}>{p.currency}</td>)}
                  </tr>
                  <tr>
                    <td>Billing period</td>
                    {analysis.plans.map((p) => <td key={p.name}>{p.billingPeriod}</td>)}
                  </tr>
                  <tr>
                    <td>Base monthly price</td>
                    {analysis.plans.map((p) => (
                      <td key={p.name}>
                        {p.verificationStatus === "illustrative"
                          ? "Illustrative only"
                          : p.baseMonthlyPrice !== null
                            ? fmtMoney(p.baseMonthlyPrice, p.currencyCode)
                            : "Not verified"}
                      </td>
                    ))}
                  </tr>
                  <tr>
                    <td>Verified annual billing total</td>
                    {analysis.plans.map((p) => (
                      <td key={p.name}>
                        {p.annualTotalVerified !== null
                          ? `${fmtMoney(p.annualTotalVerified, p.currencyCode)}${p.annualDiscountPct !== null ? ` (${p.annualDiscountPct}% vs monthly)` : ""}`
                          : "Not verified"}
                      </td>
                    ))}
                  </tr>
                  <tr>
                    <td>12× monthly cost (if billed monthly)</td>
                    {analysis.plans.map((p) => (
                      <td key={p.name}>
                        {p.annualCostAtMonthlyRate !== null
                          ? fmtMoney(p.annualCostAtMonthlyRate, p.currencyCode)
                          : "Not verified"}
                      </td>
                    ))}
                  </tr>
                  <tr>
                    <td>Mandatory add-ons total</td>
                    {analysis.plans.map((p) => (
                      <td key={p.name}>
                        {p.mandatoryMonthlySum !== null
                          ? `${fmtMoney(p.mandatoryMonthlySum, p.currencyCode)}/mo · ${fmtMoney(p.mandatoryOneTimeSum, p.currencyCode)} one-time`
                          : "Not verified"}
                      </td>
                    ))}
                  </tr>
                  <tr>
                    <td>Team monthly total ({analysis.teamSeats ?? "?"} seats)</td>
                    {analysis.plans.map((p) => (
                      <td key={p.name}>
                        <strong>
                          {p.teamMonthlyTotal !== null
                            ? fmtMoney(p.teamMonthlyTotal, p.currencyCode)
                            : "Not verified"}
                        </strong>
                      </td>
                    ))}
                  </tr>
                  <tr>
                    <td>Team annual total ({analysis.teamSeats ?? "?"} seats)</td>
                    {analysis.plans.map((p) => (
                      <td key={p.name}>
                        <strong>
                          {p.teamAnnualTotal !== null
                            ? `${fmtMoney(p.teamAnnualTotal, p.currencyCode)} (${p.teamAnnualBasis.replace(/_/g, " ")})`
                            : "Not verified"}
                        </strong>
                      </td>
                    ))}
                  </tr>
                  <tr>
                    <td>Seat pricing structure</td>
                    {analysis.plans.map((p) => (
                      <td key={p.name} className="small">
                        {p.seatModel} (included: {p.includedSeats ?? "Not verified"}, extra/mo:{" "}
                        {p.extraSeatPriceMonthly !== null ? fmtMoney(p.extraSeatPriceMonthly, p.currencyCode) : "Not verified"})
                      </td>
                    ))}
                  </tr>
                </tbody>
              </table>
            </div>
          </div>

          <div className="grid grid-2">
            {analysis.plans.map((p) => (
              <div className="card" key={p.name}>
                <h3>{p.name} — Calculation Breakdown</h3>
                {p.priceIssues?.length > 0 && (
                  <WarnBanner>
                    <ul style={{ margin: 0, paddingLeft: 18 }}>
                      {p.priceIssues.map((iss, i) => <li key={i}>{iss.message}</li>)}
                    </ul>
                  </WarnBanner>
                )}
                {p.calculationBreakdown?.length === 0 ? (
                  <p className="small muted">No verified total calculated. Resolve missing, conflicting, or illustrative status first.</p>
                ) : (
                  <ul style={{ margin: "0 0 12px", paddingLeft: 18, fontSize: 13.5 }}>
                    {p.calculationBreakdown.map((b, i) => (
                      <li key={i}>
                        {b.label}: <strong>{fmtMoney(b.amount, p.currencyCode)}</strong> ({b.period})
                      </li>
                    ))}
                  </ul>
                )}
                <h4>Optional Add-ons (Excluded from Total)</h4>
                {p.optionalAddOns?.length === 0 ? (
                  <p className="small muted">None listed.</p>
                ) : (
                  <ul style={{ margin: "0 0 10px", paddingLeft: 18, fontSize: 13 }}>
                    {p.optionalAddOns.map((a, i) => (
                      <li key={i}>{a.label}: {a.amount !== null ? fmtMoney(a.amount, p.currencyCode) : "Not verified"} ({a.period})</li>
                    ))}
                  </ul>
                )}
                <h4>Usage-Based Charges (Excluded from Fixed Total)</h4>
                {p.usageBasedCharges?.length === 0 ? (
                  <p className="small muted">None listed.</p>
                ) : (
                  <ul style={{ margin: 0, paddingLeft: 18, fontSize: 13 }}>
                    {p.usageBasedCharges.map((u, i) => (
                      <li key={i}>{u.label}: {u.amount !== null ? fmtMoney(u.amount, p.currencyCode) : "Not verified"}{u.unit ? ` / ${u.unit}` : ""}</li>
                    ))}
                  </ul>
                )}
              </div>
            ))}
          </div>

          <div className="card">
            <h2>Warnings &amp; Scope Limitations ({analysis.hiddenCostWarnings.length})</h2>
            {analysis.hiddenCostWarnings.length === 0 ? (
              <p className="small muted">No hidden-cost warnings triggered for the supplied inputs.</p>
            ) : (
              <ul style={{ margin: "0 0 14px", paddingLeft: 20, display: "grid", gap: 6 }}>
                {analysis.hiddenCostWarnings.map((w, i) => (
                  <li key={i}><strong>{w.plan}:</strong> {w.indicator} <span className="small muted">({w.evidence})</span></li>
                ))}
              </ul>
            )}
            <hr className="divider" />
            <ul className="small muted" style={{ margin: 0, paddingLeft: 18 }}>
              {(analysis.limitations || []).map((l, i) => <li key={i}>{l}</li>)}
            </ul>
          </div>
        </>
      )}
    </div>
  );
}
