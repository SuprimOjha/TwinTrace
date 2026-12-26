import { useEffect, useState } from "react";
import { api, formatDateTime } from "../api.js";
import { EmptyState, ErrorBanner, InfoBanner, WarnBanner } from "../components/ui.jsx";

const EVIDENCE_CLASSES = [
  { value: "verified_data", label: "Verified Data (sourced / measured)" },
  { value: "hypothesis", label: "Hypothesis / Assumption" },
  { value: "ai_suggestion", label: "AI-Generated Suggestion (weakest)" }
];

const EVIDENCE_LADDER = [
  "1. AI-assisted idea review (weakest)",
  "2. Search trends and competitor research",
  "3. Real customer complaints",
  "4. Customer interviews",
  "5. Landing-page interest",
  "6. Waitlist registrations",
  "7. Pricing-page engagement",
  "8. Paid pilots or actual purchases",
  "9. Continued product usage (strongest)"
];

function evidenceBadge(cls) {
  if (cls === "verified_data") return "badge-pass";
  if (cls === "ai_suggestion") return "badge-neutral";
  return "badge-inconclusive";
}

function evidenceLabel(cls) {
  if (cls === "verified_data") return "Verified Data";
  if (cls === "ai_suggestion") return "AI Suggestion";
  return "Hypothesis";
}

export default function ValidationWorkspace() {
  const [entries, setEntries] = useState([]);
  const [summary, setSummary] = useState(null);
  const [tab, setTab] = useState("overview");
  const [kind, setKind] = useState("interview");
  const [evidenceClass, setEvidenceClass] = useState("hypothesis");
  const [title, setTitle] = useState("");
  const [notes, setNotes] = useState("");
  const [sourceUrl, setSourceUrl] = useState("");
  const [extra, setExtra] = useState({
    waitlistCount: "",
    pilotRequests: "",
    visitors: "",
    signups: "",
    paidConversions: "",
    retentionRatePct: "",
    cohort: "",
    price: "",
    currency: "USD",
    billingPeriod: "monthly",
    tier: "pro",
    conversions: "",
    revenue: "",
    decision: "HOLD",
    linkedEvidenceIds: []
  });
  const [error, setError] = useState(null);

  // Editable Business Feasibility Assumptions (clearly separated from verified actuals)
  const [pricePerUser, setPricePerUser] = useState(19);
  const [customers, setCustomers] = useState(40);
  const [operatingCost, setOperatingCost] = useState(250);
  const [cac, setCac] = useState(35);
  const [retentionMonths, setRetentionMonths] = useState(10);

  async function refresh() {
    const d = await api.validationEntries();
    setEntries(d.entries || []);
    setSummary(d.summary || null);
  }

  useEffect(() => {
    refresh().catch((err) => setError(err.message));
  }, []);

  async function addEntry(event) {
    event.preventDefault();
    setError(null);
    const payload = {
      notes,
      sourceUrl: sourceUrl.trim(),
      evidenceClass: kind === "ai_suggestion" ? "ai_suggestion" : kind === "hypothesis" ? "hypothesis" : evidenceClass
    };

    if (kind === "demand_metric") {
      payload.waitlistCount = Number(extra.waitlistCount) || 0;
      payload.pilotRequests = Number(extra.pilotRequests) || 0;
      payload.measuredAt = new Date().toISOString();
    } else if (kind === "conversion_metric") {
      payload.visitors = Number(extra.visitors) || 0;
      payload.signups = Number(extra.signups) || 0;
      payload.paidConversions = Number(extra.paidConversions) || 0;
      payload.measuredAt = new Date().toISOString();
    } else if (kind === "retention_metric") {
      payload.cohort = extra.cohort || "Unspecified cohort";
      payload.retentionRatePct = extra.retentionRatePct === "" ? null : Number(extra.retentionRatePct);
      payload.measuredAt = new Date().toISOString();
    } else if (kind === "pricing_experiment") {
      payload.tier = extra.tier;
      payload.price = extra.price === "" ? null : Number(extra.price);
      payload.currency = extra.currency;
      payload.billingPeriod = extra.billingPeriod;
      payload.visitors = Number(extra.visitors) || 0;
      payload.conversions = Number(extra.conversions) || 0;
      payload.revenue = Number(extra.revenue) || 0;
    } else if (kind === "competitor") {
      payload.price = extra.price === "" ? null : Number(extra.price);
      payload.currency = extra.currency;
      payload.billingPeriod = extra.billingPeriod;
      payload.checkedAt = new Date().toISOString();
    } else if (kind === "decision") {
      payload.decision = extra.decision;
      payload.linkedEvidenceIds = extra.linkedEvidenceIds;
    }

    try {
      await api.createValidationEntry({
        kind,
        title,
        evidenceClass: payload.evidenceClass,
        payload
      });
      await refresh();
      setTitle("");
      setNotes("");
      setSourceUrl("");
    } catch (err) {
      setError(err.message);
    }
  }

  async function removeEntry(id) {
    await api.deleteValidationEntry(id);
    await refresh();
  }

  const verifiedEntries = entries.filter((e) => e.evidenceClass === "verified_data");
  const hypothesisEntries = entries.filter((e) => e.evidenceClass === "hypothesis");
  const aiEntries = entries.filter((e) => e.evidenceClass === "ai_suggestion");

  const monthlyRev = Number(pricePerUser) * Number(customers);
  const ltv = Number(pricePerUser) * Number(retentionMonths);
  const ltvCac = Number(cac) > 0 ? (ltv / Number(cac)).toFixed(1) : "N/A";
  const breakEven = Number(pricePerUser) > 0 ? Math.ceil(Number(operatingCost) / Number(pricePerUser)) : 0;

  return (
    <div>
      <div className="page-head">
        <div>
          <h1>Team Startup Validation</h1>
          <p className="lead">
            Internal validation workspace tracking real customer demand, interview evidence,
            competitor pricing sources, Pro/Premium pricing experiments, conversion, retention, and
            evidence-based Go / Pivot / Kill decisions.
          </p>
        </div>
      </div>

      <ErrorBanner message={error} />

      <InfoBanner>
        <strong>Strict evidence separation:</strong> Verified data, hypotheses, and AI-generated
        suggestions are stored and displayed separately. No fabricated demand, conversion, or
        retention numbers are ever shown.
      </InfoBanner>

      <div className="inline-actions" style={{ marginBottom: 16, flexWrap: "wrap" }}>
        {[
          ["overview", "Overview & Metrics"],
          ["record", "Record Evidence"],
          ["experiments", "Pricing Experiments"],
          ["decisions", "Go / Pivot / Kill"],
          ["assumptions", "Feasibility Assumptions"]
        ].map(([k, label]) => (
          <button
            key={k}
            type="button"
            className={`btn btn-sm ${tab === k ? "btn-primary" : "btn-ghost"}`}
            onClick={() => setTab(k)}
          >
            {label}
          </button>
        ))}
      </div>

      {tab === "overview" && (
        <>
          <div className="grid grid-3" style={{ marginBottom: 16 }}>
            <div className="card">
              <div className="small muted">VERIFIED DATA RECORDS</div>
              <div style={{ fontSize: 32, fontWeight: 700 }}>{summary?.counts?.verifiedData ?? verifiedEntries.length}</div>
              <div className="small muted">
                {summary?.counts?.verifiedInterviews ?? 0} interviews · {summary?.counts?.verifiedCompetitors ?? 0} competitor prices
              </div>
            </div>
            <div className="card">
              <div className="small muted">HYPOTHESES / ASSUMPTIONS</div>
              <div style={{ fontSize: 32, fontWeight: 700 }}>{summary?.counts?.hypotheses ?? hypothesisEntries.length}</div>
              <div className="small muted">Require customer validation</div>
            </div>
            <div className="card">
              <div className="small muted">AI-GENERATED SUGGESTIONS</div>
              <div style={{ fontSize: 32, fontWeight: 700 }}>{summary?.counts?.aiSuggestions ?? aiEntries.length}</div>
              <div className="small muted">Weakest form of evidence</div>
            </div>
          </div>

          <div className="grid grid-3" style={{ marginBottom: 16 }}>
            <div className="card">
              <h3>Real Customer Demand</h3>
              {summary?.demand?.hasVerifiedData ? (
                <div className="kv-grid">
                  <span className="k">Waitlist signups</span>
                  <span className="v">{summary.demand.waitlistTotal}</span>
                  <span className="k">Pilot requests</span>
                  <span className="v">{summary.demand.pilotRequestsTotal}</span>
                </div>
              ) : (
                <EmptyState title="Not measured yet">
                  Record a verified demand metric to track waitlist and pilot demand.
                </EmptyState>
              )}
            </div>

            <div className="card">
              <h3>Conversion Analytics</h3>
              {summary?.conversion?.hasVerifiedData ? (
                <div className="kv-grid">
                  <span className="k">Visitors</span>
                  <span className="v">{summary.conversion.visitors}</span>
                  <span className="k">Visitor → Signup</span>
                  <span className="v">{summary.conversion.visitorToSignupPct ?? "N/A"}%</span>
                  <span className="k">Signup → Paid</span>
                  <span className="v">{summary.conversion.signupToPaidPct ?? "N/A"}%</span>
                </div>
              ) : (
                <EmptyState title="Analytics not connected">
                  No verified conversion records yet. Record measured funnel metrics to calculate rates.
                </EmptyState>
              )}
            </div>

            <div className="card">
              <h3>Customer Retention</h3>
              {summary?.retention?.hasVerifiedData ? (
                <div className="kv-grid">
                  <span className="k">Average retention</span>
                  <span className="v">{summary.retention.avgRetentionPct}%</span>
                  <span className="k">Cohorts measured</span>
                  <span className="v">{summary.retention.cohortsMeasured}</span>
                </div>
              ) : (
                <EmptyState title="Not measured yet">
                  Record cohort retention measurements once customers complete a billing cycle.
                </EmptyState>
              )}
            </div>
          </div>

          <div className="card">
            <h2>Evidence Strength Ladder</h2>
            <ol style={{ margin: 0, paddingLeft: 20, fontSize: 13.5 }}>
              {EVIDENCE_LADDER.map((step) => <li key={step} style={{ marginBottom: 4 }}>{step}</li>)}
            </ol>
          </div>
        </>
      )}

      {tab === "record" && (
        <div className="card">
          <h2>Record Validation Evidence</h2>
          <form onSubmit={addEntry}>
            <div className="grid grid-3">
              <div className="field">
                <label htmlFor="val-kind">Record Type</label>
                <select id="val-kind" value={kind} onChange={(e) => setKind(e.target.value)}>
                  <option value="interview">Customer Interview</option>
                  <option value="demand_metric">Customer Demand Metric</option>
                  <option value="competitor">Competitor Pricing Source</option>
                  <option value="pricing_experiment">Pro / Premium Pricing Experiment</option>
                  <option value="conversion_metric">Conversion Analytics Snapshot</option>
                  <option value="retention_metric">Retention Cohort Measurement</option>
                  <option value="decision">Go / Pivot / Kill Decision</option>
                  <option value="hypothesis">Hypothesis</option>
                  <option value="ai_suggestion">AI-Generated Suggestion</option>
                  <option value="problem">Problem Definition</option>
                  <option value="sprint">7-Day Sprint Note</option>
                </select>
              </div>
              <div className="field">
                <label htmlFor="val-class">Evidence Classification</label>
                <select
                  id="val-class"
                  value={kind === "ai_suggestion" ? "ai_suggestion" : kind === "hypothesis" ? "hypothesis" : evidenceClass}
                  disabled={kind === "ai_suggestion" || kind === "hypothesis"}
                  onChange={(e) => setEvidenceClass(e.target.value)}
                >
                  {EVIDENCE_CLASSES.map((c) => <option key={c.value} value={c.value}>{c.label}</option>)}
                </select>
              </div>
              <div className="field">
                <label htmlFor="val-title">Title / Participant / Competitor</label>
                <input id="val-title" value={title} onChange={(e) => setTitle(e.target.value)} required />
              </div>
            </div>

            {kind === "demand_metric" && (
              <div className="grid grid-2">
                <div className="field">
                  <label>Waitlist Signups</label>
                  <input type="number" min={0} value={extra.waitlistCount} onChange={(e) => setExtra({ ...extra, waitlistCount: e.target.value })} />
                </div>
                <div className="field">
                  <label>Pilot Requests</label>
                  <input type="number" min={0} value={extra.pilotRequests} onChange={(e) => setExtra({ ...extra, pilotRequests: e.target.value })} />
                </div>
              </div>
            )}

            {kind === "conversion_metric" && (
              <div className="grid grid-3">
                <div className="field">
                  <label>Visitors</label>
                  <input type="number" min={0} value={extra.visitors} onChange={(e) => setExtra({ ...extra, visitors: e.target.value })} />
                </div>
                <div className="field">
                  <label>Signups</label>
                  <input type="number" min={0} value={extra.signups} onChange={(e) => setExtra({ ...extra, signups: e.target.value })} />
                </div>
                <div className="field">
                  <label>Paid Conversions</label>
                  <input type="number" min={0} value={extra.paidConversions} onChange={(e) => setExtra({ ...extra, paidConversions: e.target.value })} />
                </div>
              </div>
            )}

            {kind === "retention_metric" && (
              <div className="grid grid-2">
                <div className="field">
                  <label>Cohort Name (e.g. 2026-Q4 M1)</label>
                  <input value={extra.cohort} onChange={(e) => setExtra({ ...extra, cohort: e.target.value })} />
                </div>
                <div className="field">
                  <label>Retention Rate (%)</label>
                  <input type="number" min={0} max={100} step="0.1" value={extra.retentionRatePct} onChange={(e) => setExtra({ ...extra, retentionRatePct: e.target.value })} />
                </div>
              </div>
            )}

            {(kind === "competitor" || kind === "pricing_experiment") && (
              <div className="grid grid-4">
                <div className="field">
                  <label>Tier</label>
                  <select value={extra.tier} onChange={(e) => setExtra({ ...extra, tier: e.target.value })}>
                    <option value="pro">Pro</option>
                    <option value="premium">Premium</option>
                    <option value="team">Team</option>
                    <option value="other">Other</option>
                  </select>
                </div>
                <div className="field">
                  <label>Price</label>
                  <input type="number" min={0} step="0.01" value={extra.price} onChange={(e) => setExtra({ ...extra, price: e.target.value })} />
                </div>
                <div className="field">
                  <label>Currency</label>
                  <input value={extra.currency} onChange={(e) => setExtra({ ...extra, currency: e.target.value })} />
                </div>
                <div className="field">
                  <label>Billing Period</label>
                  <select value={extra.billingPeriod} onChange={(e) => setExtra({ ...extra, billingPeriod: e.target.value })}>
                    <option value="monthly">Monthly</option>
                    <option value="annual">Annual</option>
                  </select>
                </div>
              </div>
            )}

            {kind === "pricing_experiment" && (
              <div className="grid grid-3">
                <div className="field">
                  <label>Cohort Visitors</label>
                  <input type="number" min={0} value={extra.visitors} onChange={(e) => setExtra({ ...extra, visitors: e.target.value })} />
                </div>
                <div className="field">
                  <label>Conversions</label>
                  <input type="number" min={0} value={extra.conversions} onChange={(e) => setExtra({ ...extra, conversions: e.target.value })} />
                </div>
                <div className="field">
                  <label>Actual Revenue</label>
                  <input type="number" min={0} step="0.01" value={extra.revenue} onChange={(e) => setExtra({ ...extra, revenue: e.target.value })} />
                </div>
              </div>
            )}

            {kind === "decision" && (
              <div className="grid grid-2">
                <div className="field">
                  <label>Decision</label>
                  <select value={extra.decision} onChange={(e) => setExtra({ ...extra, decision: e.target.value })}>
                    <option value="HOLD">HOLD (need more evidence)</option>
                    <option value="GO">GO (requires verified data)</option>
                    <option value="PIVOT">PIVOT</option>
                    <option value="KILL">KILL</option>
                  </select>
                </div>
                <div className="field">
                  <label>Link Supporting Evidence IDs</label>
                  <select
                    multiple
                    value={extra.linkedEvidenceIds}
                    onChange={(e) =>
                      setExtra({
                        ...extra,
                        linkedEvidenceIds: [...e.target.selectedOptions].map((o) => o.value)
                      })
                    }
                    style={{ minHeight: 72 }}
                  >
                    {verifiedEntries.map((ev) => (
                      <option key={ev.id} value={ev.id}>[Verified] {ev.title}</option>
                    ))}
                  </select>
                </div>
              </div>
            )}

            <div className="field">
              <label htmlFor="val-notes">Observed Evidence / Notes</label>
              <textarea id="val-notes" rows={3} value={notes} onChange={(e) => setNotes(e.target.value)} />
            </div>
            <div className="field">
              <label htmlFor="val-src">Source URL (required for sourced Verified Data unless dated measurement)</label>
              <input id="val-src" value={sourceUrl} onChange={(e) => setSourceUrl(e.target.value)} placeholder="https://..." />
            </div>
            <button type="submit" className="btn btn-primary">Save Validation Record</button>
          </form>
        </div>
      )}

      {tab === "experiments" && (
        <div className="card">
          <h2>Pro / Premium Pricing Experiments</h2>
          {!summary?.experimentStats?.length ? (
            <EmptyState title="No pricing experiments recorded">
              Use &ldquo;Record Evidence&rdquo; → &ldquo;Pro / Premium Pricing Experiment&rdquo; to track real cohort conversion tests.
            </EmptyState>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr><th>Experiment</th><th>Tier</th><th>Price</th><th>Visitors</th><th>Conversions</th><th>Conv. Rate</th><th>Status</th></tr>
                </thead>
                <tbody>
                  {summary.experimentStats.map((ex) => (
                    <tr key={ex.id}>
                      <td><strong>{ex.title}</strong></td>
                      <td>{ex.tier}</td>
                      <td>{ex.price !== null ? `${ex.currency} ${ex.price} / ${ex.billingPeriod}` : "Not verified"}</td>
                      <td>{ex.visitors}</td>
                      <td>{ex.conversions}</td>
                      <td>{ex.conversionRatePct !== null ? `${ex.conversionRatePct}%` : "Insufficient data"}</td>
                      <td><span className={`badge ${evidenceBadge(ex.evidenceClass)}`}>{evidenceLabel(ex.evidenceClass)}</span></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {tab === "decisions" && (
        <div className="card">
          <h2>Go / Pivot / Kill Decision Checks</h2>
          {!summary?.decisionChecks?.length ? (
            <EmptyState title="No decisions logged">
              Log a Go / Pivot / Kill decision linked to verified evidence records.
            </EmptyState>
          ) : (
            <div style={{ display: "grid", gap: 10 }}>
              {summary.decisionChecks.map((dc) => (
                <div key={dc.id} style={{ border: "1px solid var(--border, #e2ddd8)", borderRadius: 10, padding: 12 }}>
                  <div className="inline-actions" style={{ justifyContent: "space-between" }}>
                    <strong>{dc.title}</strong>
                    <span className={`badge ${dc.decision === "GO" && dc.weakEvidenceWarning ? "badge-fail" : "badge-cyan"}`}>
                      {dc.decision}
                    </span>
                  </div>
                  <div className="small muted">Linked verified evidence: {dc.verifiedEvidenceCount} / {dc.totalLinked}</div>
                  {dc.weakEvidenceWarning && (
                    <WarnBanner>
                      Weak evidence warning: GO decision has zero linked Verified Data records. Do not commit based solely on hypotheses or AI suggestions.
                    </WarnBanner>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {tab === "assumptions" && (
        <div className="card">
          <h2>Business Feasibility Model (Hypotheses / Estimates — NOT Verified Actuals)</h2>
          <WarnBanner>
            These inputs are editable planning assumptions only. They are strictly separated from
            Verified Data above.
          </WarnBanner>
          <div className="grid grid-4">
            <div className="field">
              <label htmlFor="bf-price">Assumed Monthly Price ($)</label>
              <input id="bf-price" type="number" min={1} value={pricePerUser} onChange={(e) => setPricePerUser(e.target.value)} />
            </div>
            <div className="field">
              <label htmlFor="bf-cust">Assumed Customers</label>
              <input id="bf-cust" type="number" min={0} value={customers} onChange={(e) => setCustomers(e.target.value)} />
            </div>
            <div className="field">
              <label htmlFor="bf-cost">Operating Cost ($/mo)</label>
              <input id="bf-cost" type="number" min={0} value={operatingCost} onChange={(e) => setOperatingCost(e.target.value)} />
            </div>
            <div className="field">
              <label htmlFor="bf-cac">Assumed CAC ($)</label>
              <input id="bf-cac" type="number" min={0} value={cac} onChange={(e) => setCac(e.target.value)} />
            </div>
          </div>
          <div className="field" style={{ maxWidth: 220 }}>
            <label htmlFor="bf-ret">Assumed Retention (months)</label>
            <input id="bf-ret" type="number" min={1} value={retentionMonths} onChange={(e) => setRetentionMonths(e.target.value)} />
          </div>
          <div className="kv-grid">
            <span className="k">Projected Monthly Revenue (Assumption)</span>
            <span className="v">${monthlyRev}</span>
            <span className="k">Projected LTV:CAC Ratio ({retentionMonths} mo)</span>
            <span className="v">{ltvCac}x</span>
            <span className="k">Break-even Customers</span>
            <span className="v">{breakEven} customers</span>
          </div>
        </div>
      )}

      <div className="card" style={{ marginTop: 18 }}>
        <h2>All Validation Records ({entries.length})</h2>
        {entries.length === 0 ? (
          <p className="small muted">No validation entries recorded yet.</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Evidence Class</th>
                  <th>Type</th>
                  <th>Title</th>
                  <th>Source / Notes</th>
                  <th>Updated</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {entries.map((e) => (
                  <tr key={e.id}>
                    <td>
                      <span className={`badge ${evidenceBadge(e.evidenceClass)}`}>
                        {evidenceLabel(e.evidenceClass)}
                      </span>
                    </td>
                    <td><span className="badge badge-neutral">{e.kind}</span></td>
                    <td><strong>{e.title}</strong></td>
                    <td className="small">
                      {e.payload?.sourceUrl && <div className="mono">{e.payload.sourceUrl}</div>}
                      <div>{e.payload?.notes || "None"}</div>
                    </td>
                    <td className="small muted">{formatDateTime(e.updatedAt || e.createdAt)}</td>
                    <td>
                      <button type="button" className="btn btn-danger btn-sm" onClick={() => removeEntry(e.id)}>
                        Delete
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
