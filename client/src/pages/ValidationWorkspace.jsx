import { useEffect, useState } from "react";
import { api } from "../api.js";
import { EmptyState, ErrorBanner, InfoBanner } from "../components/ui.jsx";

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

const SPRINT_DAYS = [
  { day: 1, task: "Define the problem and target customer" },
  { day: 2, task: "Research the market and competitors" },
  { day: 3, task: "Investigate customer complaints and existing pricing" },
  { day: 4, task: "Conduct 5–10 customer interviews" },
  { day: 5, task: "Publish a landing page" },
  { day: 6, task: "Measure real visitor and conversion behavior" },
  { day: 7, task: "Review evidence and make a decision" }
];

export default function ValidationWorkspace() {
  const [entries, setEntries] = useState([]);
  const [kind, setKind] = useState("interview");
  const [title, setTitle] = useState("");
  const [notes, setNotes] = useState("");
  const [sourceUrl, setSourceUrl] = useState("");
  const [error, setError] = useState(null);

  // Editable Business Feasibility Assumptions
  const [pricePerUser, setPricePerUser] = useState(19);
  const [customers, setCustomers] = useState(40);
  const [operatingCost, setOperatingCost] = useState(250);
  const [cac, setCac] = useState(35);
  const [retentionMonths, setRetentionMonths] = useState(10);

  useEffect(() => {
    api
      .validationEntries()
      .then((d) => setEntries(d.entries || []))
      .catch((err) => setError(err.message));
  }, []);

  async function addEntry(event) {
    event.preventDefault();
    setError(null);
    try {
      const data = await api.createValidationEntry({
        kind,
        title,
        payload: { notes, sourceUrl, verified: Boolean(sourceUrl.trim()) }
      });
      setEntries((prev) => [data.entry, ...prev]);
      setTitle("");
      setNotes("");
      setSourceUrl("");
    } catch (err) {
      setError(err.message);
    }
  }

  async function removeEntry(id) {
    await api.deleteValidationEntry(id);
    setEntries((prev) => prev.filter((e) => e.id !== id));
  }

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
            Internal validation workspace: customer interviews, competitor research, evidence ladder,
            business feasibility, and Go / Pivot / Kill tracking.
          </p>
        </div>
      </div>

      <ErrorBanner message={error} />

      <InfoBanner>
        Internal workspace only: keep customer hypotheses and estimates separate from verified
        product audit evidence. AI-assisted idea reviews are the weakest form of evidence.
      </InfoBanner>

      <div className="grid grid-2">
        <div className="card">
          <h2>Record Validation Evidence</h2>
          <form onSubmit={addEntry}>
            <div className="field">
              <label htmlFor="val-kind">Category</label>
              <select id="val-kind" value={kind} onChange={(e) => setKind(e.target.value)}>
                <option value="problem">Problem Definition / Hypothesis</option>
                <option value="interview">Customer Interview</option>
                <option value="competitor">Competitor Research</option>
                <option value="sprint">7-Day Validation Sprint Note</option>
                <option value="decision">Go / Pivot / Kill Decision</option>
              </select>
            </div>
            <div className="field">
              <label htmlFor="val-title">Title / Participant / Competitor</label>
              <input id="val-title" value={title} onChange={(e) => setTitle(e.target.value)} required />
            </div>
            <div className="field">
              <label htmlFor="val-notes">Observed Evidence / Notes</label>
              <textarea id="val-notes" value={notes} onChange={(e) => setNotes(e.target.value)} />
            </div>
            <div className="field">
              <label htmlFor="val-src">Source URL (leave blank to mark Unverified)</label>
              <input id="val-src" value={sourceUrl} onChange={(e) => setSourceUrl(e.target.value)} placeholder="https://..." />
            </div>
            <button type="submit" className="btn btn-primary">Save Evidence</button>
          </form>
        </div>

        <div className="card">
          <h2>Business Feasibility (Estimates)</h2>
          <div className="grid grid-2">
            <div className="field">
              <label htmlFor="bf-price">Monthly Price ($)</label>
              <input id="bf-price" type="number" min={1} value={pricePerUser} onChange={(e) => setPricePerUser(e.target.value)} />
            </div>
            <div className="field">
              <label htmlFor="bf-cust">Paying Customers</label>
              <input id="bf-cust" type="number" min={0} value={customers} onChange={(e) => setCustomers(e.target.value)} />
            </div>
            <div className="field">
              <label htmlFor="bf-cost">Operating Cost ($/mo)</label>
              <input id="bf-cost" type="number" min={0} value={operatingCost} onChange={(e) => setOperatingCost(e.target.value)} />
            </div>
            <div className="field">
              <label htmlFor="bf-cac">Est. CAC ($)</label>
              <input id="bf-cac" type="number" min={0} value={cac} onChange={(e) => setCac(e.target.value)} />
            </div>
          </div>
          <div className="kv-grid">
            <span className="k">Estimated Monthly Revenue</span>
            <span className="v">${monthlyRev}</span>
            <span className="k">LTV:CAC Ratio ({retentionMonths} mo)</span>
            <span className="v">{ltvCac}x</span>
            <span className="k">Break-even Customers</span>
            <span className="v">{breakEven} customers</span>
          </div>
        </div>
      </div>

      <div className="grid grid-2" style={{ marginTop: 20 }}>
        <div className="card">
          <h2>Evidence Ladder &amp; 7-Day Sprint</h2>
          <ol style={{ margin: "0 0 16px", paddingLeft: 20, fontSize: 14 }}>
            {EVIDENCE_LADDER.map((step) => (
              <li key={step} style={{ marginBottom: 4 }}>{step}</li>
            ))}
          </ol>
          <hr className="divider" />
          <h3>7-Day Validation Sprint</h3>
          <ul style={{ margin: 0, paddingLeft: 18, fontSize: 13.5 }}>
            {SPRINT_DAYS.map((d) => (
              <li key={d.day}><strong>Day {d.day}:</strong> {d.task}</li>
            ))}
          </ul>
        </div>

        <div className="card">
          <h2>Demand Analytics</h2>
          <EmptyState title="Analytics not connected">
            Real visitor, waitlist, and conversion metrics appear here once analytics are connected.
            TwinTrace never displays fabricated demand numbers.
          </EmptyState>
        </div>
      </div>

      <div className="card">
        <h2>Saved Validation Records ({entries.length})</h2>
        {entries.length === 0 ? (
          <p className="small muted">No validation entries recorded yet.</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Kind</th>
                  <th>Title</th>
                  <th>Status</th>
                  <th>Notes</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {entries.map((e) => (
                  <tr key={e.id}>
                    <td><span className="badge badge-neutral">{e.kind}</span></td>
                    <td><strong>{e.title}</strong></td>
                    <td>
                      <span className={`badge ${e.payload?.verified ? "badge-pass" : "badge-inconclusive"}`}>
                        {e.payload?.verified ? "Sourced" : "Unverified"}
                      </span>
                    </td>
                    <td className="small">{e.payload?.notes || "None"}</td>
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
