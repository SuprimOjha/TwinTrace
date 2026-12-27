import { useEffect, useState } from "react";
import { api, formatDateTime } from "../api.js";
import { ErrorBanner, InfoBanner, WarnBanner } from "../components/ui.jsx";

const MODE_INFO = {
  monitoring: {
    label: "Monitoring Mode",
    desc: "Observes website behavior and generates privacy reports without interfering with interactions."
  },
  warning: {
    label: "Warning Mode",
    desc: "Detects suspicious data flows and warns before protected interactions so you can review evidence."
  },
  protection: {
    label: "Protection Mode",
    desc: "Enforces high-confidence blocking rules when sensitive data is sent to unapproved third parties."
  }
};

const PRESETS = {
  safe_login: {
    label: "First-party Login (Safe)",
    targetUrl: "https://app.example.test/login",
    formFields: [
      { name: "email", value: "alex@example.test" },
      { name: "password", value: "synthetic-pass-1" }
    ],
    requests: [
      { url: "https://app.example.test/api/login", method: "POST", body: { email: "alex@example.test", password: "synthetic-pass-1" } }
    ],
    disclosedServices: []
  },
  leaky_checkout: {
    label: "Third-party Leak (Risky)",
    targetUrl: "https://shop.example.test/checkout",
    formFields: [
      { name: "email", value: "alex@example.test" },
      { name: "card_number", value: "4111111111111111" }
    ],
    requests: [
      { url: "https://shop.example.test/api/order", method: "POST", body: { email: "alex@example.test" } },
      { url: "https://ads.test/collect?email=alex@example.test", method: "POST", body: { token: "tok_synthetic_123", card_number: "4111111111111111" } },
      { url: "https://www.google-analytics.com/g/collect?cid=12345", method: "POST", body: {} }
    ],
    disclosedServices: ["google-analytics"]
  }
};

function riskBadge(level) {
  if (level === "Low") return "badge-pass";
  if (level === "Medium") return "badge-inconclusive";
  return "badge-fail";
}

function decisionBadge(decision) {
  if (decision === "Allow") return "badge-pass";
  if (decision === "Block") return "badge-fail";
  return "badge-inconclusive";
}

export default function PrivacyGuard() {
  const [settings, setSettings] = useState({ mode: "warning", blockHighRisk: true, warnMediumRisk: true });
  const [scans, setScans] = useState([]);
  const [targetUrl, setTargetUrl] = useState(PRESETS.leaky_checkout.targetUrl);
  const [presetKey, setPresetKey] = useState("leaky_checkout");
  const [disclosedText, setDisclosedText] = useState("google-analytics");
  const [assessment, setAssessment] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);

  useEffect(() => {
    Promise.all([api.privacyGuardSettings(), api.privacyGuardScans()])
      .then(([sData, scansData]) => {
        if (sData?.settings) setSettings(sData.settings);
        if (scansData?.scans) setScans(scansData.scans);
      })
      .catch((err) => setError(err.message));
  }, []);

  async function changeMode(mode) {
    setError(null);
    try {
      const data = await api.savePrivacyGuardSettings({ ...settings, mode });
      setSettings(data.settings);
    } catch (err) {
      setError(err.message);
    }
  }

  async function runAnalysis(event) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const preset = PRESETS[presetKey] || PRESETS.safe_login;
      const disclosedServices = disclosedText
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      const data = await api.analyzePrivacyGuard({
        targetUrl,
        mode: settings.mode,
        formFields: preset.formFields,
        requests: preset.requests,
        disclosedServices
      });
      setAssessment(data.assessment);
      const updated = await api.privacyGuardScans();
      if (updated?.scans) setScans(updated.scans);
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
          <h1>Privacy Guard</h1>
          <p className="lead">
            Classify sensitive data (Categories A–E), detect third-party destinations, assess risk
            with evidence, and enforce access protection modes.
          </p>
        </div>
        <span className="badge badge-cyan">{MODE_INFO[settings.mode]?.label}</span>
      </div>

      <ErrorBanner message={error} />

      <InfoBanner>
        Controlled environment analysis: actual passwords, tokens, and card values are automatically
        redacted before storage. Browser-wide blocking requires the browser extension integration.
      </InfoBanner>

      <div className="card" data-tour="pg-modes">
        <h2>Protection Mode</h2>
        <div className="grid grid-3">
          {Object.entries(MODE_INFO).map(([key, info]) => (
            <button
              key={key}
              type="button"
              className={`radio-card ${settings.mode === key ? "selected" : ""}`}
              style={{ textAlign: "left", borderRadius: 14 }}
              onClick={() => changeMode(key)}
            >
              <span className="title">{info.label}</span>
              <span className="desc">{info.desc}</span>
            </button>
          ))}
        </div>
      </div>

      <div className="card" data-tour="pg-analyzer">
        <h2>Analyze a Website Flow</h2>
        <form onSubmit={runAnalysis}>
          <div className="grid grid-2">
            <div className="field">
              <label htmlFor="pg-url">Target Website URL</label>
              <input
                id="pg-url"
                type="url"
                value={targetUrl}
                onChange={(e) => setTargetUrl(e.target.value)}
                required
              />
            </div>
            <div className="field">
              <label htmlFor="pg-preset">Controlled Observation Scenario</label>
              <select
                id="pg-preset"
                value={presetKey}
                onChange={(e) => {
                  const k = e.target.value;
                  setPresetKey(k);
                  setTargetUrl(PRESETS[k].targetUrl);
                  setDisclosedText(PRESETS[k].disclosedServices.join(", "));
                }}
              >
                {Object.entries(PRESETS).map(([k, p]) => (
                  <option key={k} value={k}>{p.label}</option>
                ))}
              </select>
            </div>
          </div>
          <div className="field">
            <label htmlFor="pg-disclosed">Disclosed Third-Party Services (comma-separated)</label>
            <input
              id="pg-disclosed"
              value={disclosedText}
              onChange={(e) => setDisclosedText(e.target.value)}
              placeholder="e.g. google-analytics, stripe"
            />
          </div>
          <button type="submit" className="btn btn-primary" disabled={busy}>
            {busy ? "Analyzing…" : "Run Privacy Guard"}
          </button>
        </form>
      </div>

      {assessment && (
        <div className="card" data-tour="pg-result">
          <div className="inline-actions" style={{ justifyContent: "space-between", marginBottom: 12 }}>
            <h2 style={{ margin: 0 }}>Assessment Result</h2>
            <div className="inline-actions">
              <span className={`badge ${riskBadge(assessment.overallRisk)}`}>Risk: {assessment.overallRisk}</span>
              <span className={`badge ${decisionBadge(assessment.decision)}`}>Decision: {assessment.decision}</span>
            </div>
          </div>
          <p>{assessment.decisionSummary}</p>

          <h3>Sensitive-Data Findings ({assessment.detections.length})</h3>
          <div className="table-wrap" style={{ marginBottom: 18 }}>
            <table>
              <thead>
                <tr>
                  <th>Field</th>
                  <th>Category</th>
                  <th>Detection</th>
                  <th>Location</th>
                  <th>Destination</th>
                  <th>Sample</th>
                </tr>
              </thead>
              <tbody>
                {assessment.detections.map((d, i) => (
                  <tr key={i}>
                    <td className="mono">{d.field}</td>
                    <td>{d.category}: {d.categoryName}</td>
                    <td>{d.observationType} ({d.confidence})</td>
                    <td className="mono">{d.location}</td>
                    <td className="mono">{d.destination}</td>
                    <td className="mono">{d.redactedSample}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <h3>Third-Party &amp; Destination Breakdown</h3>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Domain</th>
                  <th>Service</th>
                  <th>Party</th>
                  <th>Reqs</th>
                  <th>Explanation</th>
                </tr>
              </thead>
              <tbody>
                {assessment.destinations.map((dest) => (
                  <tr key={dest.domain}>
                    <td className="mono">{dest.domain}</td>
                    <td>{dest.service}</td>
                    <td>{dest.thirdParty ? "Third party" : "First party"}</td>
                    <td>{dest.requestCount}</td>
                    <td className="small">{dest.riskExplanation}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <div className="card">
        <h2>Decision History ({scans.length})</h2>
        {scans.length === 0 ? (
          <p className="muted small">No Privacy Guard scans recorded yet.</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Website</th>
                  <th>Mode</th>
                  <th>Risk</th>
                  <th>Decision</th>
                  <th>Time</th>
                </tr>
              </thead>
              <tbody>
                {scans.map((s) => (
                  <tr key={s.id}>
                    <td className="mono wrap-anywhere">{s.target}</td>
                    <td>{s.mode}</td>
                    <td><span className={`badge ${riskBadge(s.overallRisk)}`}>{s.overallRisk}</span></td>
                    <td><span className={`badge ${decisionBadge(s.decision)}`}>{s.decision}</span></td>
                    <td className="small muted">{formatDateTime(s.createdAt)}</td>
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
