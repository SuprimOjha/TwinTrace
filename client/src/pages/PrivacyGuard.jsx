import { useEffect, useState } from "react";
import { api, formatDateTime } from "../api.js";
import { ErrorBanner, InfoBanner, WarnBanner } from "../components/ui.jsx";

const MODE_INFO = {
  monitoring: {
    label: "Monitoring Mode",
    desc: "Observes website behavior and records evidence without blocking or interrupting actions."
  },
  warning: {
    label: "Warning Mode",
    desc: "Warns on suspicious or unverified data handling and requires user review before protected interactions."
  },
  protection: {
    label: "Protection Mode",
    desc: "Blocks protected login/submission actions when a high-confidence configured violation is detected."
  }
};

const WORKFLOW_STEPS = [
  "1. Enter URL",
  "2. Controlled Scan",
  "3. Sensitive Data",
  "4. Destinations",
  "5. Risk Evaluation",
  "6. Decision"
];

const EVIDENCE_PRESETS = {
  safe_login: {
    label: "First-party HTTPS Login (ALLOW)",
    targetUrl: "https://app.example.test/login",
    formFields: [
      { name: "email", type: "email", value: "alex@example.test" },
      { name: "password", type: "password", value: "synthetic-pass-1" }
    ],
    requests: [
      { url: "https://app.example.test/api/login", method: "POST", body: { email: "alex@example.test", password: "synthetic-pass-1" } }
    ],
    disclosedServices: []
  },
  uncertain_site: {
    label: "Unrecognized Third-Party Beacon (WARN)",
    targetUrl: "https://demo.example.test/",
    formFields: [{ name: "email", type: "email", value: "alex@example.test" }],
    requests: [
      { url: "https://unknown-tracker.test/pixel?utm_source=demo&cid=anon1", method: "GET", body: {} }
    ],
    disclosedServices: []
  },
  leaky_checkout: {
    label: "Third-Party Secret & Card Leak (BLOCK in Protection)",
    targetUrl: "https://shop.example.test/checkout",
    formFields: [
      { name: "email", type: "email", value: "alex@example.test" },
      { name: "card_number", type: "text", value: "4111111111111111" }
    ],
    requests: [
      { url: "https://shop.example.test/api/order", method: "POST", body: { email: "alex@example.test" } },
      { url: "https://ads.test/collect?email=alex@example.test", method: "POST", body: { password: "synthetic-password", card_number: "4111111111111111" } },
      { url: "https://www.google-analytics.com/g/collect?cid=12345", method: "POST", body: {} }
    ],
    disclosedServices: ["google-analytics"]
  },
  unverified_empty: {
    label: "Unverified Site (Zero Observations -> WARN)",
    targetUrl: "https://unverified.example.test/",
    formFields: [],
    requests: [],
    disclosedServices: []
  }
};

function riskBadge(level) {
  if (level === "Low") return "badge-pass";
  if (level === "Medium") return "badge-inconclusive";
  return "badge-fail";
}

function decisionBadge(codeOrLabel) {
  const c = String(codeOrLabel || "").toUpperCase();
  if (c === "ALLOW") return "badge-pass";
  if (c === "BLOCK") return "badge-fail";
  return "badge-inconclusive";
}

function sourceLabel(src) {
  if (src === "controlled_playwright") return "Controlled Playwright";
  if (src === "browser_extension") return "Browser Extension";
  return "Submitted Evidence";
}

export default function PrivacyGuard() {
  const [settings, setSettings] = useState({
    mode: "warning",
    blockHighRisk: true,
    warnMediumRisk: true,
    rules: {
      blockThirdPartySecrets: true,
      blockHighRiskPiiToThirdParty: false,
      warnOnThirdPartyPii: true,
      warnOnUnknownThirdParty: true,
      warnOnInsecurePassword: true,
      blockOnInsecurePassword: false,
      warnOnUnverifiedSite: true,
      blockedDomains: [],
      trustedDomains: []
    }
  });
  const [supportedFixtures, setSupportedFixtures] = useState([]);
  const [blockedInput, setBlockedInput] = useState("");
  const [trustedInput, setTrustedInput] = useState("");
  const [history, setHistory] = useState({ all: [], warnings: [], blocks: [], allows: [], counts: { total: 0, allow: 0, warn: 0, block: 0 } });
  const [historyTab, setHistoryTab] = useState("all");

  const [targetUrl, setTargetUrl] = useState("");
  const [disclosedText, setDisclosedText] = useState("");
  const [analysisMethod, setAnalysisMethod] = useState("playwright");
  const [presetKey, setPresetKey] = useState("safe_login");
  const [assessment, setAssessment] = useState(null);
  const [assessmentId, setAssessmentId] = useState(null);
  const [ackStatus, setAckStatus] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const [ruleSaved, setRuleSaved] = useState("");

  async function refreshHistory() {
    const h = await api.privacyGuardHistory();
    if (h?.all) setHistory(h);
  }

  useEffect(() => {
    Promise.all([api.privacyGuardSettings(), api.privacyGuardHistory()])
      .then(([sData, hData]) => {
        if (sData?.settings) {
          setSettings(sData.settings);
          setBlockedInput((sData.settings.rules?.blockedDomains || []).join(", "));
          setTrustedInput((sData.settings.rules?.trustedDomains || []).join(", "));
        }
        if (Array.isArray(sData?.supportedFixtures) && sData.supportedFixtures.length > 0) {
          setSupportedFixtures(sData.supportedFixtures);
          setTargetUrl(sData.supportedFixtures[0].url);
        }
        if (hData?.all) setHistory(hData);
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

  async function saveRules(event) {
    event.preventDefault();
    setError(null);
    setRuleSaved("");
    const rules = {
      ...settings.rules,
      blockedDomains: blockedInput.split(",").map((s) => s.trim()).filter(Boolean),
      trustedDomains: trustedInput.split(",").map((s) => s.trim()).filter(Boolean)
    };
    try {
      const data = await api.savePrivacyGuardRules(rules);
      setSettings((prev) => ({ ...prev, rules: data.rules }));
      setRuleSaved("Protection rules saved.");
      setTimeout(() => setRuleSaved(""), 2500);
    } catch (err) {
      setError(err.message);
    }
  }

  async function runGate(event) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    setAckStatus(null);
    const disclosedServices = disclosedText.split(",").map((s) => s.trim()).filter(Boolean);

    try {
      let data;
      if (analysisMethod === "playwright") {
        data = await api.scanPrivacyGuard({
          targetUrl: targetUrl.trim(),
          mode: settings.mode,
          disclosedServices
        });
      } else {
        const preset = EVIDENCE_PRESETS[presetKey] || EVIDENCE_PRESETS.safe_login;
        data = await api.analyzePrivacyGuard({
          targetUrl: targetUrl.trim() || preset.targetUrl,
          mode: settings.mode,
          formFields: preset.formFields,
          requests: preset.requests,
          disclosedServices,
          analysisSource: "submitted_evidence"
        });
      }
      setAssessment(data.assessment);
      setAssessmentId(data.id || null);
      await refreshHistory();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleAcknowledge(action) {
    if (!assessmentId) return;
    setError(null);
    try {
      await api.acknowledgePrivacyGuardScan(assessmentId, action);
      setAckStatus(action === "proceed" ? "Review recorded: user chose to continue." : "Review recorded: user aborted interaction.");
      await refreshHistory();
    } catch (err) {
      setError(err.message);
    }
  }

  const displayedScans =
    historyTab === "warnings"
      ? history.warnings
      : historyTab === "blocks"
        ? history.blocks
        : history.all;

  return (
    <div>
      <div className="page-head">
        <div>
          <h1>Privacy Gate</h1>
          <p className="lead">
            Sensitive-data access protection workflow: inspect a supported website in a controlled
            browser, detect sensitive data destinations, evaluate risk against your rules, and
            return an evidence-based ALLOW / WARN / BLOCK decision.
          </p>
        </div>
        <span className="badge badge-cyan">{MODE_INFO[settings.mode]?.label}</span>
      </div>

      <div className="card" style={{ padding: "12px 16px", marginBottom: 16 }}>
        <div className="inline-actions" style={{ flexWrap: "wrap", gap: 8 }}>
          {WORKFLOW_STEPS.map((step, i) => (
            <span key={step} className={`badge ${assessment && i === 5 ? decisionBadge(assessment.decisionCode) : "badge-neutral"}`}>
              {step}
            </span>
          ))}
        </div>
      </div>

      <ErrorBanner message={error} />

      <InfoBanner>
        <strong>Controlled Playwright testing vs. real browser protection:</strong> Server-side
        Privacy Gate scans run isolated headless Chromium against supported fixtures only and never
        claim browser-wide real-time protection. For live website protection, install the TwinTrace
        Browser Extension (v2.0 MV3) from Plans &amp; Billing.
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
        <h2>Inspect Website Access</h2>
        <div className="inline-actions" style={{ marginBottom: 14 }}>
          <button
            type="button"
            className={`btn btn-sm ${analysisMethod === "playwright" ? "btn-primary" : "btn-ghost"}`}
            onClick={() => setAnalysisMethod("playwright")}
          >
            Controlled Browser Scan (Playwright)
          </button>
          <button
            type="button"
            className={`btn btn-sm ${analysisMethod === "evidence" ? "btn-primary" : "btn-ghost"}`}
            onClick={() => {
              setAnalysisMethod("evidence");
              setTargetUrl(EVIDENCE_PRESETS[presetKey].targetUrl);
              setDisclosedText(EVIDENCE_PRESETS[presetKey].disclosedServices.join(", "));
            }}
          >
            Evaluate Synthetic Observation Preset
          </button>
        </div>

        <form onSubmit={runGate}>
          <div className="grid grid-2">
            <div className="field">
              <label htmlFor="pg-url">Website URL</label>
              <input
                id="pg-url"
                type="url"
                value={targetUrl}
                onChange={(e) => setTargetUrl(e.target.value)}
                placeholder="https://example.com or select a supported fixture below"
                required
              />
            </div>

            {analysisMethod === "playwright" ? (
              <div className="field">
                <label htmlFor="pg-fixture">Quick-select Supported Controlled Fixture</label>
                <select
                  id="pg-fixture"
                  value={supportedFixtures.some((f) => f.url === targetUrl) ? targetUrl : ""}
                  onChange={(e) => {
                    if (e.target.value) setTargetUrl(e.target.value);
                  }}
                >
                  <option value="">Custom URL (unsupported external URLs return WARN)</option>
                  {supportedFixtures.map((f) => (
                    <option key={f.id} value={f.url}>{f.label}</option>
                  ))}
                </select>
              </div>
            ) : (
              <div className="field">
                <label htmlFor="pg-preset">Synthetic Scenario</label>
                <select
                  id="pg-preset"
                  value={presetKey}
                  onChange={(e) => {
                    const k = e.target.value;
                    setPresetKey(k);
                    setTargetUrl(EVIDENCE_PRESETS[k].targetUrl);
                    setDisclosedText(EVIDENCE_PRESETS[k].disclosedServices.join(", "));
                  }}
                >
                  {Object.entries(EVIDENCE_PRESETS).map(([k, p]) => (
                    <option key={k} value={k}>{p.label}</option>
                  ))}
                </select>
              </div>
            )}
          </div>

          <div className="field">
            <label htmlFor="pg-disclosed">Disclosed Third-Party Services (comma-separated, optional)</label>
            <input
              id="pg-disclosed"
              value={disclosedText}
              onChange={(e) => setDisclosedText(e.target.value)}
              placeholder="e.g. google-analytics, stripe"
            />
          </div>
          <button type="submit" className="btn btn-primary" disabled={busy}>
            {busy ? "Scanning & Evaluating…" : analysisMethod === "playwright" ? "Run Controlled Browser Scan" : "Evaluate Observations"}
          </button>
        </form>
      </div>

      {assessment && (
        <div className="card" data-tour="pg-result">
          <div className="inline-actions" style={{ justifyContent: "space-between", flexWrap: "wrap", marginBottom: 12 }}>
            <div>
              <h2 style={{ margin: 0 }}>Decision: {assessment.decisionCode} ({assessment.decision})</h2>
              <span className="small muted">Source: {sourceLabel(assessment.analysisSource)}</span>
            </div>
            <div className="inline-actions">
              <span className={`badge ${riskBadge(assessment.overallRisk)}`}>Risk: {assessment.overallRisk}</span>
              <span className={`badge ${decisionBadge(assessment.decisionCode)}`}>{assessment.decisionCode}</span>
            </div>
          </div>

          {assessment.decisionCode === "BLOCK" ? (
            <WarnBanner>
              <strong>PROTECTED ACTION BLOCKED:</strong> {assessment.decisionSummary}
            </WarnBanner>
          ) : assessment.decisionCode === "WARN" ? (
            <WarnBanner>
              <strong>REVIEW REQUIRED:</strong> {assessment.decisionSummary}
              {!ackStatus && (
                <div className="inline-actions" style={{ marginTop: 10 }}>
                  <button type="button" className="btn btn-ghost btn-sm" onClick={() => handleAcknowledge("abort")}>
                    Do Not Proceed
                  </button>
                  <button type="button" className="btn btn-primary btn-sm" onClick={() => handleAcknowledge("proceed")}>
                    I Reviewed Evidence — Record Acknowledge
                  </button>
                </div>
              )}
              {ackStatus && <div className="small" style={{ marginTop: 8 }}><strong>{ackStatus}</strong></div>}
            </WarnBanner>
          ) : (
            <InfoBanner>
              <strong>ALLOW:</strong> {assessment.decisionSummary}
            </InfoBanner>
          )}

          {assessment.matchedRules?.length > 0 && (
            <>
              <h3>Triggered Rules ({assessment.matchedRules.length})</h3>
              <ul style={{ margin: "0 0 14px", paddingLeft: 20, fontSize: 13.5 }}>
                {assessment.matchedRules.map((r, i) => (
                  <li key={i}><strong>{r.rule}</strong> ({r.severity}): {r.reason}</li>
                ))}
              </ul>
            </>
          )}

          <h3>Detection Evidence ({assessment.detections?.length || 0})</h3>
          {!assessment.detections?.length ? (
            <p className="small muted">No sensitive fields detected in the inspected scope.</p>
          ) : (
            <div className="table-wrap" style={{ marginBottom: 16 }}>
              <table>
                <thead>
                  <tr>
                    <th>Field</th>
                    <th>Category</th>
                    <th>Observation</th>
                    <th>Location</th>
                    <th>Destination</th>
                    <th>Redacted Sample</th>
                  </tr>
                </thead>
                <tbody>
                  {assessment.detections.map((d, i) => (
                    <tr key={i}>
                      <td className="mono">{d.field}</td>
                      <td>{d.category}: {d.categoryName}</td>
                      <td>{d.observationType} ({d.confidence})</td>
                      <td className="mono">{d.location}</td>
                      <td className="mono">{d.destination} {d.thirdParty ? "(3rd party)" : "(1st party)"}</td>
                      <td className="mono">{d.redactedSample}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <h3>Destination Details ({assessment.destinations?.length || 0})</h3>
          {!assessment.destinations?.length ? (
            <p className="small muted">No network destinations captured.</p>
          ) : (
            <div className="table-wrap" style={{ marginBottom: 16 }}>
              <table>
                <thead>
                  <tr>
                    <th>Domain</th>
                    <th>Service</th>
                    <th>Party</th>
                    <th>Reqs</th>
                    <th>Observed Params</th>
                    <th>Explanation</th>
                  </tr>
                </thead>
                <tbody>
                  {assessment.destinations.map((dest) => (
                    <tr key={dest.domain}>
                      <td className="mono">{dest.domain}</td>
                      <td>{dest.service}</td>
                      <td>{dest.thirdParty ? (dest.trusted ? "Trusted 3rd" : "Third party") : "First party"}</td>
                      <td>{dest.requestCount}</td>
                      <td className="mono small">{(dest.observedParams || []).join(", ") || "None"}</td>
                      <td className="small">{dest.riskExplanation}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <h3>Scan Scope &amp; Limitations</h3>
          <ul className="small muted" style={{ margin: 0, paddingLeft: 18 }}>
            {(assessment.scanLimitations || []).map((l, i) => <li key={i}>{l}</li>)}
          </ul>
        </div>
      )}

      <div className="card">
        <h2>User-Configurable Rules</h2>
        <form onSubmit={saveRules}>
          <div className="grid grid-2" style={{ gap: 10, marginBottom: 12 }}>
            <label className="small" style={{ display: "flex", gap: 8, alignItems: "center" }}>
              <input
                type="checkbox"
                checked={Boolean(settings.rules?.blockThirdPartySecrets)}
                onChange={(e) => setSettings((p) => ({ ...p, rules: { ...p.rules, blockThirdPartySecrets: e.target.checked } }))}
              />
              Block Category B/C/E (auth secrets, cards, health) sent to third parties
            </label>
            <label className="small" style={{ display: "flex", gap: 8, alignItems: "center" }}>
              <input
                type="checkbox"
                checked={Boolean(settings.rules?.blockHighRiskPiiToThirdParty)}
                onChange={(e) => setSettings((p) => ({ ...p, rules: { ...p.rules, blockHighRiskPiiToThirdParty: e.target.checked } }))}
              />
              Strict mode: Block Category A (email/phone) sent to third parties
            </label>
            <label className="small" style={{ display: "flex", gap: 8, alignItems: "center" }}>
              <input
                type="checkbox"
                checked={Boolean(settings.rules?.warnOnUnknownThirdParty)}
                onChange={(e) => setSettings((p) => ({ ...p, rules: { ...p.rules, warnOnUnknownThirdParty: e.target.checked } }))}
              />
              Warn on unrecognized third-party destinations
            </label>
            <label className="small" style={{ display: "flex", gap: 8, alignItems: "center" }}>
              <input
                type="checkbox"
                checked={Boolean(settings.rules?.warnOnInsecurePassword)}
                onChange={(e) => setSettings((p) => ({ ...p, rules: { ...p.rules, warnOnInsecurePassword: e.target.checked } }))}
              />
              Warn on plain HTTP password forms
            </label>
            <label className="small" style={{ display: "flex", gap: 8, alignItems: "center" }}>
              <input
                type="checkbox"
                checked={Boolean(settings.rules?.blockOnInsecurePassword)}
                onChange={(e) => setSettings((p) => ({ ...p, rules: { ...p.rules, blockOnInsecurePassword: e.target.checked } }))}
              />
              Block plain HTTP password forms (in Protection Mode)
            </label>
            <label className="small" style={{ display: "flex", gap: 8, alignItems: "center" }}>
              <input
                type="checkbox"
                checked={Boolean(settings.rules?.warnOnUnverifiedSite)}
                onChange={(e) => setSettings((p) => ({ ...p, rules: { ...p.rules, warnOnUnverifiedSite: e.target.checked } }))}
              />
              Never auto-approve unverified sites (return WARN)
            </label>
          </div>
          <div className="grid grid-2">
            <div className="field">
              <label htmlFor="pg-blocked">Custom Blocked Domains (comma-separated)</label>
              <input
                id="pg-blocked"
                value={blockedInput}
                onChange={(e) => setBlockedInput(e.target.value)}
                placeholder="e.g. shady-tracker.test, evil-ads.example"
              />
            </div>
            <div className="field">
              <label htmlFor="pg-trusted">Custom Trusted Allowlist Domains (comma-separated)</label>
              <input
                id="pg-trusted"
                value={trustedInput}
                onChange={(e) => setTrustedInput(e.target.value)}
                placeholder="e.g. api.stripe.com"
              />
            </div>
          </div>
          <div className="inline-actions">
            <button type="submit" className="btn btn-primary btn-sm">Save Rules</button>
            {ruleSaved && <span className="small" style={{ color: "#155724" }}>{ruleSaved}</span>}
          </div>
        </form>
      </div>

      <div className="card">
        <div className="inline-actions" style={{ justifyContent: "space-between", flexWrap: "wrap", marginBottom: 12 }}>
          <h2 style={{ margin: 0 }}>Decision History ({history.counts?.total || 0})</h2>
          <div className="inline-actions">
            <button
              type="button"
              className={`btn btn-sm ${historyTab === "all" ? "btn-primary" : "btn-ghost"}`}
              onClick={() => setHistoryTab("all")}
            >
              All ({history.counts?.total || 0})
            </button>
            <button
              type="button"
              className={`btn btn-sm ${historyTab === "warnings" ? "btn-primary" : "btn-ghost"}`}
              onClick={() => setHistoryTab("warnings")}
            >
              Warning History ({history.counts?.warn || 0})
            </button>
            <button
              type="button"
              className={`btn btn-sm ${historyTab === "blocks" ? "btn-primary" : "btn-ghost"}`}
              onClick={() => setHistoryTab("blocks")}
            >
              Block History ({history.counts?.block || 0})
            </button>
          </div>
        </div>
        {displayedScans.length === 0 ? (
          <p className="muted small">No matching decisions recorded yet.</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Website</th>
                  <th>Source</th>
                  <th>Mode</th>
                  <th>Risk</th>
                  <th>Decision</th>
                  <th>Explanation</th>
                  <th>Time</th>
                </tr>
              </thead>
              <tbody>
                {displayedScans.map((s) => (
                  <tr key={s.id}>
                    <td className="mono wrap-anywhere">{s.target}</td>
                    <td className="small">{sourceLabel(s.analysisSource)}</td>
                    <td>{s.mode}</td>
                    <td><span className={`badge ${riskBadge(s.overallRisk)}`}>{s.overallRisk}</span></td>
                    <td>
                      <span className={`badge ${decisionBadge(s.decisionCode || s.decision)}`}>
                        {s.decisionCode || s.decision}
                      </span>
                      {s.userAcknowledgement && (
                        <div className="small muted">Ack: {s.userAcknowledgement}</div>
                      )}
                    </td>
                    <td className="small">{s.explanation || s.decisionSummary}</td>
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
