import { useMemo, useState } from "react";
import { api, formatDateTime } from "../api.js";
import { assessUrl, sanitizeUrl, RISK_LEVEL_CLASS } from "../lib/oauthEngine.js";
import { Spinner, EmptyState } from "../components/ui.jsx";

const EXAMPLES = [
  {
    label: "Gmail read + send",
    url: "https://accounts.google.com/o/oauth2/v2/auth?client_id=1234567890-abc123.apps.googleusercontent.com&redirect_uri=https%3A%2F%2Fmailhub.example.com%2Foauth%2Fcallback&response_type=code&scope=https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fgmail.readonly%20https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fgmail.send&access_type=offline&prompt=consent&state=f0c1d2e3",
  },
  {
    label: "Sign-in only",
    url: "https://accounts.google.com/o/oauth2/v2/auth?client_id=9876543210-def456.apps.googleusercontent.com&redirect_uri=https%3A%2F%2Fcomments.example.com%2Fauth%2Fgoogle&response_type=code&scope=openid%20email%20profile&state=abc123&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256",
  },
  {
    label: "Drive (full)",
    url: "https://accounts.google.com/o/oauth2/v2/auth?client_id=5555555555-ghi789.apps.googleusercontent.com&redirect_uri=https%3A%2F%2Fbackup.example.net%2Fcb&response_type=code&scope=https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fdrive&access_type=offline&state=state123",
  },
];

function LevelBadge({ level }) {
  return <span className={`badge ${RISK_LEVEL_CLASS[level] ?? ""}`}>{level}</span>;
}

function FindingCard({ finding }) {
  return (
    <div className="finding-card">
      <div className="finding-head">
        <LevelBadge level={finding.level} />
        <strong>{finding.title}</strong>
        <span className={`badge badge-neutral source-badge`}>{finding.source}</span>
      </div>
      <dl className="finding-detail">
        {finding.permission ? (
          <div><dt>Permission</dt><dd className="mono small">{finding.permission}</dd></div>
        ) : null}
        <div><dt>Reason</dt><dd className="small">{finding.reason}</dd></div>
        <div><dt>Potential impact</dt><dd className="small">{finding.impact}</dd></div>
        <div><dt>Evidence</dt><dd className="small mono">{finding.evidence}</dd></div>
        <div><dt>Recommended action</dt><dd className="small">{finding.action}</dd></div>
      </dl>
    </div>
  );
}

export default function ScanOAuth() {
  const [input, setInput] = useState("");
  const [saveState, setSaveState] = useState({ status: "idle", message: null });
  const [savedReports, setSavedReports] = useState(0);

  const assessment = useMemo(() => {
    if (!input.trim()) return null;
    const { error, assessment: result } = assessUrl(input, { parsedAt: Date.now() });
    return { error, result };
  }, [input]);

  const sanitizer = useMemo(() => (input.trim() ? sanitizeUrl(input) : null), [input]);

  async function saveReport() {
    setSaveState({ status: "saving", message: null });
    try {
      await api.saveScan(input);
      setSaveState({ status: "saved", message: "Report saved to your security reports." });
      setSavedReports((n) => n + 1);
    } catch (err) {
      setSaveState({ status: "error", message: err.message });
    }
  }

  const a = assessment?.result;
  const verifiedFindings = a?.findings.filter((f) => f.source === "verified") ?? [];
  const inferredFindings = a?.findings.filter((f) => f.source === "inferred") ?? [];

  return (
    <div>
      <div className="page-head">
        <div>
          <h1>Scan OAuth URL</h1>
          <p className="lead">
            Paste the Google authorization URL a site sends you to <b>before</b> you approve access.
            TwinTrace parses it locally - the URL is never opened, fetched, or shared, and tokens or
            codes are detected and stripped.
          </p>
        </div>
      </div>

      <div className="card">
        <label htmlFor="oauth-url" className="small"><strong>Authorization URL</strong></label>
        <textarea
          id="oauth-url"
          className="scan-input mono"
          rows={4}
          placeholder="https://accounts.google.com/o/oauth2/v2/auth?client_id=..."
          value={input}
          onChange={(e) => setInput(e.target.value)}
          spellCheck={false}
        />
        <div className="inline-actions" style={{ marginTop: 10 }}>
          {EXAMPLES.map((ex) => (
            <button
              key={ex.label}
              type="button"
              className="btn btn-soft btn-sm"
              onClick={() => { setInput(ex.url); setSaveState({ status: "idle", message: null }); }}
            >
              Try: {ex.label}
            </button>
          ))}
          {input ? (
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={() => { setInput(""); setSaveState({ status: "idle", message: null }); }}
            >
              Clear
            </button>
          ) : null}
        </div>
        {sanitizer?.wasCallback ? (
          <div className="banner banner-warn" style={{ marginTop: 12 }}>
            <strong>This looks like a callback URL.</strong> It contains authorization code or
            token parameters ({sanitizer.redactedParamNames.join(", ")}). TwinTrace removed those
            values and never stores them. Never paste callback URLs from your address bar into
            tools you do not trust.
          </div>
        ) : null}
      </div>

      {assessment?.error ? (
        <div className="banner banner-error" style={{ marginTop: 16 }}>{assessment.error}</div>
      ) : null}

      {a ? (
        <div style={{ marginTop: 16 }}>
          <div className="card">
            <div className="inline-actions" style={{ justifyContent: "space-between", alignItems: "flex-start" }}>
              <div>
                <h2 style={{ margin: 0 }}>Assessment</h2>
                <p className="small muted" style={{ marginTop: 6 }}>
                  {a.provider.provider} · {a.endpoint.host}
                  {a.provider.endpointKnown ? " (verified Google authorization endpoint)" : ""}
                  {!a.isHttps ? " · HTTP (unencrypted)" : ""}
                </p>
              </div>
              <div style={{ textAlign: "right" }}>
                <LevelBadge level={a.overall.level} />
                <p className="small muted" style={{ marginTop: 6, maxWidth: 420 }}>{a.overall.summary}</p>
              </div>
            </div>
            <div className="risk-counts">
              {Object.entries(a.counts).map(([level, count]) =>
                count > 0 ? (
                  <span key={level} className="risk-count">
                    <LevelBadge level={level} /> {count}
                  </span>
                ) : null
              )}
            </div>
            <div className="inline-actions" style={{ marginTop: 12 }}>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                onClick={saveReport}
                disabled={saveState.status === "saving"}
              >
                {saveState.status === "saving" ? "Saving…" : "Save report"}
              </button>
              {saveState.message ? (
                <span className={`small ${saveState.status === "error" ? "text-error" : "text-good"}`}>
                  {saveState.message}
                </span>
              ) : null}
            </div>
          </div>

          <div className="card" style={{ marginTop: 16 }}>
            <h2>Requested permissions ({a.params.scopes.length})</h2>
            {a.params.scopes.length === 0 ? (
              <p className="small muted">No scope parameter - this request asks for no Google data scopes.</p>
            ) : (
              <div className="scope-grid">
                {a.params.scopes.map((scope) => (
                  <div key={scope.id} className="scope-card">
                    <div className="scope-head">
                      <LevelBadge level={{ informational: "Informational", low: "Low", medium: "Medium", high: "High", critical: "Critical", unknown: "Medium" }[scope.sensitivity]} />
                      <strong>{scope.known ? scope.service : "Unknown service"}</strong>
                    </div>
                    <div className="mono small scope-id">{scope.id}</div>
                    <p className="small" style={{ margin: "6px 0 0" }}>{scope.known ? scope.summary : "Unrecognized scope - TwinTrace does not guess what it permits."}</p>
                    {scope.known && scope.capabilities.length > 0 ? (
                      <ul className="plain-list small" style={{ marginTop: 6 }}>
                        {scope.capabilities.map((c) => <li key={c}>{c}</li>)}
                      </ul>
                    ) : null}
                    <div className="small muted" style={{ marginTop: 6 }}>
                      Access type: {scope.access} · Category: {scope.category.replace(/_/g, " ")}
                      {" · "}
                      <a href={scope.docs} target="_blank" rel="noreferrer noopener">Google documentation</a>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="card" style={{ marginTop: 16 }}>
            <h2>Security findings ({a.findings.length})</h2>
            {verifiedFindings.length > 0 ? (
              <>
                <h3 className="small" style={{ marginTop: 4 }}>Verified - derived from parameters actually present in the URL</h3>
                {verifiedFindings.map((f) => <FindingCard key={f.id} finding={f} />)}
              </>
            ) : null}
            {inferredFindings.length > 0 ? (
              <>
                <h3 className="small" style={{ marginTop: 14 }}>Inferred - conclusions from missing or combined parameters</h3>
                {inferredFindings.map((f) => <FindingCard key={f.id} finding={f} />)}
              </>
            ) : null}
            {a.findings.length === 0 ? (
              <p className="small muted">No findings for this request shape.</p>
            ) : null}
            <div className="banner banner-info" style={{ marginTop: 12 }}>
              <strong>What this means:</strong> findings describe what the permission <b>could</b> allow -
              never proof of misuse or data theft. {" "}
              {a.limitations[0]}
            </div>
          </div>
        </div>
      ) : !assessment?.error ? (
        <div className="card" style={{ marginTop: 16 }}>
          <EmptyState title="Paste a URL to inspect it">
            You will see the authorization endpoint, client ID, redirect target, every requested
            Google permission with a plain-language explanation, and an explainable risk assessment -
            all computed locally before you approve anything.
          </EmptyState>
        </div>
      ) : null}
    </div>
  );
}
