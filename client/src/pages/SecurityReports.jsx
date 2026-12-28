import { useEffect, useState } from "react";
import { api, formatDateTime } from "../api.js";
import { RISK_LEVEL_CLASS } from "../lib/oauthEngine.js";
import { Spinner, EmptyState } from "../components/ui.jsx";

function LevelBadge({ level }) {
  return <span className={`badge ${RISK_LEVEL_CLASS[level] ?? ""}`}>{level}</span>;
}

function downloadJson(scan) {
  const blob = new Blob([JSON.stringify(scan, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = `twintrace-scan-${scan.id}.json`;
  link.click();
  URL.revokeObjectURL(url);
}

export default function SecurityReports() {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [expanded, setExpanded] = useState(null);

  async function load() {
    try {
      const result = await api.scans();
      setData(result);
      setError(null);
    } catch (err) {
      setError(err.message);
    }
  }

  useEffect(() => { load(); }, []);

  async function remove(id) {
    await api.deleteScan(id);
    load();
  }

  if (error) {
    return (
      <div>
        <div className="page-head">
          <div>
            <h1>Security Reports</h1>
            <p className="lead">Saved OAuth URL assessments with their full evidence.</p>
          </div>
        </div>
        <div className="banner banner-error">{error}</div>
      </div>
    );
  }
  if (!data) return <Spinner />;

  const scans = data.scans;

  return (
    <div>
      <div className="page-head">
        <div>
          <h1>Security Reports</h1>
          <p className="lead">
            Saved OAuth URL assessments. Reports store sanitized data only - authorization codes and
            tokens are never persisted.
          </p>
        </div>
      </div>

      <div className="card">
        <h2>Saved reports ({scans.length})</h2>
        {scans.length === 0 ? (
          <EmptyState
            title="No saved reports yet"
            action={<a className="btn btn-primary" href="/app/scan">Scan an OAuth URL</a>}
          >
            Reports you save from the scanner appear here with every finding, its evidence, and the
            recommended action.
          </EmptyState>
        ) : (
          <div className="report-list">
            {scans.map((scan) => (
              <div key={scan.id} className="report-row">
                <div className="report-row-main">
                  <div className="report-row-title">
                    <LevelBadge level={scan.overallLevel} />
                    <strong className="mono">{scan.host ?? "Unknown host"}</strong>
                    <span className="badge badge-neutral">{scan.source}</span>
                    <span className="small muted">{formatDateTime(scan.createdAt)}</span>
                  </div>
                  <div className="small">{scan.summary}</div>
                  {expanded === scan.id ? (
                    <div style={{ marginTop: 10 }}>
                      {scan.eventId || scan.clientId ? (
                        <div className="finding-card" style={{ marginBottom: 8 }}>
                          <div className="small"><strong>OAuth evidence</strong></div>
                          {scan.eventId ? <div className="small mono">Event ID: {scan.eventId}</div> : null}
                          {scan.clientId ? <div className="small mono">Client ID: {scan.clientId}</div> : null}
                          {scan.redirectHost ? <div className="small">Redirect hostname: {scan.redirectHost}</div> : null}
                          {scan.responseType ? <div className="small">Response type: {scan.responseType}</div> : null}
                          <div className="small">Protection mode: {scan.protectionMode ?? "unknown"}</div>
                          <div className="small">
                            Status: {scan.interactionStatus ?? "detected"} · Paused: {scan.paused ? "yes" : "no"}
                          </div>
                          {scan.userDecision ? <div className="small">User decision: {scan.userDecision}</div> : null}
                          {scan.detectionExplanation ? <div className="small muted">{scan.detectionExplanation}</div> : null}
                        </div>
                      ) : null}
                      {scan.scopes?.length ? (
                        <div>
                          <h3 className="small">Requested permissions</h3>
                          {scan.scopes.map((scope) => (
                            <div key={scope.id} className="finding-card">
                              <div className="finding-head">
                                <LevelBadge level={scope.sensitivity === "critical" ? "Critical" : scope.sensitivity === "high" ? "High" : scope.sensitivity === "medium" ? "Medium" : scope.sensitivity === "low" ? "Low" : "Informational"} />
                                <strong>{scope.service || "Unknown service"}</strong>
                              </div>
                              <div className="mono small">{scope.id}</div>
                              <div className="small">{scope.summary || scope.detail || "Unrecognized permission"}</div>
                              {scope.necessaryForPurpose !== null && scope.necessaryForPurpose !== undefined ? (
                                <div className="small muted">Necessary for declared purpose: {String(scope.necessaryForPurpose)}</div>
                              ) : (
                                <div className="small muted">Necessary for declared purpose: not established from the authorization request.</div>
                              )}
                            </div>
                          ))}
                        </div>
                      ) : null}
                      <h3 className="small">Findings</h3>
                      {scan.findings.length === 0 ? (
                        <p className="small muted">No findings recorded.</p>
                      ) : (
                        scan.findings.map((f) => (
                          <div key={f.id} className="finding-card">
                            <div className="finding-head">
                              <LevelBadge level={f.level} />
                              <strong>{f.title}</strong>
                              <span className="badge badge-neutral source-badge">{f.source}</span>
                            </div>
                            <div className="small" style={{ marginTop: 4 }}>{f.reason}</div>
                            <div className="small muted" style={{ marginTop: 2 }}>{f.action}</div>
                          </div>
                        ))
                      )}
                      <details className="small" style={{ marginTop: 8 }}>
                        <summary>Export raw JSON</summary>
                        <button className="btn btn-sm" style={{ marginTop: 6 }} onClick={() => downloadJson(scan)}>
                          Download JSON
                        </button>
                      </details>
                    </div>
                  ) : null}
                </div>
                <div className="app-row-actions">
                  <button className="btn btn-sm" onClick={() => setExpanded(expanded === scan.id ? null : scan.id)}>
                    {expanded === scan.id ? "Collapse" : "View findings"}
                  </button>
                  <button className="btn btn-ghost btn-sm" onClick={() => remove(scan.id)}>Delete</button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      <div className="banner banner-info" style={{ marginTop: 14 }}>
        <strong>Note:</strong> a report documents one authorization request at one point in time.
        Applications can change what they request later - re-scan regularly and check{" "}
        <a href="https://myaccount.google.com/connections" target="_blank" rel="noreferrer noopener">Google's connected-apps page</a>{" "}
        for what was actually granted.
      </div>
    </div>
  );
}
