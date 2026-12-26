import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api, formatDateTime } from "../api.js";
import { Spinner, EmptyState } from "../components/ui.jsx";

const LEVEL_CLASS = {
  Informational: "risk-info",
  Low: "risk-low",
  Medium: "risk-medium",
  High: "risk-high",
  Critical: "risk-critical",
};

function StatCard({ label, value, hint, tone }) {
  return (
    <div className={`stat-card ${tone ? `accent-${tone}` : ""}`}>
      <div className="label">{label}</div>
      <div className="value">{value}</div>
      {hint ? <div className="hint">{hint}</div> : null}
    </div>
  );
}

export default function Overview() {
  const [overview, setOverview] = useState(null);
  const [error, setError] = useState(null);

  useEffect(() => {
    api.overview()
      .then(setOverview)
      .catch((err) => setError(err.message));
  }, []);

  if (error) {
    return (
      <div>
        <div className="page-head">
          <div>
            <h1>Overview</h1>
            <p className="lead">Your Google account security workspace.</p>
          </div>
        </div>
        <div className="banner banner-error">{error}</div>
      </div>
    );
  }
  if (!overview) return <Spinner />;

  const hasApps = overview.apps.total > 0;
  const hasScans = overview.scans.total > 0;
  const google = overview.googleConnection ?? { connected: false, available: false };

  return (
    <div>
      <div className="page-head">
        <div>
          <h1>Your Google Account Security</h1>
          <p className="lead">
            Understand what applications request, what they could access, and what needs your attention.
            Every number on this page comes from your own records.
          </p>
        </div>
        <div className="inline-actions">
          <Link to="/app/scan" className="btn btn-primary">Scan a new OAuth URL</Link>
          <Link to="/app/apps" className="btn">Review connected applications</Link>
        </div>
      </div>

      <div className="card" style={{ marginBottom: 18 }}>
        <div className="inline-actions" style={{ justifyContent: "space-between", alignItems: "center" }}>
          <div>
            <h2 style={{ margin: 0 }}>Google account connection</h2>
            <p className="small muted" style={{ marginTop: 6 }}>
              {google.connected
                ? "Your Google account is linked with minimal identity permissions (openid, email, profile). TwinTrace never requests Gmail or other data scopes for itself."
                : google.available
                  ? "Connect your Google account with minimal identity permissions to organize connected-application records. TwinTrace never requests Gmail access for itself."
                  : "Google account linking is not configured on this deployment. You can still review applications manually and scan OAuth URLs."}
            </p>
          </div>
          <span className={`badge ${google.connected ? "badge-pass" : "badge-neutral"}`}>
            {google.connected ? "Connected" : "Not connected"}
          </span>
        </div>
      </div>

      <div className="grid grid-4">
        <StatCard
          label="Connected applications"
          value={hasApps ? overview.apps.total : "0"}
          hint={hasApps ? undefined : "No application records yet"}
          tone="cyan"
        />
        <StatCard
          label="Applications reviewed"
          value={overview.apps.reviewed}
          hint={`${overview.apps.needingAttention} need attention`}
        />
        <StatCard
          label="High-risk permission requests"
          value={overview.scans.highRisk}
          hint={hasScans ? "Scans rated High or Critical" : "No scans yet"}
          tone={overview.scans.highRisk > 0 ? "red" : undefined}
        />
        <StatCard
          label="Applications requiring attention"
          value={overview.apps.needingAttention}
          hint="Unreviewed or flagged records"
          tone={overview.apps.needingAttention > 0 ? "amber" : undefined}
        />
      </div>

      <div className="grid grid-sidebar" style={{ marginTop: 18 }}>
        <div className="card">
          <h2>Recent security scans</h2>
          {!hasScans ? (
            <EmptyState
              title="No OAuth URLs scanned yet"
              action={<Link to="/app/scan" className="btn btn-primary">Scan your first OAuth URL</Link>}
            >
              Paste an authorization URL (the page a site sends you to before you approve Google
              access) and TwinTrace explains every permission locally, before you approve anything.
            </EmptyState>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Endpoint host</th>
                    <th>Provider</th>
                    <th>Assessment</th>
                    <th>Scanned</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {overview.recentScans.map((scan) => (
                    <tr key={scan.id}>
                      <td className="mono">{scan.host ?? "Unknown host"}</td>
                      <td>{scan.provider ?? "Unknown"}</td>
                      <td>
                        <span className={`badge ${LEVEL_CLASS[scan.overallLevel] ?? ""}`}>
                          {scan.overallLevel}
                        </span>
                      </td>
                      <td className="small muted">{formatDateTime(scan.createdAt)}</td>
                      <td>
                        <Link to="/app/reports" className="btn btn-ghost btn-sm">View</Link>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div>
          <div className="card">
            <h2>Recent permission changes</h2>
            {overview.permissionChanges.length === 0 ? (
              <p className="small muted">
                No application records yet. Add applications you use with Google from the
                Connected Applications page.
              </p>
            ) : (
              <ul className="plain-list">
                {overview.permissionChanges.map((change) => (
                  <li key={change.id}>
                    <span className="app-name">{change.name}</span>
                    <span className={`badge ${LEVEL_CLASS[change.riskLevel] ?? "risk-info"}`}>
                      {change.riskLevel ?? "Unknown"}
                    </span>
                    <span className="small muted">{change.status}</span>
                  </li>
                ))}
              </ul>
            )}
          </div>
          <div className="card" style={{ marginTop: 18 }}>
            <h2>Latest security findings</h2>
            {overview.recentScans.length === 0 ? (
              <p className="small muted">Findings appear here after your first scan.</p>
            ) : (
              <ul className="plain-list">
                {overview.recentScans.slice(0, 3).flatMap((scan) =>
                  scan.summary
                    ? [{
                        key: scan.id,
                        level: scan.overallLevel,
                        text: `${scan.host ?? "Unknown host"}: ${scan.summary}`,
                      }]
                    : []
                ).map((item) => (
                  <li key={item.key}>
                    <span className={`badge ${LEVEL_CLASS[item.level] ?? ""}`}>{item.level}</span>
                    <span className="small">{item.text}</span>
                  </li>
                ))}
              </ul>
            )}
            <p className="small muted" style={{ marginTop: 10 }}>
              A finding describes what a permission <b>could</b> allow. It is not evidence that an
              application misuses data.
            </p>
          </div>
        </div>
      </div>
    </div>
  );
}
