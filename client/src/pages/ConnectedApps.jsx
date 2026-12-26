import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api, formatDateTime } from "../api.js";
import { SCOPE_CATALOGUE, classifyScope, GOOGLE_CONNECTIONS_URL, RISK_LEVEL_CLASS } from "../lib/oauthEngine.js";
import { Spinner, EmptyState } from "../components/ui.jsx";

const CONNECTION_TYPES = [
  { value: "sign_in_only", label: "Sign in with Google only (identity)" },
  { value: "data_access", label: "Receives access to Google data" },
  { value: "unknown", label: "Unknown / not yet determined" },
];

function LevelBadge({ level }) {
  return <span className={`badge ${RISK_LEVEL_CLASS[level] ?? ""}`}>{level}</span>;
}

function AddAppForm({ onCreated, catalogue }) {
  const [name, setName] = useState("");
  const [developer, setDeveloper] = useState("");
  const [connectionType, setConnectionType] = useState("unknown");
  const [scopeQuery, setScopeQuery] = useState("");
  const [selectedScopes, setSelectedScopes] = useState([]);
  const [error, setError] = useState(null);
  const [saving, setSaving] = useState(false);

  const matches = scopeQuery.trim()
    ? SCOPE_CATALOGUE.filter(
        (s) =>
          s.id.toLowerCase().includes(scopeQuery.toLowerCase()) ||
          s.service.toLowerCase().includes(scopeQuery.toLowerCase()) ||
          s.summary.toLowerCase().includes(scopeQuery.toLowerCase())
      ).slice(0, 8)
    : [];

  async function submit(e) {
    e.preventDefault();
    setSaving(true);
    setError(null);
    try {
      const result = await api.createApp({
        name,
        developer: developer || undefined,
        connectionType,
        grantedScopes: selectedScopes,
        source: "manual",
      });
      onCreated(result.app);
      setName("");
      setDeveloper("");
      setConnectionType("unknown");
      setSelectedScopes([]);
      setScopeQuery("");
    } catch (err) {
      setError(err.message);
    } finally {
      setSaving(false);
    }
  }

  return (
    <form onSubmit={submit} className="add-app-form">
      <h3 className="small" style={{ marginTop: 0 }}>Add an application record</h3>
      <p className="small muted" style={{ marginTop: 0 }}>
        Record what an application has been granted so you can review it later. The risk level is
        computed from the actual permissions you record - not invented.
      </p>
      <div className="form-row">
        <label className="small">Application name *</label>
        <input value={name} onChange={(e) => setName(e.target.value)} required maxLength={200} placeholder="e.g. Document Signer Pro" />
      </div>
      <div className="form-row">
        <label className="small">Developer (if known)</label>
        <input value={developer} onChange={(e) => setDeveloper(e.target.value)} maxLength={200} placeholder="Company or developer name" />
      </div>
      <div className="form-row">
        <label className="small">Connection type *</label>
        <select value={connectionType} onChange={(e) => setConnectionType(e.target.value)}>
          {CONNECTION_TYPES.map((t) => <option key={t.value} value={t.value}>{t.label}</option>)}
        </select>
      </div>
      <div className="form-row">
        <label className="small">Granted permissions</label>
        <input
          value={scopeQuery}
          onChange={(e) => setScopeQuery(e.target.value)}
          placeholder="Search permissions, e.g. Gmail or drive"
        />
        {matches.length > 0 ? (
          <div className="scope-search-results">
            {matches.map((s) => (
              <button
                key={s.id}
                type="button"
                className="scope-search-item"
                onClick={() => {
                  setSelectedScopes((prev) => prev.includes(s.id) ? prev : [...prev, s.id]);
                  setScopeQuery("");
                }}
              >
                <span className="small"><strong>{s.service}</strong> - {s.summary}</span>
                <span className="mono" style={{ fontSize: 11 }}>{s.id}</span>
              </button>
            ))}
          </div>
        ) : null}
        {selectedScopes.length > 0 ? (
          <div className="selected-scopes">
            {selectedScopes.map((id) => {
              const entry = classifyScope(id);
              return (
                <span key={id} className="scope-chip">
                  <span className="small">{entry.service}: {entry.summary}</span>
                  <button type="button" aria-label={`Remove ${id}`} onClick={() => setSelectedScopes((prev) => prev.filter((s) => s !== id))}>×</button>
                </span>
              );
            })}
          </div>
        ) : null}
      </div>
      {error ? <div className="banner banner-error">{error}</div> : null}
      <button className="btn btn-primary btn-sm" type="submit" disabled={saving || !name.trim()}>
        {saving ? "Saving…" : "Add record"}
      </button>
    </form>
  );
}

export default function ConnectedApps() {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [showForm, setShowForm] = useState(false);

  async function load() {
    try {
      const result = await api.apps();
      setData(result);
      setError(null);
    } catch (err) {
      setError(err.message);
    }
  }

  useEffect(() => { load(); }, []);

  async function review(id, status) {
    await api.reviewApp(id, status);
    load();
  }
  async function remove(id) {
    await api.deleteApp(id);
    load();
  }

  if (error) {
    return (
      <div>
        <div className="page-head">
          <div>
            <h1>Connected Applications</h1>
            <p className="lead">Review what your applications can access through Google.</p>
          </div>
        </div>
        <div className="banner banner-error">{error}</div>
      </div>
    );
  }
  if (!data) return <Spinner />;

  const apps = data.apps;
  const counts = data.counts;

  return (
    <div>
      <div className="page-head">
        <div>
          <h1>Connected Applications</h1>
          <p className="lead">
            Keep track of the applications connected to your Google account and what each one could access.
          </p>
        </div>
        <div className="inline-actions">
          <a className="btn btn-primary" href={GOOGLE_CONNECTIONS_URL} target="_blank" rel="noreferrer noopener">
            Open Google's connected-apps page
          </a>
          <button className="btn" type="button" onClick={() => setShowForm((v) => !v)}>
            {showForm ? "Close form" : "Add application record"}
          </button>
        </div>
      </div>

      <div className="banner banner-info">
        <strong>How this works:</strong> Google's official page (linked above) shows the actual
        third-party connections on your account and lets you remove them. TwinTrace keeps your own
        review records here, computes risk from the permissions you record, and - with the premium
        extension - can add records when it detects OAuth requests. TwinTrace never asks for your
        Google password, never reads your inbox to audit permissions, and never claims complete
        account coverage.
      </div>

      {showForm ? (
        <div className="card" style={{ marginTop: 14 }}>
          <AddAppForm catalogue={SCOPE_CATALOGUE} onCreated={() => { setShowForm(false); load(); }} />
        </div>
      ) : null}

      <div className="grid grid-3" style={{ marginTop: 14 }}>
        <div className="stat-card"><div className="label">Records</div><div className="value">{counts.total}</div></div>
        <div className="stat-card"><div className="label">Reviewed</div><div className="value">{counts.reviewed}</div></div>
        <div className="stat-card accent-red"><div className="label">High-risk</div><div className="value">{counts.highRisk}</div></div>
      </div>

      <div className="card" style={{ marginTop: 14 }}>
        <h2>Your records</h2>
        {apps.length === 0 ? (
          <EmptyState
            title="No application records yet"
            action={<button className="btn btn-primary" type="button" onClick={() => setShowForm(true)}>Add your first record</button>}
          >
            Check <a href={GOOGLE_CONNECTIONS_URL} target="_blank" rel="noreferrer noopener">Google's connected-apps page</a>,
            then record the applications you find here so TwinTrace can flag excessive permissions
            and keep a review history.
          </EmptyState>
        ) : (
          <div className="app-list">
            {apps.map((app) => (
              <div key={app.id} className="app-row">
                <div className="app-row-main">
                  <div className="app-row-title">
                    <strong>{app.name}</strong>
                    <LevelBadge level={app.riskLevel ?? "Informational"} />
                    <span className="badge badge-neutral">{app.connectionType.replace(/_/g, " ")}</span>
                    {app.source !== "manual" ? (
                      <span className="badge badge-neutral">imported via {app.source}</span>
                    ) : null}
                    <span className={`badge ${app.status === "reviewed" ? "badge-pass" : app.status === "flagged" ? "badge-fail" : "badge-neutral"}`}>
                      {app.status}
                    </span>
                  </div>
                  {app.developer ? <div className="small muted">Developer: {app.developer}</div> : null}
                  {app.grantedScopes.length > 0 ? (
                    <details className="small" style={{ marginTop: 6 }}>
                      <summary>{app.grantedScopes.length} recorded permission{app.grantedScopes.length === 1 ? "" : "s"}</summary>
                      <ul className="plain-list" style={{ marginTop: 6 }}>
                        {app.grantedScopes.map((id) => {
                          const entry = classifyScope(id);
                          return (
                            <li key={id}>
                              <span className="mono" style={{ fontSize: 12 }}>{id}</span>
                              <span className="small muted"> - {entry.known ? entry.summary : "unrecognized scope"}</span>
                            </li>
                          );
                        })}
                      </ul>
                    </details>
                  ) : (
                    <div className="small muted">No permissions recorded.</div>
                  )}
                  <div className="small muted" style={{ marginTop: 4 }}>
                    Last reviewed: {app.lastReviewedAt ? formatDateTime(app.lastReviewedAt) : "never"} · Updated {formatDateTime(app.updatedAt)}
                  </div>
                </div>
                <div className="app-row-actions">
                  {app.status !== "reviewed" ? (
                    <button className="btn btn-sm" onClick={() => review(app.id, "reviewed")}>Mark reviewed</button>
                  ) : null}
                  {app.status !== "flagged" ? (
                    <button className="btn btn-sm" onClick={() => review(app.id, "flagged")}>Flag</button>
                  ) : null}
                  <button className="btn btn-ghost btn-sm" onClick={() => remove(app.id)}>Delete</button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
