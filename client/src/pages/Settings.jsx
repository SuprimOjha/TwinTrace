import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { api, formatDateTime } from "../api.js";
import { useAuth } from "../AuthContext.jsx";
import { ErrorBanner, WarnBanner } from "../components/ui.jsx";

function ExtensionKeysCard({ premium }) {
  const [keys, setKeys] = useState(null);
  const [newKey, setNewKey] = useState(null);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const [loaded, setLoaded] = useState(false);

  async function load() {
    try {
      const result = await api.keys();
      setKeys(result.keys);
      setError(null);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoaded(true);
    }
  }

  async function createKey() {
    setBusy(true);
    setError(null);
    try {
      const result = await api.createKey("Browser extension");
      setNewKey(result.key.key);
      load();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function revokeKey(id) {
    setBusy(true);
    try {
      await api.revokeKey(id);
      load();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  if (!loaded) {
    return (
      <div className="card" style={{ marginTop: 18 }}>
        <h2>Browser extension key</h2>
        <button className="btn btn-sm" onClick={load}>Manage extension keys</button>
      </div>
    );
  }

  return (
    <div className="card" style={{ marginTop: 18 }}>
      <h2>Browser extension key</h2>
      {!premium ? (
        <p className="small muted">
          The TwinTrace extension is a Premium feature. Upgrade to create an extension key and
          connect the extension to your account.
        </p>
      ) : (
        <p className="small muted">
          The extension authenticates with a per-account key - never with your password or session.
          The full key is shown only once at creation.
        </p>
      )}
      <ErrorBanner message={error} />
      {newKey ? (
        <div className="banner banner-warn">
          <strong>Copy your extension key now - it will not be shown again:</strong>
          <div className="mono" style={{ marginTop: 6, wordBreak: "break-all" }}>{newKey}</div>
        </div>
      ) : null}
      {keys && keys.length > 0 ? (
        <div className="table-wrap" style={{ margin: "10px 0" }}>
          <table>
            <thead>
              <tr><th>Name</th><th>Key</th><th>Created</th><th>Last used</th><th /></tr>
            </thead>
            <tbody>
              {keys.map((k) => (
                <tr key={k.id}>
                  <td>{k.name}</td>
                  <td className="mono small">{k.prefix}…</td>
                  <td className="small muted">{formatDateTime(k.createdAt)}</td>
                  <td className="small muted">{k.lastUsedAt ? formatDateTime(k.lastUsedAt) : "never"}</td>
                  <td><button className="btn btn-ghost btn-sm" disabled={busy} onClick={() => revokeKey(k.id)}>Revoke</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <p className="small muted" style={{ marginTop: 10 }}>No active extension keys.</p>
      )}
      {premium ? (
        <button className="btn btn-primary btn-sm" onClick={createKey} disabled={busy}>
          {busy ? "Working…" : "Create extension key"}
        </button>
      ) : (
        <a className="btn btn-primary btn-sm" href="/app/upgrade">Upgrade to Premium</a>
      )}
    </div>
  );
}

function DeleteAccountCard() {
  const [confirmText, setConfirmText] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const navigate = useNavigate();

  async function handleDelete() {
    setBusy(true);
    setError(null);
    try {
      await api.deleteAccount();
      navigate("/register");
    } catch (err) {
      setError(err.message);
      setBusy(false);
    }
  }

  return (
    <div className="card danger-card" style={{ marginTop: 18 }}>
      <h2>Delete account and data</h2>
      <p className="small muted">
        Deletes your account permanently, together with all saved scan reports, connected
        application records, extension keys, subscription records, billing history, and sessions.
        This cannot be undone.
      </p>
      <ErrorBanner message={error} />
      <div className="field">
        <label htmlFor="confirm-delete">Type DELETE to confirm</label>
        <input
          id="confirm-delete"
          value={confirmText}
          onChange={(e) => setConfirmText(e.target.value)}
          placeholder="DELETE"
          autoComplete="off"
        />
      </div>
      <button
        className="btn btn-danger"
        disabled={busy || confirmText !== "DELETE"}
        onClick={handleDelete}
      >
        {busy ? "Deleting…" : "Permanently delete my account"}
      </button>
    </div>
  );
}

export default function Settings() {
  const { user, refresh, premium } = useAuth();
  const navigate = useNavigate();
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [error, setError] = useState(null);
  const [success, setSuccess] = useState(null);
  const [busy, setBusy] = useState(false);

  async function handleChangePassword(event) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    setSuccess(null);
    try {
      await api.changePassword({ currentPassword, newPassword });
      setSuccess("Password changed. All other sessions remain valid.");
      setCurrentPassword("");
      setNewPassword("");
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleLogoutAll() {
    setBusy(true);
    try {
      await api.logoutAll();
      navigate("/login");
    } catch (err) {
      setError(err.message);
      setBusy(false);
    }
  }

  return (
    <div>
      <div className="page-head">
        <div>
          <h1>Settings</h1>
          <p className="lead">Manage your account, the extension connection, and your data.</p>
        </div>
      </div>

      <div className="grid grid-2">
        <div>
          <div className="card">
            <h2>Account</h2>
            <div className="kv-grid">
              <span className="k">Email</span>
              <span className="v">{user?.email}</span>
              <span className="k">Display name</span>
              <span className="v">{user?.displayName ?? "None"}</span>
              <span className="k">Member since</span>
              <span className="v">{formatDateTime(user?.createdAt)}</span>
              <span className="k">Plan</span>
              <span className="v">{premium ? "Premium" : "Free"}</span>
            </div>
          </div>

          <div className="card" style={{ marginTop: 18 }}>
            <h2>What TwinTrace stores</h2>
            <p className="small muted">
              TwinTrace stores: your email and a scrypt password hash; OAuth URL assessments you
              save (with codes and tokens stripped before storage); connected-application records
              you create; extension keys you generate; and subscription/billing records. TwinTrace
              never stores Google passwords, browser cookies, raw authorization codes, or access
              tokens. See the privacy documentation for details.
            </p>
          </div>

          <div className="card" style={{ marginTop: 18 }}>
            <h2>Sessions</h2>
            <p className="small muted">
              Signed in on other devices? Signing out everywhere revokes every session of this
              account, including this one.
            </p>
            <WarnBanner>
              <strong>Sign out everywhere</strong> immediately invalidates all sessions.
            </WarnBanner>
            <button className="btn btn-danger" onClick={handleLogoutAll} disabled={busy}>
              Sign out everywhere
            </button>
          </div>
        </div>

        <div>
          <div className="card">
            <h2>Change password</h2>
            <ErrorBanner message={error} />
            {success && <div className="form-success">{success}</div>}
            <form onSubmit={handleChangePassword}>
              <div className="field">
                <label htmlFor="current">Current password</label>
                <input id="current" type="password" value={currentPassword} onChange={(event) => setCurrentPassword(event.target.value)} autoComplete="current-password" required />
              </div>
              <div className="field">
                <label htmlFor="new">New password</label>
                <input id="new" type="password" value={newPassword} onChange={(event) => setNewPassword(event.target.value)} autoComplete="new-password" required minLength={8} />
              </div>
              <button type="submit" className="btn btn-primary" disabled={busy}>
                {busy ? "Saving…" : "Change password"}
              </button>
            </form>
          </div>

          <ExtensionKeysCard premium={premium} />

          <DeleteAccountCard />
        </div>
      </div>
    </div>
  );
}
