import { NavLink, Link, Outlet, useNavigate, useLocation } from "react-router-dom";
import { useAuth } from "../AuthContext.jsx";

const NAV_ICONS = {
  overview: "M3 12h7V3H3v9zm0 9h7v-6H3v6zm11 0h7V10h-7v11zm0-18v5h7V3h-7z",
  scan: "M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zm0 3a4 4 0 0 1 4 4M21 21l-5-5",
  apps: "M4 5h7v7H4V5zm9 0h7v7h-7V5zM4 14h7v5H4v-5zm9 0h7v5h-7v-5z",
  reports: "M6 2h9l5 5v15H6V2zM14 2v6h6M9 13h6M9 17h6",
  upgrade: "M12 3l3 7h5l-4 5 2 7-6-4-6 4 2-7-4-5h5l3-7z",
  settings: "M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6zm8-3a8 8 0 0 1-.4 2.4l2 1.6-2 3.4-2.4-1a8 8 0 0 1-2 1.2L14.8 22h-4l-.4-2.4a8 8 0 0 1-2-1.2l-2.4 1-2-3.4 2-1.6A8 8 0 0 1 4 12a8 8 0 0 1 .4-2.4l-2-1.6 2-3.4 2.4 1a8 8 0 0 1 2-1.2L9.2 2h4l.4 2.4a8 8 0 0 1 2 1.2l2.4-1 2 3.4-2 1.6A8 8 0 0 1 20 9z"
};

function NavIcon({ path }) {
  return (
    <svg className="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round">
      <path d={path} />
    </svg>
  );
}

export default function AppShell() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();

  async function handleLogout() {
    await logout();
    navigate("/login");
  }

  const crumb = {
    "/app": "Overview",
    "/app/scan": "Scan OAuth URL",
    "/app/apps": "Connected Applications",
    "/app/reports": "Security Reports",
    "/app/upgrade": "Upgrade to Premium",
    "/app/settings": "Settings"
  }[location.pathname] ?? "TwinTrace";

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <Link to="/app" className="sidebar-brand" style={{ textDecoration: "none" }}>
          <img src="/twintrace-logo.png" alt="TwinTrace" style={{ width: "auto", height: 36, borderRadius: 0 }} />
        </Link>
        <nav className="nav" aria-label="Primary">
          <div className="nav-section">Workspace</div>
          <NavLink to="/app" end className={({ isActive }) => `nav-link${isActive ? " active" : ""}`}>
            <NavIcon path={NAV_ICONS.overview} /> Overview
          </NavLink>
          <NavLink to="/app/scan" className={({ isActive }) => `nav-link${isActive ? " active" : ""}`}>
            <NavIcon path={NAV_ICONS.scan} /> Scan OAuth URL
          </NavLink>
          <NavLink to="/app/apps" className={({ isActive }) => `nav-link${isActive ? " active" : ""}`}>
            <NavIcon path={NAV_ICONS.apps} /> Connected Applications
          </NavLink>
          <NavLink to="/app/reports" className={({ isActive }) => `nav-link${isActive ? " active" : ""}`}>
            <NavIcon path={NAV_ICONS.reports} /> Security Reports
          </NavLink>
          <div className="nav-section">Account</div>
          <NavLink to="/app/upgrade" className={({ isActive }) => `nav-link${isActive ? " active" : ""}`}>
            <NavIcon path={NAV_ICONS.upgrade} /> Upgrade to Premium
          </NavLink>
          <NavLink to="/app/settings" className={({ isActive }) => `nav-link${isActive ? " active" : ""}`}>
            <NavIcon path={NAV_ICONS.settings} /> Settings
          </NavLink>
        </nav>

        <div className="sidebar-card" aria-label="TwinTrace Premium extension">
          <div className="sidebar-card-title">Premium extension</div>
          <p className="small muted" style={{ margin: "6px 0 10px" }}>
            Automatic OAuth monitoring and protection while you browse.
          </p>
          <Link to="/app/upgrade" className="btn btn-primary btn-sm" style={{ width: "100%" }}>
            Get the extension
          </Link>
        </div>

        <div className="sidebar-footer">
          Know what applications can access.
          <br />
          Understand what you share.
        </div>
      </aside>
      <div className="main">
        <header className="topbar">
          <div className="crumb">
            <strong>{crumb}</strong>
          </div>
          <div className="topbar-actions">
            <span className="user-chip">
              <span className="avatar">{(user?.displayName || user?.email || "?").slice(0, 1).toUpperCase()}</span>
              <span>{user?.email}</span>
            </span>
            <button className="btn-ghost btn-sm" onClick={handleLogout}>Sign out</button>
          </div>
        </header>
        <main className="content">
          {user?.storageMode === "local" && (
            <div className="banner banner-warn" role="status">
              <strong>Local account mode:</strong> The TwinTrace backend is currently unavailable.
              This account and its reports are stored only in this browser and will not sync to other devices.
              Reconnect the backend for shared, server-backed accounts.
            </div>
          )}
          <Outlet />
        </main>
      </div>
    </div>
  );
}
