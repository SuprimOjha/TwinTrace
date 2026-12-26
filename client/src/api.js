const BASE = import.meta.env.VITE_API_URL || "/api";

export class ApiError extends Error {
  constructor(message, status, field) {
    super(message);
    this.status = status;
    this.field = field;
  }
}

/**
 * TwinTrace API client.
 *
 * There is deliberately NO offline demo mode that fabricates security
 * results. When the backend is unreachable, calls fail and screens show
 * honest error/empty states. The OAuth URL scanner itself works fully
 * offline because parsing and classification are local (see lib/oauthEngine.js).
 */
async function request(path, { method = "GET", body } = {}) {
  let response;
  try {
    response = await fetch(`${BASE}${path}`, {
      method,
      credentials: BASE.startsWith("http") ? "include" : "same-origin",
      headers: body !== undefined ? { "Content-Type": "application/json" } : undefined,
      body: body !== undefined ? JSON.stringify(body) : undefined
    });
  } catch {
    throw new ApiError(
      "The TwinTrace backend is not reachable. You can still scan OAuth URLs locally - saving reports requires a connected backend.",
      0
    );
  }

  const contentType = response.headers.get("content-type") ?? "";
  if (!contentType.includes("application/json")) {
    // Static host (e.g. Netlify) serving only the SPA without the API.
    if (response.status === 404) {
      throw new ApiError(
        "The TwinTrace backend is not connected on this deployment. Configure VITE_API_URL to point at your API service.",
        0
      );
    }
  }

  let data = null;
  if (contentType.includes("application/json")) {
    data = await response.json().catch(() => null);
  }

  if (!response.ok) {
    throw new ApiError(
      data?.error ?? `Request failed (${response.status}).`,
      response.status,
      data?.field
    );
  }
  return data;
}

export const api = {
  // Auth
  register: (payload) => request("/auth/register", { method: "POST", body: payload }),
  login: (payload) => request("/auth/login", { method: "POST", body: payload }),
  logout: () => request("/auth/logout", { method: "POST" }),
  me: () => request("/auth/me"),
  changePassword: (payload) => request("/auth/change-password", { method: "POST", body: payload }),
  logoutAll: () => request("/auth/logout-all", { method: "POST" }),

  // Workspace overview
  overview: () => request("/overview"),

  // OAuth URL scans
  saveScan: (url) => request("/scans", { method: "POST", body: { url } }),
  scans: () => request("/scans"),
  scan: (id) => request(`/scans/${id}`),
  deleteScan: (id) => request(`/scans/${id}`, { method: "DELETE" }),

  // Connected applications
  apps: () => request("/apps"),
  createApp: (payload) => request("/apps", { method: "POST", body: payload }),
  updateApp: (id, payload) => request(`/apps/${id}`, { method: "PATCH", body: payload }),
  reviewApp: (id, status) => request(`/apps/${id}/review`, { method: "POST", body: { status } }),
  deleteApp: (id) => request(`/apps/${id}`, { method: "DELETE" }),

  // Subscription and billing
  subscription: () => request("/subscription"),
  billingHistory: () => request("/subscription/billing/history"),
  startCheckout: () => request("/subscription/billing/checkout", { method: "POST" }),

  // Extension keys
  keys: () => request("/keys"),
  createKey: (name) => request("/keys", { method: "POST", body: { name } }),
  revokeKey: (id) => request(`/keys/${id}/revoke`, { method: "POST" }),

  // Account
  deleteAccount: () => request("/account", { method: "DELETE", body: { confirm: "DELETE" } }),

  // Preserved development/testing capabilities (engine + lab, not in primary nav)
  stats: () => request("/stats"),
  labScenarios: () => request("/lab/scenarios"),
};

export function formatDateTime(ts) {
  if (!ts) return "Not available";
  const date = new Date(ts);
  return date.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit"
  });
}
