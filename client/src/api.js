import { assessUrl, classifyScope } from "./lib/oauthEngine.js";

const BASE = import.meta.env.VITE_API_URL || "/api";
const LOCAL_STORE_KEY = "twintrace_local_workspace_v1";

// Remove legacy plaintext credentials from earlier browser-only builds.
// Offline accounts created by the current fallback use PBKDF2 hashes instead.
if (typeof window !== "undefined") {
  try {
    const raw = window.localStorage.getItem(LOCAL_STORE_KEY);
    if (raw) {
      const store = JSON.parse(raw);
      if (Array.isArray(store.users)) {
        store.users = store.users.map(({ password, ...user }) => user);
      }
      // Keep the local session only when it belongs to a hashed-password account.
      if (!store.users.some((user) => user.id === store.currentUserId && user.passwordHash && user.passwordSalt)) {
        store.currentUserId = null;
      }
      window.localStorage.setItem(LOCAL_STORE_KEY, JSON.stringify(store));
    }
  } catch {
    // Ignore unavailable or malformed browser storage.
  }
}

export class ApiError extends Error {
  constructor(message, status, field) {
    super(message);
    this.status = status;
    this.field = field;
  }
}

function loadStore() {
  try {
    const raw = localStorage.getItem(LOCAL_STORE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw);
      return {
        currentUserId: parsed.currentUserId ?? null,
        users: Array.isArray(parsed.users) ? parsed.users : [],
        scans: Array.isArray(parsed.scans) ? parsed.scans : [],
        apps: Array.isArray(parsed.apps) ? parsed.apps : [],
        keys: Array.isArray(parsed.keys) ? parsed.keys : []
      };
    }
  } catch {
    /* ignore storage errors */
  }
  return { currentUserId: null, users: [], scans: [], apps: [], keys: [] };
}

function saveStore(store) {
  try {
    localStorage.setItem(LOCAL_STORE_KEY, JSON.stringify(store));
  } catch {
    /* ignore storage errors */
  }
}

function makeId(prefix) {
  if (typeof crypto !== "undefined" && crypto.randomUUID) {
    return `${prefix}_${crypto.randomUUID().slice(0, 12)}`;
  }
  return `${prefix}_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 8)}`;
}

function publicUser(u) {
  if (!u) return null;
  return {
    id: u.id,
    email: u.email,
    displayName: u.displayName || null,
    createdAt: u.createdAt,
    storageMode: "local"
  };
}

function toBase64(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function fromBase64(value) {
  return Uint8Array.from(atob(value), (character) => character.charCodeAt(0));
}

async function hashLocalPassword(password, salt = crypto.getRandomValues(new Uint8Array(16))) {
  if (!globalThis.crypto?.subtle) {
    throw new ApiError("Secure local sign-in requires a modern browser on HTTPS.", 0);
  }
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt, iterations: 310000, hash: "SHA-256" },
    key,
    256
  );
  return { salt: toBase64(salt), hash: toBase64(new Uint8Array(bits)) };
}

function constantTimeEqual(left, right) {
  if (typeof left !== "string" || typeof right !== "string" || left.length !== right.length) return false;
  let difference = 0;
  for (let index = 0; index < left.length; index += 1) {
    difference |= left.charCodeAt(index) ^ right.charCodeAt(index);
  }
  return difference === 0;
}

async function verifyLocalPassword(password, user) {
  if (!user?.passwordHash || !user?.passwordSalt) return false;
  const result = await hashLocalPassword(password, fromBase64(user.passwordSalt));
  return constantTimeEqual(result.hash, user.passwordHash);
}

function hasLocalSession() {
  const store = loadStore();
  return Boolean(store.users.find((user) => user.id === store.currentUserId && user.passwordHash && user.passwordSalt));
}

function requireUser(store) {
  const user = store.users.find((u) => u.id === store.currentUserId) || null;
  if (!user) throw new ApiError("Please sign in to continue.", 401);
  return user;
}

const LEVEL_RANK = { Informational: 0, Low: 1, Medium: 2, High: 3, Critical: 4 };

function highestScopeLevel(scopes = []) {
  let best = "Informational";
  for (const id of scopes) {
    const info = classifyScope(id);
    if ((LEVEL_RANK[info.riskLevel] ?? 0) > (LEVEL_RANK[best] ?? 0)) {
      best = info.riskLevel;
    }
  }
  return best;
}

async function localRequest(path, { method = "GET", body = {} } = {}) {
  const store = loadStore();

  if (path === "/auth/register" && method === "POST") {
    const email = String(body.email || "").trim().toLowerCase();
    const password = String(body.password || "");
    const displayName = body.displayName ? String(body.displayName).trim() : "";
    if (!email || !email.includes("@")) {
      throw new ApiError("Enter a valid email address.", 400, "email");
    }
    if (password.length < 8) {
      throw new ApiError("Password must be at least 8 characters.", 400, "password");
    }
    if (store.users.some((u) => u.email === email)) {
      throw new ApiError("An account with this email already exists.", 409, "email");
    }
    const credentials = await hashLocalPassword(password);
    const user = {
      id: makeId("usr"),
      email,
      displayName: displayName || null,
      passwordSalt: credentials.salt,
      passwordHash: credentials.hash,
      createdAt: Date.now()
    };
    store.users.push(user);
    store.currentUserId = user.id;
    saveStore(store);
    return { user: publicUser(user) };
  }

  if (path === "/auth/login" && method === "POST") {
    const email = String(body.email || "").trim().toLowerCase();
    const password = String(body.password || "");
    const user = store.users.find((u) => u.email === email);
    if (!user || !(await verifyLocalPassword(password, user))) {
      throw new ApiError("Invalid email or password.", 401);
    }
    store.currentUserId = user.id;
    saveStore(store);
    return { user: publicUser(user) };
  }

  if ((path === "/auth/logout" || path === "/auth/logout-all") && method === "POST") {
    store.currentUserId = null;
    saveStore(store);
    return { ok: true };
  }

  if (path === "/auth/me" && method === "GET") {
    const user = store.users.find((u) => u.id === store.currentUserId) || null;
    return { user: publicUser(user) };
  }

  if (path === "/auth/change-password" && method === "POST") {
    const user = requireUser(store);
    if (!(await verifyLocalPassword(String(body.currentPassword || ""), user))) {
      throw new ApiError("Current password is incorrect.", 400);
    }
    const nextPassword = String(body.newPassword || "");
    if (nextPassword.length < 8) {
      throw new ApiError("New password must be at least 8 characters.", 400);
    }
    const credentials = await hashLocalPassword(nextPassword);
    user.passwordSalt = credentials.salt;
    user.passwordHash = credentials.hash;
    saveStore(store);
    return { ok: true };
  }

  if (path === "/account" && method === "DELETE") {
    const user = requireUser(store);
    store.users = store.users.filter((u) => u.id !== user.id);
    store.scans = store.scans.filter((s) => s.userId !== user.id);
    store.apps = store.apps.filter((a) => a.userId !== user.id);
    store.keys = store.keys.filter((k) => k.userId !== user.id);
    store.currentUserId = null;
    saveStore(store);
    return { ok: true };
  }

  if (path === "/overview" && method === "GET") {
    const user = requireUser(store);
    const userApps = store.apps.filter((a) => a.userId === user.id);
    const userScans = store.scans
      .filter((s) => s.userId === user.id)
      .sort((a, b) => b.createdAt - a.createdAt);
    const reviewed = userApps.filter((a) => a.reviewStatus === "reviewed").length;
    const needingAttention = userApps.filter(
      (a) => a.reviewStatus !== "reviewed" || a.riskLevel === "High" || a.riskLevel === "Critical"
    ).length;
    const highRisk = userScans.filter(
      (s) => s.overallLevel === "High" || s.overallLevel === "Critical"
    ).length;
    return {
      apps: { total: userApps.length, reviewed, needingAttention },
      scans: { total: userScans.length, highRisk },
      recentScans: userScans.slice(0, 5),
      permissionChanges: userApps
        .slice()
        .sort((a, b) => (b.updatedAt || b.createdAt) - (a.updatedAt || a.createdAt))
        .slice(0, 5),
      googleConnection: { connected: false, available: false }
    };
  }

  if (path === "/scans" && method === "POST") {
    const user = requireUser(store);
    const { error, assessment } = assessUrl(String(body.url || ""), { parsedAt: Date.now() });
    if (error || !assessment) {
      throw new ApiError(error || "Invalid OAuth URL.", 400);
    }
    const scan = {
      id: makeId("scan"),
      userId: user.id,
      host: assessment.host,
      provider: assessment.provider,
      overallLevel: assessment.overallLevel,
      score: assessment.score,
      sanitizedUrl: assessment.sanitizedUrl,
      findings: assessment.findings,
      scopes: assessment.scopes,
      summary: assessment.summary,
      createdAt: Date.now()
    };
    store.scans.unshift(scan);
    saveStore(store);
    return { scan };
  }

  if (path === "/scans" && method === "GET") {
    const user = requireUser(store);
    const scans = store.scans
      .filter((s) => s.userId === user.id)
      .sort((a, b) => b.createdAt - a.createdAt);
    return { scans };
  }

  if (path.startsWith("/scans/")) {
    const user = requireUser(store);
    const id = path.slice("/scans/".length);
    const scan = store.scans.find((s) => s.id === id && s.userId === user.id);
    if (!scan) throw new ApiError("Scan not found.", 404);
    if (method === "GET") return { scan };
    if (method === "DELETE") {
      store.scans = store.scans.filter((s) => s.id !== id);
      saveStore(store);
      return { ok: true };
    }
  }

  if (path === "/apps" && method === "GET") {
    const user = requireUser(store);
    const apps = store.apps
      .filter((a) => a.userId === user.id)
      .sort((a, b) => b.createdAt - a.createdAt);
    return { apps };
  }

  if (path === "/apps" && method === "POST") {
    const user = requireUser(store);
    const name = String(body.name || "").trim();
    if (!name) throw new ApiError("Application name is required.", 400, "name");
    const grantedScopes = Array.isArray(body.grantedScopes) ? body.grantedScopes : [];
    const now = Date.now();
    const app = {
      id: makeId("app"),
      userId: user.id,
      name,
      developer: body.developer || null,
      connectionType: body.connectionType || "unknown",
      grantedScopes,
      riskLevel: highestScopeLevel(grantedScopes),
      reviewStatus: "pending",
      source: body.source || "manual",
      createdAt: now,
      updatedAt: now
    };
    store.apps.unshift(app);
    saveStore(store);
    return { app };
  }

  if (path.startsWith("/apps/")) {
    const user = requireUser(store);
    const rest = path.slice("/apps/".length);
    const isReview = rest.endsWith("/review");
    const id = isReview ? rest.slice(0, -"/review".length) : rest;
    const app = store.apps.find((a) => a.id === id && a.userId === user.id);
    if (!app) throw new ApiError("Application not found.", 404);

    if (isReview && method === "POST") {
      app.reviewStatus = body.status || "reviewed";
      app.updatedAt = Date.now();
      saveStore(store);
      return { app };
    }
    if (method === "PATCH") {
      Object.assign(app, body, { updatedAt: Date.now() });
      if (Array.isArray(body.grantedScopes)) {
        app.riskLevel = highestScopeLevel(body.grantedScopes);
      }
      saveStore(store);
      return { app };
    }
    if (method === "DELETE") {
      store.apps = store.apps.filter((a) => a.id !== id);
      saveStore(store);
      return { ok: true };
    }
  }

  if (path === "/subscription" && method === "GET") {
    return {
      plan: "free",
      status: "active",
      premium: false,
      billingConfigured: false,
      currentPeriodEnd: null
    };
  }

  if (path === "/subscription/billing/history" && method === "GET") {
    return { items: [] };
  }

  if (path === "/subscription/billing/checkout" && method === "POST") {
    throw new ApiError("Billing requires a connected backend server.", 501);
  }

  if (path === "/keys" && method === "GET") {
    const user = requireUser(store);
    return { keys: store.keys.filter((k) => k.userId === user.id) };
  }

  if (path === "/keys" && method === "POST") {
    const user = requireUser(store);
    const key = {
      id: makeId("key"),
      userId: user.id,
      name: body.name || "Browser extension",
      key: `tt_local_${makeId("ext")}`,
      createdAt: Date.now(),
      revokedAt: null
    };
    store.keys.unshift(key);
    saveStore(store);
    return { key };
  }

  if (path.startsWith("/keys/") && path.endsWith("/revoke") && method === "POST") {
    const user = requireUser(store);
    const id = path.slice("/keys/".length, -"/revoke".length);
    const key = store.keys.find((k) => k.id === id && k.userId === user.id);
    if (!key) throw new ApiError("Key not found.", 404);
    key.revokedAt = Date.now();
    saveStore(store);
    return { ok: true };
  }

  throw new ApiError("Endpoint unavailable in browser-only mode.", 503);
}

/**
 * TwinTrace API client.
 *
 * The backend is preferred. If it is unavailable, an explicitly local,
 * browser-only workspace is used so users can still sign in and test scans.
 * Local accounts are device/browser-specific and are not server accounts.
 */
async function request(path, { method = "GET", body } = {}) {
  let response;
  let data = null;
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), 8000);

  try {
    response = await fetch(`${BASE}${path}`, {
      method,
      credentials: BASE.startsWith("http") ? "include" : "same-origin",
      headers: body !== undefined ? { "Content-Type": "application/json" } : undefined,
      body: body !== undefined ? JSON.stringify(body) : undefined,
      signal: controller.signal
    });

    const contentType = response.headers.get("content-type") ?? "";
    if (contentType.includes("application/json")) {
      data = await response.json().catch(() => null);
    }
  } catch {
    // A sleeping or unreachable API must never leave the login screen loading forever.
    return localRequest(path, { method, body });
  } finally {
    clearTimeout(timeoutId);
  }

  const contentType = response.headers.get("content-type") ?? "";
  if (
    (!contentType.includes("application/json") && response.status === 404) ||
    [502, 503, 504].includes(response.status) ||
    (response.status === 401 && (path === "/auth/me" || path === "/auth/login" || hasLocalSession()))
  ) {
    return localRequest(path, { method, body });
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
  googleLogin: (credential) => request("/auth/google", { method: "POST", body: { credential } }),
  logout: async () => {
    try {
      return await request("/auth/logout", { method: "POST" });
    } finally {
      // Clear a browser-only session even when the API has recovered.
      await localRequest("/auth/logout", { method: "POST" });
    }
  },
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

  // Controlled experiment workspace and policy analysis
  stats: () => request("/stats"),
  projects: () => request("/projects"),
  project: (id) => request(`/projects/${id}`),
  createProject: (payload) => request("/projects", { method: "POST", body: payload }),
  updateProject: (id, payload) => request(`/projects/${id}`, { method: "PATCH", body: payload }),
  deleteProject: (id) => request(`/projects/${id}`, { method: "DELETE" }),
  experiments: (filters = {}) => {
    const params = new URLSearchParams(Object.entries(filters).filter(([, value]) => value !== undefined && value !== ""));
    const query = params.toString();
    return request(`/experiments${query ? `?${query}` : ""}`);
  },
  experiment: (id) => request(`/experiments/${id}`),
  experimentStatus: (id) => request(`/experiments/${id}/status`),
  createExperiment: (payload) => request("/experiments", { method: "POST", body: payload }),
  labScenarios: () => request("/lab/scenarios"),
  labScenario: (id) => request(`/lab/scenarios/${id}`),
  privacyGuardSettings: () => request("/privacy-guard/settings"),
  savePrivacyGuardSettings: (payload) => request("/privacy-guard/settings", { method: "PUT", body: payload }),
  privacyGuardScans: () => request("/privacy-guard/scans"),
  analyzePrivacyGuard: (payload) => request("/privacy-guard/analyze", { method: "POST", body: payload }),
  analyzePolicy: (payload) => request("/intelligence/policy/analyze", { method: "POST", body: payload }),
  validationEntries: () => request("/validation"),
  createValidationEntry: (payload) => request("/validation", { method: "POST", body: payload }),
  deleteValidationEntry: (id) => request(`/validation/${id}`, { method: "DELETE" })
};

export const SCENARIO_LABELS = {
  signup: "Email + phone signup", password: "Email + password", oauth: "OAuth 2.0 / OIDC (simulated)",
  magic: "Email magic link", "otp-email": "Email OTP", "otp-sms": "SMS OTP", passkey: "Passkey / WebAuthn", sso: "Enterprise SSO (simulated)"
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
