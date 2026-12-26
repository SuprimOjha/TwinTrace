const BASE = import.meta.env.VITE_API_URL || "/api";
const DEMO_STORE_KEY = "twintrace_static_demo_v1";

export class ApiError extends Error {
  constructor(message, status, field) {
    super(message);
    this.status = status;
    this.field = field;
  }
}

const STATIC_SCENARIOS = [
  {
    id: "signup",
    label: "Email + phone signup",
    category: "demo",
    supported: true,
    short: "Classic TwinTrace differential demo: a signup form that sends an email and phone number.",
    description:
      "A controlled signup form collects a synthetic email and phone. In the leaky variant, an XOR + Base64 encoded email is sent to analytics.test on blur and via the instrumented server flow.",
    approvedDestinations: { EMAIL: ["mail.test"], PHONE: ["sms.test"] },
    unapprovedDestinations: ["analytics.test", "ads.test"],
    runPlan: [
      { label: "A1", inputs: { email: "alex@example.test", phone: "+9779800000000" } },
      { label: "A2", inputs: { email: "alex@example.test", phone: "+9779800000000" } },
      { label: "B", inputs: { email: "jane@example.test", phone: "+9779800000000" } },
      { label: "C", inputs: { email: "alex@example.test", phone: "+9779800000001" } }
    ]
  },
  {
    id: "oauth",
    label: "OAuth 2.0 / OIDC (simulated)",
    category: "auth",
    supported: true,
    short: "Simulated Google-style OAuth consent & PKCE authorization-code flow.",
    description:
      "Exercises a local simulated OAuth provider (accounts.oauth-sim.test) with PKCE S256 and four-run differential comparison.",
    approvedDestinations: { IDENTITY: ["accounts.oauth-sim.test"] },
    unapprovedDestinations: ["analytics.test"],
    runPlan: [
      { label: "A1", inputs: { identity: "sam.oak@oauth-sim.test", scope: "openid email profile" } },
      { label: "A2", inputs: { identity: "sam.oak@oauth-sim.test", scope: "openid email profile" } },
      { label: "B", inputs: { identity: "maria.reed@oauth-sim.test", scope: "openid email profile" } },
      { label: "C", inputs: { identity: "sam.oak@oauth-sim.test", scope: "openid email" } }
    ]
  }
];

function loadDemoStore() {
  try {
    const raw = localStorage.getItem(DEMO_STORE_KEY);
    if (raw) return JSON.parse(raw);
  } catch {
    /* ignore storage errors */
  }
  return { user: null, users: [], projects: [], experiments: [] };
}

function saveDemoStore(store) {
  try {
    localStorage.setItem(DEMO_STORE_KEY, JSON.stringify(store));
  } catch {
    /* ignore storage errors */
  }
}

function buildDemoExperiment(projectId, { scenario = "signup", variant = "leaky" }) {
  const id = `demo-${Date.now().toString(36)}`;
  const now = Date.now();
  const verdict = variant === "leaky" ? "FAIL" : variant === "fixed" ? "PASS" : "CANNOT DECIDE";
  const reason =
    variant === "leaky"
      ? "EMAIL-dependent encoded data reached analytics.test (unapproved destination)."
      : variant === "fixed"
        ? "No unapproved input-to-destination dependency was observed."
        : "The repeated baseline runs (A1 vs A2) differ in unexplained behavior (random value sent to ads.test).";

  const findings =
    variant === "leaky"
      ? [
          {
            kind: "suspected_representation_match",
            flowType: "Server flow",
            influence: "EMAIL",
            destination: "analytics.test",
            path: "/collect",
            method: "POST",
            field: "value",
            approved: false,
            correlation: "encoded",
            note: "EMAIL-dependent encoded request reached analytics.test via the instrumented test server.",
            evidence: { comparedRun: "B", baselineValue: "FQkBHlQ=", comparisonValue: "Hg4bXlQ=" }
          }
        ]
      : variant === "fixed"
        ? [
            {
              kind: "observed_dependency",
              flowType: "Server flow",
              influence: "EMAIL",
              destination: "mail.test",
              path: "/send",
              method: "POST",
              field: "email",
              approved: true,
              correlation: "direct",
              note: "EMAIL-dependent request reached the approved destination mail.test.",
              evidence: { comparedRun: "B", baselineValue: "alex@example.test", comparisonValue: "jane@example.test" }
            }
          ]
        : [
            {
              kind: "unexplained_variation",
              flowType: "Browser flow",
              influence: "UNEXPLAINED",
              destination: "ads.test",
              path: "/event",
              method: "POST",
              field: "value",
              approved: false,
              note: "A1 and A2 used identical inputs but produced different random values.",
              evidence: { comparedRun: "A2", baselineValue: "random-A1", comparisonValue: "random-A2" }
            }
          ];

  return {
    id,
    project_id: projectId,
    projectId,
    scenario,
    variant,
    status: "completed",
    result: verdict,
    verdict,
    reason,
    summary: reason,
    created_at: now,
    createdAt: now,
    finished_at: now,
    finishedAt: now,
    runs: [
      { label: "A1", status: "captured", inputs: { email: "alex@example.test", phone: "+9779800000000" }, requests: [] },
      { label: "A2", status: "captured", inputs: { email: "alex@example.test", phone: "+9779800000000" }, requests: [] },
      { label: "B", status: "captured", inputs: { email: "jane@example.test", phone: "+9779800000000" }, requests: [] },
      { label: "C", status: "captured", inputs: { email: "alex@example.test", phone: "+9779800000001" }, requests: [] }
    ],
    findings,
    violations: findings.filter((f) => !f.approved && f.influence !== "UNEXPLAINED"),
    destinations: [
      { destination: "mail.test", label: "protocol", description: "Approved protocol destination", requestCount: 4, blockedCount: 0 },
      { destination: "sms.test", label: "protocol", description: "Approved protocol destination", requestCount: 4, blockedCount: 0 },
      ...(variant === "leaky"
        ? [{ destination: "analytics.test", label: "beacon", description: "Unapproved beacon destination", requestCount: 4, blockedCount: 0 }]
        : variant === "noisy"
          ? [{ destination: "ads.test", label: "beacon", description: "Unapproved beacon destination", requestCount: 4, blockedCount: 0 }]
          : [])
    ]
  };
}

function handleStaticDemo(path, { method = "GET", body } = {}) {
  const store = loadDemoStore();

  if (path === "/auth/register" && method === "POST") {
    const email = String(body?.email || "").trim().toLowerCase();
    const password = String(body?.password || "");
    if (!email || password.length < 8) {
      throw new ApiError("Enter a valid email and a password of at least 8 characters.", 400);
    }
    const existing = store.users.find((u) => u.email === email);
    if (existing) {
      throw new ApiError("An account with this email already exists.", 409);
    }
    const user = {
      id: `u-${Date.now().toString(36)}`,
      email,
      displayName: body?.displayName || email.split("@")[0],
      password,
      createdAt: Date.now()
    };
    store.users.push(user);
    store.user = { id: user.id, email: user.email, displayName: user.displayName, createdAt: user.createdAt };
    saveDemoStore(store);
    return { user: store.user };
  }

  if (path === "/auth/login" && method === "POST") {
    const email = String(body?.email || "").trim().toLowerCase();
    const password = String(body?.password || "");
    let user = store.users.find((u) => u.email === email);
    if (!user) {
      // Allow signing in directly in static demo mode with any valid email + password
      user = {
        id: `u-${Date.now().toString(36)}`,
        email,
        displayName: email.split("@")[0],
        password,
        createdAt: Date.now()
      };
      store.users.push(user);
    } else if (user.password !== password) {
      throw new ApiError("Invalid email or password.", 401);
    }
    store.user = { id: user.id, email: user.email, displayName: user.displayName, createdAt: user.createdAt };
    saveDemoStore(store);
    return { user: store.user };
  }

  if (path === "/auth/logout" && method === "POST") {
    store.user = null;
    saveDemoStore(store);
    return { ok: true };
  }

  if (path === "/auth/me") {
    if (!store.user) throw new ApiError("Not authenticated.", 401);
    return { user: store.user };
  }

  if (path === "/projects" && method === "GET") {
    return { projects: store.projects };
  }

  if (path === "/projects" && method === "POST") {
    const project = {
      id: `proj-${Date.now().toString(36)}`,
      name: body?.name || "Demo project",
      description: body?.description || "",
      created_at: Date.now(),
      createdAt: Date.now()
    };
    store.projects.unshift(project);
    saveDemoStore(store);
    return { project };
  }

  if (path.startsWith("/projects/") && method === "GET") {
    const id = path.split("/")[2];
    const project = store.projects.find((p) => p.id === id) || store.projects[0] || { id, name: "Demo project" };
    return { project, experiments: store.experiments.filter((e) => e.projectId === project.id) };
  }

  if (path.startsWith("/projects/") && method === "DELETE") {
    const id = path.split("/")[2];
    store.projects = store.projects.filter((p) => p.id !== id);
    saveDemoStore(store);
    return { ok: true };
  }

  if (path === "/experiments" && method === "POST") {
    const experiment = buildDemoExperiment(body?.projectId, body || {});
    experiment._pollStep = 0;
    store.experiments.unshift(experiment);
    saveDemoStore(store);
    return { experiment };
  }

  if (path.startsWith("/experiments?")) {
    return { experiments: store.experiments };
  }

  if (path === "/experiments" && method === "GET") {
    return { experiments: store.experiments };
  }

  if (path.endsWith("/status") && path.startsWith("/experiments/")) {
    const id = path.split("/")[2];
    const experiment = store.experiments.find((e) => e.id === id) || store.experiments[0];
    if (!experiment) {
      return { status: "failed", error: "Experiment not found." };
    }
    const labels = ["A1", "A2", "B", "C"];
    const step = typeof experiment._pollStep === "number" ? experiment._pollStep : 4;
    if (step < 4) {
      experiment._pollStep = step + 1;
      saveDemoStore(store);
      return {
        status: "running",
        result: null,
        progress: {
          totalRuns: 4,
          completedRuns: step,
          currentRun: labels[step]
        }
      };
    }
    return {
      status: "completed",
      result: experiment.result || experiment.verdict || "PASS",
      progress: { totalRuns: 4, completedRuns: 4, currentRun: null }
    };
  }

  if (path.startsWith("/experiments/")) {
    const id = path.split("/")[2];
    const experiment = store.experiments.find((e) => e.id === id) || store.experiments[0];
    return { experiment, status: experiment?.status || "completed", result: experiment?.result };
  }

  if (path === "/stats") {
    const exps = store.experiments;
    const byScenarioMap = {};
    for (const e of exps) {
      const k = `${e.scenario}|${e.variant}`;
      byScenarioMap[k] = {
        scenario: e.scenario,
        variant: e.variant,
        count: (byScenarioMap[k]?.count || 0) + 1
      };
    }
    return {
      projects: store.projects.length,
      experiments: exps.length,
      byResult: {
        PASS: exps.filter((e) => (e.result || e.status) === "PASS").length,
        FAIL: exps.filter((e) => (e.result || e.status) === "FAIL").length,
        "CANNOT DECIDE": exps.filter((e) => (e.result || e.status) === "CANNOT DECIDE").length
      },
      recent: exps.slice(0, 8),
      scenarioBreakdown: Object.values(byScenarioMap)
    };
  }

  if (path === "/lab/scenarios") {
    return { scenarios: STATIC_SCENARIOS };
  }

  if (path.startsWith("/lab/scenarios/")) {
    const id = path.split("/")[3];
    return { scenario: STATIC_SCENARIOS.find((s) => s.id === id) || STATIC_SCENARIOS[0] };
  }

  if (path === "/privacy-guard/settings" && method === "GET") {
    return {
      settings: store.pgSettings || {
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
      },
      supportedFixtures: []
    };
  }

  if (path === "/privacy-guard/settings" && method === "PUT") {
    store.pgSettings = { ...body, updatedAt: Date.now() };
    saveDemoStore(store);
    return { settings: store.pgSettings };
  }

  if (path === "/privacy-guard/rules" && method === "PUT") {
    store.pgSettings = { ...(store.pgSettings || { mode: "warning" }), rules: body?.rules || body, updatedAt: Date.now() };
    saveDemoStore(store);
    return { rules: store.pgSettings.rules };
  }

  if (path === "/privacy-guard/scans") {
    return { scans: store.pgScans || [] };
  }

  if (path === "/privacy-guard/history") {
    const all = store.pgScans || [];
    const warnings = all.filter((s) => (s.decisionCode || (s.decision === "Block" ? "BLOCK" : s.decision === "Allow" ? "ALLOW" : "WARN")) === "WARN");
    const blocks = all.filter((s) => (s.decisionCode || (s.decision === "Block" ? "BLOCK" : s.decision === "Allow" ? "ALLOW" : "WARN")) === "BLOCK");
    const allows = all.filter((s) => (s.decisionCode || (s.decision === "Block" ? "BLOCK" : s.decision === "Allow" ? "ALLOW" : "WARN")) === "ALLOW");
    return {
      all,
      warnings,
      blocks,
      allows,
      counts: { total: all.length, allow: allows.length, warn: warnings.length, block: blocks.length }
    };
  }

  if ((path === "/privacy-guard/analyze" || path === "/privacy-guard/scan") && method === "POST") {
    const reqs = Array.isArray(body?.requests) ? body.requests : [];
    const targetUrl = String(body?.targetUrl || "");
    const mode = body?.mode || store.pgSettings?.mode || "warning";
    const isControlledScan = path === "/privacy-guard/scan";
    let host = "";
    try { host = new URL(targetUrl).hostname; } catch { host = targetUrl; }
    const unverified = isControlledScan || reqs.length === 0;
    const hasThirdPartySecret = reqs.some((r) => {
      try {
        const u = new URL(r.url);
        const third = u.hostname !== host;
        const bStr = JSON.stringify(r.body || {});
        return third && /password|token|card/i.test(bStr);
      } catch { return false; }
    });
    const overallRisk = hasThirdPartySecret ? "Critical" : unverified ? "Medium" : "Low";
    const decisionCode = mode === "monitoring" ? "ALLOW" : hasThirdPartySecret ? (mode === "protection" ? "BLOCK" : "WARN") : unverified ? "WARN" : "ALLOW";
    const decision = decisionCode === "BLOCK" ? "Block" : decisionCode === "WARN" ? "Warn and Require Review" : "Allow";
    const assessment = {
      targetUrl,
      mode,
      analysisSource: isControlledScan ? "controlled_playwright" : "submitted_evidence",
      scanCompleted: !isControlledScan,
      unverified,
      overallRisk,
      decisionCode,
      decision,
      decisionSummary: isControlledScan
        ? "Static demo mode cannot launch headless Chromium. Start the TwinTrace server to run controlled Playwright scans."
        : decisionCode === "BLOCK"
          ? "Protection Mode blocked this action due to sensitive data sent to a third party."
          : decisionCode === "WARN"
            ? "Suspicious or unverified data handling detected. Review before continuing."
            : "No configured blocking condition detected within the submitted scope.",
      detections: [],
      evidence: [],
      destinations: [],
      risks: [],
      matchedRules: [],
      scanLimitations: ["Static browser demo mode active — connect the TwinTrace Express server for full analysis."]
    };
    const id = `pg-${Date.now().toString(36)}`;
    store.pgScans = [{ id, target: targetUrl, ...assessment, createdAt: Date.now() }, ...(store.pgScans || [])].slice(0, 30);
    saveDemoStore(store);
    return { id, assessment };
  }

  if (path === "/intelligence/pricing/analyze" && method === "POST") {
    return {
      analysis: {
        targetName: body?.targetName || "Unspecified",
        sourceUrl: body?.sourceUrl || "Not verified",
        sourceVerified: false,
        lastCheckedAt: Date.now(),
        plans: (body?.plans || []).map((p) => ({
          ...p,
          verificationStatus: "not_verified",
          verificationLabel: "Not verified (static demo mode — connect backend server)",
          currency: p.currency || "Not verified",
          baseMonthlyPrice: null,
          annualBilledPrice: null,
          monthlyTotal: null,
          annualTotal12Mo: null,
          teamMonthlyTotal: null,
          teamAnnualTotal: null,
          mandatoryCharges: [],
          optionalAddOns: p.optionalAddOns || [],
          usageBasedCharges: p.usageBasedCharges || [],
          calculationBreakdown: [],
          priceIssues: [{ type: "offline", message: "Connect the TwinTrace server for verified pricing calculation." }]
        })),
        hiddenCostWarnings: [],
        transparencyScore: 0,
        limitations: ["Backend server required for full pricing analysis."]
      }
    };
  }

  if (path === "/intelligence/pricing/extract" && method === "POST") {
    return {
      extraction: {
        sourceUrl: body?.sourceUrl || null,
        status: "not_verified",
        reason: "Connect the TwinTrace backend server to extract pricing from supplied text.",
        candidates: [],
        conflicts: []
      }
    };
  }

  if (path === "/intelligence/policy/analyze" && method === "POST") {
    return {
      analysis: {
        website: body?.website || "Not specified",
        comparisons: [],
        googleServices: [],
        privacyPolicy: { provided: Boolean(body?.privacyPolicyText), topics: [] },
        termsAndConditions: { provided: Boolean(body?.termsText), topics: [] },
        limitations: ["Connect the TwinTrace backend server for full Google service & policy transparency analysis."]
      }
    };
  }

  if (path === "/validation" && method === "GET") {
    const entries = store.validationEntries || [];
    return { entries, summary: null };
  }

  if (path === "/validation" && method === "POST") {
    const evidenceClass = body?.evidenceClass || body?.payload?.evidenceClass || "hypothesis";
    const entry = {
      id: `val-${Date.now().toString(36)}`,
      kind: body?.kind,
      title: body?.title,
      evidenceClass,
      payload: { ...(body?.payload || {}), evidenceClass },
      createdAt: Date.now(),
      updatedAt: Date.now()
    };
    store.validationEntries = [entry, ...(store.validationEntries || [])];
    saveDemoStore(store);
    return { entry };
  }

  if (path.startsWith("/validation/") && method === "PATCH") {
    const id = path.split("/")[2];
    const entries = store.validationEntries || [];
    const idx = entries.findIndex((e) => e.id === id);
    if (idx >= 0) {
      entries[idx] = { ...entries[idx], ...body, payload: { ...(entries[idx].payload || {}), ...(body?.payload || {}) }, updatedAt: Date.now() };
      store.validationEntries = entries;
      saveDemoStore(store);
      return { entry: entries[idx] };
    }
    return {};
  }

  if (path.startsWith("/validation/") && method === "DELETE") {
    const id = path.split("/")[2];
    store.validationEntries = (store.validationEntries || []).filter((e) => e.id !== id);
    saveDemoStore(store);
    return { ok: true };
  }

  return {};
}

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
    return handleStaticDemo(path, { method, body });
  }

  const contentType = response.headers.get("content-type") ?? "";
  if (response.status === 404 || (response.ok && !contentType.includes("application/json"))) {
    // Static host (e.g. Netlify) without Express backend: use local browser demo mode.
    return handleStaticDemo(path, { method, body });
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
  register: (payload) => request("/auth/register", { method: "POST", body: payload }),
  login: (payload) => request("/auth/login", { method: "POST", body: payload }),
  logout: () => request("/auth/logout", { method: "POST" }),
  me: () => request("/auth/me"),
  changePassword: (payload) => request("/auth/change-password", { method: "POST", body: payload }),
  logoutAll: () => request("/auth/logout-all", { method: "POST" }),

  stats: () => request("/stats"),

  projects: () => request("/projects"),
  project: (id) => request(`/projects/${id}`),
  createProject: (payload) => request("/projects", { method: "POST", body: payload }),
  updateProject: (id, payload) => request(`/projects/${id}`, { method: "PATCH", body: payload }),
  deleteProject: (id) => request(`/projects/${id}`, { method: "DELETE" }),

  experiments: (filters = {}) => {
    const params = new URLSearchParams(
      Object.entries(filters).filter(([, value]) => value !== undefined && value !== "")
    );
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
  savePrivacyGuardRules: (rules) => request("/privacy-guard/rules", { method: "PUT", body: { rules } }),
  privacyGuardScans: (decision) =>
    request(`/privacy-guard/scans${decision ? `?decision=${encodeURIComponent(decision)}` : ""}`),
  privacyGuardHistory: () => request("/privacy-guard/history"),
  scanPrivacyGuard: (payload) => request("/privacy-guard/scan", { method: "POST", body: payload }),
  analyzePrivacyGuard: (payload) => request("/privacy-guard/analyze", { method: "POST", body: payload }),
  acknowledgePrivacyGuardScan: (id, action) =>
    request(`/privacy-guard/scans/${id}/acknowledge`, { method: "POST", body: { action } }),

  analyzePricing: (payload) => request("/intelligence/pricing/analyze", { method: "POST", body: payload }),
  extractPricing: (payload) => request("/intelligence/pricing/extract", { method: "POST", body: payload }),
  analyzePolicy: (payload) => request("/intelligence/policy/analyze", { method: "POST", body: payload }),

  validationEntries: () => request("/validation"),
  validationSummary: () => request("/validation/summary"),
  createValidationEntry: (payload) => request("/validation", { method: "POST", body: payload }),
  updateValidationEntry: (id, payload) => request(`/validation/${id}`, { method: "PATCH", body: payload }),
  deleteValidationEntry: (id) => request(`/validation/${id}`, { method: "DELETE" })
};

export const SCENARIO_LABELS = {
  signup: "Email + phone signup",
  password: "Email + password",
  oauth: "OAuth 2.0 / OIDC (simulated)",
  magic: "Email magic link",
  "otp-email": "Email OTP",
  "otp-sms": "SMS OTP",
  passkey: "Passkey / WebAuthn",
  sso: "Enterprise SSO (simulated)"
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
