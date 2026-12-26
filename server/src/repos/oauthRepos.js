import { now, newId } from "../lib/util.js";
import { sha256Hex } from "../lib/util.js";
import { createHash, randomBytes } from "node:crypto";

function parseJsonSafe(text, fallback) {
  try {
    return JSON.parse(text);
  } catch {
    return fallback;
  }
}

/** Row -> API shape for stored scans (never includes raw URL fragments). */
function scanRowToApi(row) {
  return {
    id: row.id,
    host: row.url_host,
    path: row.url_path,
    provider: row.provider,
    endpointKnown: Boolean(row.endpoint_known),
    overallLevel: row.overall_level,
    summary: row.summary,
    params: parseJsonSafe(row.params_json, {}),
    findings: parseJsonSafe(row.findings_json, []),
    warnings: parseJsonSafe(row.warnings_json, []),
    limitations: parseJsonSafe(row.limitations_json, []),
    counts: parseJsonSafe(row.counts_json, {}),
    source: row.source,
    createdAt: row.created_at,
  };
}

export function createScansRepo(database) {
  return {
    save({ userId, sanitized, assessment, source }) {
      const id = newId();
      const created = now();
      database.run(
        `INSERT INTO oauth_scans
           (id, user_id, url_sanitized, url_host, url_path, provider, endpoint_known,
            overall_level, summary, params_json, findings_json, warnings_json,
            limitations_json, counts_json, source, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        id,
        userId,
        sanitized,
        assessment.endpoint?.host ?? null,
        assessment.endpoint?.path ?? null,
        assessment.provider?.provider ?? null,
        assessment.provider?.endpointKnown ? 1 : 0,
        assessment.overall.level,
        assessment.overall.summary,
        JSON.stringify(assessment.params),
        JSON.stringify(assessment.findings),
        JSON.stringify(assessment.warnings),
        JSON.stringify(assessment.limitations),
        JSON.stringify(assessment.counts),
        source || "web",
        created
      );
      return { id, createdAt: created };
    },
    byId(id, userId) {
      const row = database.get("SELECT * FROM oauth_scans WHERE id = ? AND user_id = ?", id, userId);
      return row ? scanRowToApi(row) : null;
    },
    list(userId, { limit = 50 } = {}) {
      const rows = database.all(
        "SELECT * FROM oauth_scans WHERE user_id = ? ORDER BY created_at DESC LIMIT ?",
        userId,
        Math.min(Math.max(1, limit), 200)
      );
      return rows.map(scanRowToApi);
    },
    remove(id, userId) {
      database.run("DELETE FROM oauth_scans WHERE id = ? AND user_id = ?", id, userId);
    },
    // Free plan cap: keep only the newest `keep` scans for the user.
    trimTo(userId, keep) {
      database.run(
        `DELETE FROM oauth_scans WHERE user_id = ? AND id NOT IN (
           SELECT id FROM oauth_scans WHERE user_id = ? ORDER BY created_at DESC, id DESC LIMIT ?
         )`,
        userId, userId, Math.max(1, keep)
      );
    },
    counts(userId) {
      const rows = database.all(
        "SELECT overall_level, COUNT(*) AS count FROM oauth_scans WHERE user_id = ? GROUP BY overall_level",
        userId
      );
      const byLevel = {};
      let total = 0;
      let highRisk = 0;
      for (const row of rows) {
        byLevel[row.overall_level] = row.count;
        total += row.count;
        if (row.overall_level === "High" || row.overall_level === "Critical") highRisk += row.count;
      }
      return { total, byLevel, highRisk };
    },
    recent(userId, limit = 5) {
      return this.list(userId, { limit });
    },
    deleteAllForUser(userId) {
      database.run("DELETE FROM oauth_scans WHERE user_id = ?", userId);
    },
  };
}

function appRowToApi(row) {
  return {
    id: row.id,
    name: row.name,
    developer: row.developer,
    homepage: row.homepage,
    connectionType: row.connection_type,
    grantedScopes: parseJsonSafe(row.granted_scopes_json, []),
    riskLevel: row.risk_level,
    status: row.status,
    source: row.source,
    notes: row.notes,
    lastReviewedAt: row.last_reviewed_at,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

/** Recompute stored risk level for an app from its actual scope list. */
export function computeAppRisk(grantedScopes, classifyScope) {
  const entries = (grantedScopes || []).map((id) => classifyScope(id));
  const order = { informational: 0, low: 1, medium: 2, high: 3, critical: 4 };
  let worst = "informational";
  for (const entry of entries) {
    if ((order[entry.sensitivity] ?? 2) > (order[worst] ?? 0)) worst = entry.sensitivity;
  }
  const toLevel = { informational: "Informational", low: "Low", medium: "Medium", high: "High", critical: "Critical" };
  return { level: toLevel[worst], unknownCount: entries.filter((e) => !e.known).length };
}

export function createAppsRepo(database) {
  return {
    create({ userId, name, developer, homepage, connectionType, grantedScopes, source, notes, riskLevel }) {
      const id = newId();
      const ts = now();
      database.run(
        `INSERT INTO connected_apps
           (id, user_id, name, developer, homepage, connection_type, granted_scopes_json,
            risk_level, status, source, notes, last_reviewed_at, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        id, userId, name, developer ?? null, homepage ?? null,
        connectionType ?? "unknown",
        JSON.stringify(grantedScopes ?? []),
        riskLevel ?? null,
        "unreviewed",
        source ?? "manual",
        notes ?? null,
        null, ts, ts
      );
      return this.byId(id, userId);
    },
    byId(id, userId) {
      const row = database.get("SELECT * FROM connected_apps WHERE id = ? AND user_id = ?", id, userId);
      return row ? appRowToApi(row) : null;
    },
    list(userId) {
      return database.all(
        "SELECT * FROM connected_apps WHERE user_id = ? ORDER BY updated_at DESC",
        userId
      ).map(appRowToApi);
    },
    update(id, userId, fields) {
      const allowed = ["name", "developer", "homepage", "connection_type", "granted_scopes_json", "risk_level", "status", "notes", "last_reviewed_at"];
      const sets = [];
      const params = [];
      for (const key of allowed) {
        if (fields[key] !== undefined) {
          sets.push(`${key} = ?`);
          params.push(fields[key]);
        }
      }
      if (!sets.length) return this.byId(id, userId);
      sets.push("updated_at = ?");
      params.push(now(), id, userId);
      database.run(`UPDATE connected_apps SET ${sets.join(", ")} WHERE id = ? AND user_id = ?`, ...params);
      return this.byId(id, userId);
    },
    remove(id, userId) {
      database.run("DELETE FROM connected_apps WHERE id = ? AND user_id = ?", id, userId);
    },
    counts(userId) {
      const rows = database.all(
        "SELECT status, risk_level, COUNT(*) AS count FROM connected_apps WHERE user_id = ? GROUP BY status, risk_level",
        userId
      );
      let total = 0;
      let reviewed = 0;
      let needingAttention = 0;
      let highRisk = 0;
      for (const row of rows) {
        total += row.count;
        if (row.status === "reviewed") reviewed += row.count;
        if (row.status === "unreviewed" || row.status === "flagged") needingAttention += row.count;
        if (row.risk_level === "High" || row.risk_level === "Critical") highRisk += row.count;
      }
      return { total, reviewed, needingAttention, highRisk };
    },
    recentPermissionChanges(userId, limit = 5) {
      return database.all(
        `SELECT id, name, status, risk_level, granted_scopes_json, updated_at
           FROM connected_apps WHERE user_id = ? ORDER BY updated_at DESC LIMIT ?`,
        userId,
        Math.min(Math.max(1, limit), 20)
      ).map((row) => ({
        id: row.id,
        name: row.name,
        status: row.status,
        riskLevel: row.risk_level,
        grantedScopes: parseJsonSafe(row.granted_scopes_json, []),
        updatedAt: row.updated_at,
      }));
    },
    deleteAllForUser(userId) {
      database.run("DELETE FROM connected_apps WHERE user_id = ?", userId);
    },
  };
}

export function createKeysRepo(database) {
  function generateKey() {
    const secret = randomBytes(24).toString("base64url");
    return `tt_live_${secret}`;
  }
  return {
    create({ userId, name }) {
      const rawKey = generateKey();
      const id = newId();
      const created = now();
      database.run(
        `INSERT INTO api_keys (id, user_id, name, key_hash, key_prefix, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
        id, userId, name || "Browser extension",
        sha256Hex(rawKey),
        rawKey.slice(0, 13),
        created
      );
      return { id, name: name || "Browser extension", key: rawKey, prefix: rawKey.slice(0, 13), createdAt: created };
    },
    list(userId) {
      return database.all(
        "SELECT id, name, key_prefix, created_at, last_used_at, revoked_at FROM api_keys WHERE user_id = ? AND revoked_at IS NULL ORDER BY created_at DESC",
        userId
      ).map((row) => ({
        id: row.id,
        name: row.name,
        prefix: row.key_prefix,
        createdAt: row.created_at,
        lastUsedAt: row.last_used_at,
      }));
    },
    findActiveByKey(rawKey) {
      const row = database.get(
        "SELECT * FROM api_keys WHERE key_hash = ? AND revoked_at IS NULL",
        sha256Hex(String(rawKey || ""))
      );
      if (!row) return null;
      database.run("UPDATE api_keys SET last_used_at = ? WHERE id = ?", now(), row.id);
      return row;
    },
    revoke(id, userId) {
      database.run("UPDATE api_keys SET revoked_at = ? WHERE id = ? AND user_id = ?", now(), id, userId);
    },
    deleteAllForUser(userId) {
      database.run("DELETE FROM api_keys WHERE user_id = ?", userId);
    },
  };
}

export function createBillingRepo(database) {
  return {
    getSubscription(userId) {
      return database.get("SELECT * FROM subscriptions WHERE user_id = ?", userId) ?? null;
    },
    ensureSubscription(userId) {
      const existing = this.getSubscription(userId);
      if (existing) return existing;
      database.run(
        "INSERT INTO subscriptions (user_id, plan, status, updated_at) VALUES (?, 'free', 'active', ?)",
        userId, now()
      );
      return this.getSubscription(userId);
    },
    setPlan({ userId, plan, status, provider, providerCustomerId, providerSubscriptionId, currentPeriodEnd }) {
      this.ensureSubscription(userId);
      database.run(
        `UPDATE subscriptions SET plan = ?, status = ?, provider = ?, provider_customer_id = ?,
           provider_subscription_id = ?, current_period_end = ?, updated_at = ?
         WHERE user_id = ?`,
        plan, status ?? "active", provider ?? null, providerCustomerId ?? null,
        providerSubscriptionId ?? null, currentPeriodEnd ?? null, now(), userId
      );
      return this.getSubscription(userId);
    },
    addHistory({ userId, type, description, amountCents, currency, provider, providerRef }) {
      const id = newId();
      database.run(
        `INSERT INTO billing_history (id, user_id, type, description, amount_cents, currency, provider, provider_ref, occurred_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        id, userId, type, description, amountCents ?? null, currency ?? null, provider ?? null, providerRef ?? null, now()
      );
      return { id };
    },
    history(userId, { limit = 50 } = {}) {
      return database.all(
        `SELECT id, type, description, amount_cents, currency, provider, provider_ref, occurred_at
           FROM billing_history WHERE user_id = ? ORDER BY occurred_at DESC LIMIT ?`,
        userId,
        Math.min(Math.max(1, limit), 200)
      ).map((row) => ({
        id: row.id,
        type: row.type,
        description: row.description,
        amountCents: row.amount_cents,
        currency: row.currency,
        provider: row.provider,
        providerRef: row.provider_ref,
        occurredAt: row.occurred_at,
      }));
    },
    findByProviderSubscription(providerSubscriptionId) {
      return database.get(
        "SELECT * FROM subscriptions WHERE provider_subscription_id = ?",
        providerSubscriptionId
      );
    },
    findByProviderCustomer(providerCustomerId) {
      return database.get(
        "SELECT * FROM subscriptions WHERE provider_customer_id = ?",
        providerCustomerId
      );
    },
    deleteAllForUser(userId) {
      database.run("DELETE FROM billing_history WHERE user_id = ?", userId);
      database.run("DELETE FROM subscriptions WHERE user_id = ?", userId);
    },
  };
}

// Re-export for convenience in tests.
export { sha256Hex, createHash };
