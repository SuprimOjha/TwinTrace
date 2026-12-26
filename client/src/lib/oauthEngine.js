/**
 * Client-side bridge to the TwinTrace OAuth engine.
 *
 * The engine (parser, Google scope catalogue, explainable risk rules) is the
 * SAME code the server uses - imported directly from
 * server/src/oauth/* and bundled by Vite as pure functions. This means:
 *   - Scanning works fully offline and nothing leaves the browser,
 *   - Client and server always classify identically,
 *   - The generated extension catalogue stays in sync via a unit test.
 */
export {
  SCOPE_CATALOGUE,
  classifyScope,
  splitScopes,
  findScope,
  DATA_CATEGORIES,
  SENSITIVITY_LEVELS
} from "../../../server/src/oauth/scopes.js";
export {
  parseAuthUrl,
  sanitizeUrl,
  ENGINE_VERSION
} from "../../../server/src/oauth/parser.js";
export { assessUrl, RISK_LEVELS } from "../../../server/src/oauth/risk.js";

export const RISK_LEVEL_CLASS = {
  Informational: "risk-info",
  Low: "risk-low",
  Medium: "risk-medium",
  High: "risk-high",
  Critical: "risk-critical",
};

export const GOOGLE_CONNECTIONS_URL = "https://myaccount.google.com/connections";
export const GOOGLE_PERMISSIONS_URL = "https://myaccount.google.com/permissions";
