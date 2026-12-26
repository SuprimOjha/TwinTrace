#!/usr/bin/env node
/**
 * Generates client-side and extension copies of the Google scope catalogue
 * from the canonical source server/src/oauth/scopes.js.
 *
 *   node scripts/gen-catalogue.mjs
 *
 * Run after editing the catalogue. A unit test
 * (server/test/unit/oauth_engine.test.js) fails when generated copies drift.
 */
import { readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const SOURCE = path.join(ROOT, "server/src/oauth/scopes.js");
const CLIENT = path.join(ROOT, "client/src/lib/scopeCatalogue.js");
const EXTENSION = path.join(ROOT, "extension/catalogue.js");

const source = readFileSync(SOURCE, "utf8");

// Extract the canonical catalogue block `const __CATALOGUE__ = [ ... ];`
const startMarker = "const __CATALOGUE__ = [";
const start = source.indexOf(startMarker);
const end = source.indexOf("\n];", start);
if (start === -1 || end === -1) {
  throw new Error("Could not find the __CATALOGUE__ block in scopes.js");
}
const catalogueBlock = source.slice(start, end + 3);

// Extract the GOOGLE_DOCS const block (needed by entries that reference it).
const docsStart = source.indexOf("export const GOOGLE_DOCS = {");
const docsEnd = source.indexOf("};", docsStart);
const docsBlock = source.slice(docsStart, docsEnd + 2);

const banner = (target) =>
  `/**
 * GENERATED FILE - do not edit by hand.
 * Source of truth: server/src/oauth/scopes.js
 * Regenerate with: node scripts/gen-catalogue.mjs
 * Target: ${target}
 */

`;

// ---- Client (ES module, verbatim copy of the canonical source) --------------
const clientSource = source
  .replace(/^\/\*\*[\s\S]*?\*\/\n/, "") // strip the source header comment
  .replace("const __CATALOGUE__ = [", "const SCOPE_CATALOGUE = [")
  .replace("];\n\nexport const SCOPE_CATALOGUE = __CATALOGUE__;", "];");
writeFileSync(
  CLIENT,
  banner("client/src/lib/scopeCatalogue.js") + clientSource
);

// ---- Extension (classic script for service worker + content scripts) --------
const classicHelpers = `
// ---- Classic-script helpers (extension side) -------------------------------

function classifyScope(id) {
  const entry = TWINTRACE_CATALOGUE_BY_ID.get(id);
  if (entry) return Object.assign({ id, known: true }, entry);
  return {
    id,
    known: false,
    service: "Unknown",
    category: "unknown",
    access: "unknown",
    sensitivity: "medium",
    capabilities: [],
    summary: "Unrecognized scope",
    detail:
      "This scope is not in the TwinTrace catalogue. TwinTrace does not guess what an unknown scope permits - treat it as unverified until checked against Google's scope documentation.",
    docs: GOOGLE_DOCS.master
  };
}

function splitScopes(raw) {
  if (typeof raw !== "string") return [];
  const parts = raw.trim().split(/[\\s+]+/).filter(Boolean);
  return [...new Set(parts)];
}

const TWINTRACE_CATALOGUE_BY_ID = new Map(TWINTRACE_CATALOGUE.map((entry) => [entry.id, entry]));

self.TWINTRACE_SCOPES = {
  SCOPE_CATALOGUE: TWINTRACE_CATALOGUE,
  GOOGLE_DOCS,
  classifyScope,
  splitScopes,
};
`;

const extensionSource =
  banner("extension/catalogue.js") +
  docsBlock.replace("export const GOOGLE_DOCS", "const GOOGLE_DOCS") +
  "\n\n" +
  "const S = (entry) => Object.freeze(entry);\n\n" +
  catalogueBlock.replace("const __CATALOGUE__ = [", "const TWINTRACE_CATALOGUE = [") +
  "\n" +
  classicHelpers;

writeFileSync(EXTENSION, extensionSource);

console.log(`Catalogue: ${clientSource.match(/id: "/g)?.length ?? 0} entries synced`);
console.log(`Wrote ${path.relative(ROOT, CLIENT)}`);
console.log(`Wrote ${path.relative(ROOT, EXTENSION)}`);
