import express from "express";
import { createHash } from "node:crypto";

export function createExtensionDemoTrafficRouter({ config }) {
  const router = express.Router();
  const allowedOrigins = () => new Set([
    `http://localhost:${config.port}`,
    `http://127.0.0.1:${config.port}`,
  ]);

  router.use((req, res, next) => {
    const origin = req.get("origin");
    const remoteAddress = req.socket.remoteAddress || "";
    const remoteLoopback = remoteAddress === "::1" ||
      remoteAddress.startsWith("127.") ||
      remoteAddress.startsWith("::ffff:127.");
    let localHost = false;
    try {
      const requestHost = new URL(`http://${req.get("host")}`);
      localHost = ["localhost", "127.0.0.1"].includes(requestHost.hostname) &&
        requestHost.port === String(config.port);
    } catch {
      localHost = false;
    }
    if (!remoteLoopback || !localHost || (origin && !allowedOrigins().has(origin))) {
      res.status(403).json({ ok: false, error: "The demonstration receiver is restricted to this local TwinTrace instance." });
      return;
    }
    if (origin) {
      res.setHeader("Access-Control-Allow-Origin", origin);
      res.setHeader("Vary", "Origin");
    }
    res.setHeader("Cache-Control", "no-store");
    if (req.method === "OPTIONS") {
      res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
      res.setHeader("Access-Control-Allow-Headers", "Content-Type");
      res.status(204).end();
      return;
    }
    next();
  });

  router.get("/auth-cdn", (_req, res) => {
    res.json({ ok: true, scenario: "essential-resource", simulated: true, stored: false });
  });

  router.get("/analytics", (_req, res) => {
    res.json({ ok: true, scenario: "tracking-simulation", simulated: true, stored: false });
  });

  router.get("/idle", (_req, res) => {
    res.json({ ok: true, scenario: "idle-tracking-simulation", simulated: true, stored: false });
  });

  router.post(
    "/canary",
    express.text({ type: "text/plain", limit: "256b" }),
    (req, res) => {
      let payload;
      try {
        payload = JSON.parse(req.body);
      } catch {
        res.status(400).json({ ok: false, error: "Expected a synthetic JSON canary payload." });
        return;
      }
      if (payload?.marker !== "TWINTRACE_CANARY_DEMO_2026") {
        res.status(400).json({ ok: false, error: "Canary marker did not match the fixed demo value." });
        return;
      }
      res.json({ ok: true, scenario: "canary", received: true, simulated: true, stored: false });
    }
  );

  router.post(
    "/canary/:method(plain-text|base64|sha256)",
    express.text({ type: "text/plain", limit: "256b" }),
    (req, res) => {
      const marker = "TWINTRACE_CANARY_DEMO_2026";
      const expected = {
        "plain-text": marker,
        base64: Buffer.from(marker, "utf8").toString("base64"),
        sha256: createHash("sha256").update(marker, "utf8").digest("hex"),
      }[req.params.method];
      if (typeof req.body !== "string" || req.body !== expected) {
        res.status(400).json({ ok: false, error: "Canary value did not match the selected controlled test." });
        return;
      }
      res.json({
        ok: true,
        scenario: "canary",
        method: req.params.method,
        received: true,
        simulated: true,
        stored: false,
      });
    }
  );

  return router;
}
