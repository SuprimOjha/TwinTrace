import { Router } from "express";
import { newId, now } from "../lib/util.js";

const VALID_KINDS = new Set([
  "problem",
  "interview",
  "competitor",
  "sprint",
  "hypothesis",
  "decision"
]);

export function createValidationRoutes({ database, auth }) {
  const router = Router();
  router.use(auth.requireAuth);

  router.get("/", (req, res) => {
    const rows = database.all(
      `SELECT id, kind, title, payload_json, created_at, updated_at
       FROM validation_entries WHERE user_id = ? ORDER BY updated_at DESC`,
      req.user.id
    );
    res.json({
      entries: rows.map((r) => ({
        id: r.id,
        kind: r.kind,
        title: r.title,
        payload: JSON.parse(r.payload_json || "{}"),
        createdAt: r.created_at,
        updatedAt: r.updated_at
      }))
    });
  });

  router.post("/", (req, res) => {
    const kind = String(req.body?.kind || "");
    const title = String(req.body?.title || "").trim();
    if (!VALID_KINDS.has(kind) || !title) {
      res.status(400).json({ error: "Valid kind and title are required." });
      return;
    }

    const id = newId();
    const ts = now();
    const payload = req.body?.payload && typeof req.body.payload === "object" ? req.body.payload : {};

    database.run(
      `INSERT INTO validation_entries (id, user_id, kind, title, payload_json, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      id,
      req.user.id,
      kind,
      title,
      JSON.stringify(payload),
      ts,
      ts
    );

    res.status(201).json({
      entry: { id, kind, title, payload, createdAt: ts, updatedAt: ts }
    });
  });

  router.delete("/:id", (req, res) => {
    database.run(
      "DELETE FROM validation_entries WHERE id = ? AND user_id = ?",
      req.params.id,
      req.user.id
    );
    res.json({ ok: true });
  });

  return router;
}
