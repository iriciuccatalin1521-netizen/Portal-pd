
import { getSql } from "../lib/db.js";
import { requireAuthenticatedPinSession } from "../lib/security.js";

export default async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({
      success: false,
      error: "Metodă nepermisă."
    });
  }

  try {
    const user = await requireAuthenticatedPinSession(req, res);

    if (!user) {
      return res.status(401).json({
        success: false,
        error: "Trebuie să fii conectat și să fi verificat PIN-ul."
      });
    }

    const { warningId, reason } = req.body || {};

    if (
      typeof warningId !== "string" ||
      typeof reason !== "string" ||
      reason.trim().length < 10 ||
      reason.trim().length > 1000
    ) {
      return res.status(400).json({
        success: false,
        error: "Selectează un WARN și scrie un motiv de minimum 10 caractere."
      });
    }

    const sql = getSql();

    const result = await sql`
      INSERT INTO warn_removal_requests (
        warning_id,
        requester_discord_id,
        reason
      )
      SELECT
        w.id,
        ${user.discord_id},
        ${reason.trim()}
      FROM warnings w
      WHERE w.id = ${warningId}
        AND w.discord_id = ${user.discord_id}
        AND w.status = 'active'
      RETURNING id, warning_id, status, requested_at
    `;

    if (!result.length) {
      return res.status(404).json({
        success: false,
        error: "WARN-ul nu există, nu îți aparține sau nu mai este activ."
      });
    }

    await sql`
      INSERT INTO activity_logs (
        discord_id,
        action,
        details
      )
      VALUES (
        ${user.discord_id},
        'warn_removal_requested',
        ${JSON.stringify({
          warning_id: warningId,
          request_id: result[0].id
        })}::jsonb
      )
    `;

    return res.status(201).json({
      success: true,
      message: "Cererea de scoatere WARN a fost trimisă conducerii.",
      request: result[0]
    });

  } catch (error) {
    if (error.code === "23505") {
      return res.status(409).json({
        success: false,
        error: "Există deja o cerere în așteptare pentru acest WARN."
      });
    }

    console.error("WARN REMOVAL REQUEST ERROR:", error);

    return res.status(500).json({
      success: false,
      error: "Nu s-a putut trimite cererea."
    });
  }
}
