
import { getSql } from "../lib/db.js";
import { requirePinSession } from "../lib/security.js";

export default async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({
      success: false,
      error: "Metodă nepermisă."
    });
  }

  try {
    const session = await requirePinSession(req);

    if (!session) {
      return res.status(401).json({
        success: false,
        error: "Trebuie să te autentifici prin Discord."
      });
    }

    const sql = getSql();

    const existing = await sql`
      SELECT id
      FROM pin_reset_requests
      WHERE discord_id = ${session.user.discord_id}
        AND status = 'pending'
      LIMIT 1
    `;

    if (existing.length) {
      return res.status(409).json({
        success: false,
        error: "Ai deja o cerere de resetare în așteptare."
      });
    }

    await sql`
      INSERT INTO pin_reset_requests (discord_id, status)
      VALUES (${session.user.discord_id}, 'pending')
    `;

    await sql`
      INSERT INTO activity_logs (discord_id, action, details)
      VALUES (
        ${session.user.discord_id},
        'pin_reset_requested',
        '{"source":"portal"}'::jsonb
      )
    `;

    return res.status(201).json({
      success: true,
      message: "Cererea de resetare a fost trimisă Tehnicienilor."
    });

  } catch (error) {
    console.error("PIN RESET REQUEST ERROR:", error);

    return res.status(500).json({
      success: false,
      error: "Nu s-a putut trimite cererea de resetare."
    });
  }
}
