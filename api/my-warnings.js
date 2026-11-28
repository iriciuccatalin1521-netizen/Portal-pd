
import { getSql } from "../lib/db.js";
import { requirePinSession } from "../lib/security.js";

export default async function handler(req, res) {
  if (req.method !== "GET") {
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
        error: "Autentificare necesară."
      });
    }

    const discordId = session.user.discord_id;
    const sql = getSql();

    const warnings = await sql`
      SELECT
        w.id,
        w.reason,
        w.created_at,
        u.display_name AS issued_by
      FROM warnings w
      LEFT JOIN users u ON u.discord_id = w.issued_by
      WHERE w.discord_id = ${discordId}
        AND w.status = 'active'
      ORDER BY w.created_at DESC
    `;

    const requests = await sql`
      SELECT
        r.id,
        r.warning_id,
        r.status,
        r.reason,
        r.requested_at
      FROM warn_removal_requests r
      WHERE r.requester_discord_id = ${discordId}
      ORDER BY r.requested_at DESC
    `;

    res.setHeader("Cache-Control", "no-store");

    return res.status(200).json({
      success: true,
      warnings,
      requests
    });

  } catch (error) {
    console.error("MY WARNINGS ERROR:", error);

    return res.status(500).json({
      success: false,
      error: "Nu s-au putut încărca WARN-urile."
    });
  }
}
