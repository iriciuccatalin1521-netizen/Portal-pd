
import { getSql } from "../lib/db.js";
import { requirePinSession } from "../lib/security.js";

async function isTechnician(discordId) {
  const botToken = process.env.DISCORD_BOT_TOKEN;
  const guildId = process.env.DISCORD_GUILD_ID;
  const itRoleId = process.env.DISCORD_IT_ROLE_ID;

  if (!botToken || !guildId || !itRoleId) {
    throw new Error("Lipsesc variabilele Discord pentru rolul IT.");
  }

  const response = await fetch(
    `https://discord.com/api/v10/guilds/${guildId}/members/${discordId}`,
    {
      headers: {
        Authorization: `Bot ${botToken}`
      }
    }
  );

  if (!response.ok) {
    return false;
  }

  const member = await response.json();

  return Array.isArray(member.roles) &&
    member.roles.includes(itRoleId);
}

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
        error: "Autentificare necesară."
      });
    }

    const technicianId = session.user.discord_id;

    const allowed = await isTechnician(technicianId);

    if (!allowed) {
      return res.status(403).json({
        success: false,
        error: "Nu ai permisiunea de a gestiona cereri."
      });
    }

    const { requestId, decision } = req.body || {};

    if (
      (typeof requestId !== "string" &&
        typeof requestId !== "number") ||
      !["approved", "rejected"].includes(decision)
    ) {
      return res.status(400).json({
        success: false,
        error: "Datele cererii sunt invalide."
      });
    }

    const sql = getSql();

    const result = await sql`
      WITH target AS (
        SELECT id, discord_id
        FROM pin_reset_requests
        WHERE id = ${requestId}
          AND status = 'pending'
        FOR UPDATE
      ),
      updated_request AS (
        UPDATE pin_reset_requests AS r
        SET
          status = ${decision},
          reviewed_by = ${technicianId},
          reviewed_at = NOW()
        FROM target AS t
        WHERE r.id = t.id
        RETURNING t.discord_id
      ),
      reset_user AS (
        UPDATE users AS u
        SET
          pin_hash = NULL,
          pin_set_at = NULL,
          failed_pin_attempts = 0,
          pin_locked_until = NULL,
          updated_at = NOW()
        FROM updated_request AS r
        WHERE ${decision} = 'approved'
          AND u.discord_id = r.discord_id
        RETURNING u.discord_id
      ),
      deleted_sessions AS (
        DELETE FROM sessions AS s
        USING reset_user AS u
        WHERE s.discord_id = u.discord_id
        RETURNING s.token_hash
      ),
      logged AS (
        INSERT INTO activity_logs (
          discord_id,
          action,
          details
        )
        SELECT
          ${technicianId},
          'pin_reset_' || ${decision},
          jsonb_build_object(
            'target_discord_id', r.discord_id,
            'request_id', ${String(requestId)}
          )
        FROM updated_request AS r
        RETURNING id
      )
      SELECT discord_id
      FROM updated_request
    `;

    if (!result.length) {
      return res.status(404).json({
        success: false,
        error: "Cererea nu există sau a fost deja procesată."
      });
    }

    return res.status(200).json({
      success: true,
      message: decision === "approved"
        ? "Resetare aprobată. Polițistul trebuie să își creeze un PIN nou."
        : "Cererea a fost respinsă."
    });

  } catch (error) {
    console.error("IT RESET REVIEW ERROR:", error);

    return res.status(500).json({
      success: false,
      error: "Nu s-a putut procesa cererea."
    });
  }
}
