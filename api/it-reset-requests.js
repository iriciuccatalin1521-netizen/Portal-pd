
import { getSql } from "../lib/db.js";
import { requirePinSession } from "../lib/security.js";

async function isTechnician(discordId) {
  const botToken = process.env.DISCORD_BOT_TOKEN;
  const guildId = process.env.DISCORD_GUILD_ID;
  const itRoleId = process.env.DISCORD_IT_ROLE_ID;

  if (!botToken || !guildId || !itRoleId) {
    throw new Error("Lipsesc variabilele Discord pentru verificarea rolului IT.");
  }

  const response = await fetch(
    `https://discord.com/api/v10/guilds/${guildId}/members/${discordId}`,
    {
      headers: {
        Authorization: `Bot ${botToken}`
      }
    }
  );

  if (!response.ok) return false;

  const member = await response.json();
  return Array.isArray(member.roles) && member.roles.includes(itRoleId);
}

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

    const allowed = await isTechnician(session.user.discord_id);

    if (!allowed) {
      return res.status(403).json({
        success: false,
        error: "Nu ai rolul necesar pentru panoul Tehnicienilor."
      });
    }

    const sql = getSql();

    const requests = await sql`
      SELECT
        r.id,
        r.discord_id,
        u.username,
        u.display_name,
        r.status,
        r.requested_at
      FROM pin_reset_requests r
      JOIN users u ON u.discord_id = r.discord_id
      WHERE r.status = 'pending'
      ORDER BY r.requested_at ASC
    `;

    res.setHeader("Cache-Control", "no-store");

    return res.status(200).json({
      success: true,
      requests
    });

  } catch (error) {
    console.error("IT RESET REQUESTS ERROR:", error);

    return res.status(500).json({
      success: false,
      error: "Nu s-au putut încărca cererile."
    });
  }
}
