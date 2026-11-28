
import { getSql } from "../lib/db.js";
import {
  requirePinSetupSession,
  hashPin,
  unlockPinSession
} from "../lib/security.js";

export default async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({
      success: false,
      error: "Metodă nepermisă."
    });
  }

  try {
    const session = await requirePinSetupSession(req);

    if (!session) {
      return res.status(401).json({
        success: false,
        error: "Trebuie să te autentifici prin Discord."
      });
    }

    if (session.hasPin) {
      return res.status(409).json({
        success: false,
        error: "Ai deja un PIN configurat."
      });
    }

    const { pin, confirmPin } = req.body || {};

    if (
      typeof pin !== "string" ||
      !/^\d{4}$/.test(pin)
    ) {
      return res.status(400).json({
        success: false,
        error: "PIN-ul trebuie să conțină exact 4 cifre."
      });
    }

    if (pin !== confirmPin) {
      return res.status(400).json({
        success: false,
        error: "PIN-urile nu coincid."
      });
    }

    const pinHash = await hashPin(pin);
    const sql = getSql();

    const updated = await sql`
      UPDATE users
      SET
        pin_hash = ${pinHash},
        pin_set_at = NOW(),
        failed_pin_attempts = 0,
        pin_locked_until = NULL,
        updated_at = NOW()
      WHERE discord_id = ${session.user.discord_id}
        AND pin_hash IS NULL
      RETURNING discord_id
    `;

    if (!updated.length) {
      return res.status(409).json({
        success: false,
        error: "PIN-ul este deja configurat sau contul nu este valid."
      });
    }

    await unlockPinSession(req);

    return res.status(200).json({
      success: true,
      message: "PIN-ul a fost configurat cu succes."
    });
  } catch (error) {
    console.error("SETUP PIN ERROR:", error);

    return res.status(500).json({
      success: false,
      error: "A apărut o eroare la configurarea PIN-ului."
    });
  }
}

