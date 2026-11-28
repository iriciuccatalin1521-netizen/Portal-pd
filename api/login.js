
import { getSql } from "../lib/db.js";
import {
  requirePinSetupSession,
  verifyPin,
  unlockPinSession
} from "../lib/security.js";

const MAX_ATTEMPTS = 5;
const LOCK_MINUTES = 15;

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
        error: "Autentifică-te mai întâi prin Discord."
      });
    }

    if (!session.hasPin) {
      return res.status(403).json({
        success: false,
        error: "Trebuie să îți configurezi PIN-ul."
      });
    }

    const { pin } = req.body || {};

    if (typeof pin !== "string" || !/^\d{4}$/.test(pin)) {
      return res.status(400).json({
        success: false,
        error: "Introdu un PIN format din 4 cifre."
      });
    }

    const sql = getSql();

    const users = await sql`
      SELECT pin_hash, failed_pin_attempts, pin_locked_until
      FROM users
      WHERE discord_id = ${session.user.discord_id}
      LIMIT 1
    `;

    if (!users.length || !users[0].pin_hash) {
      return res.status(403).json({
        success: false,
        error: "Contul nu are un PIN configurat."
      });
    }

    const user = users[0];

    if (
      user.pin_locked_until &&
      new Date(user.pin_locked_until).getTime() > Date.now()
    ) {
      return res.status(423).json({
        success: false,
        error: "Cont blocat temporar. Încearcă din nou peste 15 minute."
      });
    }

    const validPin = await verifyPin(pin, user.pin_hash);

    if (!validPin) {
      const updated = await sql`
        UPDATE users
        SET
          failed_pin_attempts = failed_pin_attempts + 1,
          pin_locked_until = CASE
            WHEN failed_pin_attempts + 1 >= ${MAX_ATTEMPTS}
            THEN NOW() + (${LOCK_MINUTES} * INTERVAL '1 minute')
            ELSE NULL
          END,
          updated_at = NOW()
        WHERE discord_id = ${session.user.discord_id}
        RETURNING failed_pin_attempts, pin_locked_until
      `;

      const attempts = updated[0]?.failed_pin_attempts ?? MAX_ATTEMPTS;

      if (attempts >= MAX_ATTEMPTS) {
        return res.status(423).json({
          success: false,
          error: "Ai introdus PIN-ul greșit de 5 ori. Contul este blocat 15 minute."
        });
      }

      return res.status(401).json({
        success: false,
        error: `PIN incorect. Mai ai ${MAX_ATTEMPTS - attempts} încercări.`
      });
    }

    await sql`
      UPDATE users
      SET
        failed_pin_attempts = 0,
        pin_locked_until = NULL,
        updated_at = NOW()
      WHERE discord_id = ${session.user.discord_id}
    `;

    await unlockPinSession(req);

    return res.status(200).json({
      success: true,
      message: "PIN verificat. Acces permis."
    });

  } catch (error) {
    console.error("LOGIN PIN ERROR:", error);

    return res.status(500).json({
      success: false,
      error: "A apărut o eroare la verificarea PIN-ului."
    });
  }
}

