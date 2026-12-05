
import { neon } from "@neondatabase/serverless";
import bcrypt from "bcryptjs";

export default async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({ error: "Metodă nepermisă." });
  }

  try {
    if (!process.env.DATABASE_URL) {
      return res.status(500).json({ error: "Baza de date nu este configurată." });
    }

    const {
      police_id,
      full_name,
      rank,
      department,
      pin
    } = req.body || {};

    if (!police_id || !full_name || !rank || !department || !pin) {
      return res.status(400).json({
        error: "Completează toate câmpurile."
      });
    }

    if (!/^\d{4}$/.test(String(pin))) {
      return res.status(400).json({
        error: "PIN-ul trebuie să conțină exact 4 cifre."
      });
    }

    const sql = neon(process.env.DATABASE_URL);

    const existing = await sql`
      SELECT id FROM users
      WHERE police_id = ${String(police_id).trim()}
      LIMIT 1
    `;

    if (existing.length > 0) {
      return res.status(409).json({
        error: "Acest ID de polițist este deja înregistrat."
      });
    }

    const pin_hash = await bcrypt.hash(String(pin), 12);

    const created = await sql`
      INSERT INTO users (
        police_id,
        pin_hash,
        full_name,
        rank,
        department,
        role,
        active
      )
      VALUES (
        ${String(police_id).trim()},
        ${pin_hash},
        ${String(full_name).trim()},
        ${String(rank).trim()},
        ${String(department).trim()},
        'MEMBRU',
        true
      )
      RETURNING id, police_id, full_name, rank, department, role
    `;

    return res.status(201).json({
      success: true,
      message: "Contul a fost creat cu succes.",
      user: created[0]
    });

  } catch (error) {
    console.error("Register error:", error);
    return res.status(500).json({
      error: "Nu s-a putut crea contul."
    });
  }
}
