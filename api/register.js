
import { neon } from "@neondatabase/serverless";
import bcrypt from "bcryptjs";

export default async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({
      success: false,
      error: "Metodă nepermisă."
    });
  }

  try {
    if (!process.env.DATABASE_URL) {
      throw new Error("DATABASE_URL nu este configurată.");
    }

    const {
      police_id,
      full_name,
      rank,
      department,
      pin
    } = req.body || {};

    if (
      typeof police_id !== "string" ||
      typeof full_name !== "string" ||
      typeof rank !== "string" ||
      typeof department !== "string" ||
      typeof pin !== "string"
    ) {
      return res.status(400).json({
        success: false,
        error: "Date invalide."
      });
    }

    if (
      !police_id.trim() ||
      !full_name.trim() ||
      !rank.trim() ||
      !department.trim() ||
      !/^\d{4}$/.test(pin)
    ) {
      return res.status(400).json({
        success: false,
        error: "Completează toate câmpurile corect."
      });
    }

    const sql = neon(process.env.DATABASE_URL);

    const pinHash = await bcrypt.hash(pin, 12);

    const result = await sql`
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
        ${police_id.trim()},
        ${pinHash},
        ${full_name.trim()},
        ${rank.trim()},
        ${department.trim()},
        'MEMBRU',
        false
      )
      RETURNING
        id,
        police_id,
        full_name,
        rank,
        department,
        role,
        active
    `;

    return res.status(201).json({
      success: true,
      message: "Cont creat. Așteaptă aprobarea administratorului.",
      user: result[0]
    });

  } catch (error) {
    if (error.code === "23505") {
      return res.status(409).json({
        success: false,
        error: "Acest ID este deja înregistrat."
      });
    }

    console.error("REGISTER ERROR:", error);

    return res.status(500).json({
      success: false,
      error: "Nu s-a putut crea contul."
    });
  }
}
