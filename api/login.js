
import { neon } from "@neondatabase/serverless";
import bcrypt from "bcryptjs";
import { SignJWT } from "jose";

export default async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({
      success: false,
      message: "Metodă nepermisă."
    });
  }

  try {
    if (!process.env.DATABASE_URL || !process.env.SESSION_SECRET) {
      throw new Error("Configurație server incompletă.");
    }

    const { policeId, pin } = req.body || {};

    if (
      typeof policeId !== "string" ||
      typeof pin !== "string" ||
      !policeId.trim() ||
      !/^\d{4,8}$/.test(pin)
    ) {
      return res.status(400).json({
        success: false,
        message: "Date de autentificare invalide."
      });
    }

    const sql = neon(process.env.DATABASE_URL);

    const users = await sql`
      SELECT
        id,
        police_id,
        pin_hash,
        full_name,
        rank,
        department,
        role,
        active
      FROM users
      WHERE police_id = ${policeId.trim()}
      LIMIT 1
    `;

    if (!users.length || !users[0].active || !users[0].pin_hash) {
      return res.status(401).json({
        success: false,
        message: "ID sau PIN incorect."
      });
    }

    const user = users[0];

    const validPin = await bcrypt.compare(pin, user.pin_hash);

    if (!validPin) {
      return res.status(401).json({
        success: false,
        message: "ID sau PIN incorect."
      });
    }

    const secret = new TextEncoder().encode(
      process.env.SESSION_SECRET
    );

    const token = await new SignJWT({
      userId: user.id,
      policeId: user.police_id,
      role: user.role,
      department: user.department
    })
      .setProtectedHeader({ alg: "HS256" })
      .setIssuedAt()
      .setExpirationTime("8h")
      .setIssuer("dccr-mdt")
      .setAudience("dccr-users")
      .sign(secret);

    res.setHeader(
      "Set-Cookie",
      `dccr_session=${token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=28800`
    );

    res.setHeader("Cache-Control", "no-store");

    return res.status(200).json({
      success: true,
      message: "Autentificare reușită.",
      user: {
        id: user.police_id,
        name: user.full_name,
        rank: user.rank,
        department: user.department,
        role: user.role
      }
    });

  } catch (error) {
    console.error("DCCR LOGIN ERROR:", error);

    return res.status(500).json({
      success: false,
      message: "Eroare internă de autentificare."
    });
  }
}
