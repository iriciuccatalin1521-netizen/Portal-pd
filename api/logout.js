
import { getSql } from "../lib/db.js";
import {
  hashToken,
  clearSessionCookie
} from "../lib/security.js";

function getCookie(req, name) {
  const cookies = req.headers.cookie || "";

  for (const item of cookies.split(";")) {
    const [key, ...value] = item.trim().split("=");

    if (key === name) {
      return decodeURIComponent(value.join("="));
    }
  }

  return null;
}

export default async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({
      success: false,
      error: "Metodă nepermisă."
    });
  }

  try {
    const token = getCookie(req, "mdt_session");

    if (token) {
      const tokenHash = hashToken(token);
      const sql = getSql();

      await sql`
        DELETE FROM sessions
        WHERE token_hash = ${tokenHash}
      `;
    }

    clearSessionCookie(res);

    return res.status(200).json({
      success: true,
      message: "Te-ai deconectat cu succes."
    });
  } catch (error) {
    console.error("LOGOUT ERROR:", error);

    clearSessionCookie(res);

    return res.status(500).json({
      success: false,
      error: "A apărut o eroare la deconectare."
    });
  }
}

