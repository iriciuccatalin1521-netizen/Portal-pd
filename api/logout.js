
import { clearSessionCookie } from "../lib/security.js";

export default async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({
      success: false,
      error: "Metodă nepermisă."
    });
  }

  try {
    clearSessionCookie(res);

    return res.status(200).json({
      success: true,
      message: "Te-ai deconectat cu succes."
    });

  } catch (error) {
    console.error("LOGOUT ERROR:", error);

    return res.status(500).json({
      success: false,
      error: "Eroare la deconectare."
    });
  }
}
