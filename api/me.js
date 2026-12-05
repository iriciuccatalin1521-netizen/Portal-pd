
import { requireAuthenticatedPinSession } from "../lib/security.js";

export default async function handler(req, res) {
  if (req.method !== "GET") {
    return res.status(405).json({
      success: false,
      error: "Metodă nepermisă."
    });
  }

  try {
    const user = await requireAuthenticatedPinSession(req, res);

    if (!user) {
      return res.status(401).json({
        success: false,
        authenticated: false,
        error: "Nu există o sesiune activă."
      });
    }

    res.setHeader("Cache-Control", "no-store");

    return res.status(200).json({
      success: true,
      authenticated: true,
      user
    });

  } catch (error) {
    console.error("ME API ERROR:", error);

    return res.status(500).json({
      success: false,
      authenticated: false,
      error: "Nu s-a putut verifica sesiunea."
    });
  }
}
