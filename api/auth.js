
import crypto from "node:crypto";
import { getSql } from "../lib/db.js";
import {
  createSession
} from "../lib/security.js";

const CLIENT_ID = process.env.DISCORD_CLIENT_ID || "1576029596166652134";
const CLIENT_SECRET = process.env.DISCORD_CLIENT_SECRET;
const REDIRECT_URI = "https://portal-politie-mai.vercel.app/api/auth";
const COOKIE_NAME = "mdt_oauth_state";

function setStateCookie(res, state) {
  res.setHeader("Set-Cookie",
    `${COOKIE_NAME}=${state}; HttpOnly; Secure; SameSite=Lax; Path=/api/auth; Max-Age=600`
  );
}

function readCookie(req, name) {
  const cookies = req.headers.cookie || "";
  const item = cookies.split(";").map(x => x.trim())
    .find(x => x.startsWith(name + "="));

  return item ? item.slice(name.length + 1) : null;
}

export default async function handler(req, res) {
  if (req.method !== "GET") {
    return res.status(405).send("Metodă nepermisă.");
  }

  try {
    const { code, state, error } = req.query || {};

    if (error) {
      return res.redirect("/?error=discord_denied");
    }

    // Pornirea autentificării Discord
    if (!code) {
      const oauthState = crypto.randomBytes(32).toString("hex");

      setStateCookie(res, oauthState);

      const params = new URLSearchParams({
        client_id: CLIENT_ID,
        redirect_uri: REDIRECT_URI,
        response_type: "code",
        scope: "identify",
        state: oauthState
      });

      return res.redirect(
        `https://discord.com/oauth2/authorize?${params}`
      );
    }

    // Verificarea răspunsului OAuth
    const savedState = readCookie(req, COOKIE_NAME);

    res.setHeader("Set-Cookie",
      `${COOKIE_NAME}=; HttpOnly; Secure; SameSite=Lax; Path=/api/auth; Max-Age=0`
    );

    if (!savedState || !state ||
        !crypto.timingSafeEqual(
          Buffer.from(savedState),
          Buffer.from(String(state))
        )) {
      return res.status(403).send("Sesiune OAuth invalidă.");
    }

    if (!CLIENT_SECRET) {
      return res.status(500).send("DISCORD_CLIENT_SECRET nu este configurat.");
    }

    const tokenResponse = await fetch(
      "https://discord.com/api/oauth2/token",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded"
        },
        body: new URLSearchParams({
          client_id: CLIENT_ID,
          client_secret: CLIENT_SECRET,
          grant_type: "authorization_code",
          code: String(code),
          redirect_uri: REDIRECT_URI
        })
      }
    );

    const tokenData = await tokenResponse.json();

    if (!tokenResponse.ok || !tokenData.access_token) {
      return res.status(401).send("Autentificarea Discord a eșuat.");
    }

    const discordResponse = await fetch(
      "https://discord.com/api/users/@me",
      {
        headers: {
          Authorization: `Bearer ${tokenData.access_token}`
        }
      }
    );

    const discordUser = await discordResponse.json();

    if (!discordResponse.ok || !discordUser.id) {
      return res.status(401).send("Nu am putut identifica utilizatorul Discord.");
    }

    const sql = getSql();

    await sql`
      INSERT INTO users (
        discord_id,
        username,
        display_name,
        avatar
      )
      VALUES (
        ${discordUser.id},
        ${discordUser.username},
        ${discordUser.global_name || discordUser.username},
        ${discordUser.avatar}
      )
      ON CONFLICT (discord_id)
      DO UPDATE SET
        username = EXCLUDED.username,
        display_name = EXCLUDED.display_name,
        avatar = EXCLUDED.avatar,
        updated_at = NOW()
    `;

    await createSession(discordUser.id, res);

    return res.redirect("/?auth=pin");
  } catch (err) {
    console.error("Discord OAuth error:", err);
    return res.status(500).send("Eroare la autentificare.");
  }
}
