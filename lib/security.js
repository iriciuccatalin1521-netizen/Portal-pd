
import { jwtVerify } from "jose";
import { getSql } from "./db.js";

const COOKIE_NAME = "dccr_session";
const ISSUER = "dccr-mdt";
const AUDIENCE = "dccr-users";

function getCookie(req, name) {
  const cookies = req.headers?.cookie || "";

  const item = cookies
    .split(";")
    .map(value => value.trim())
    .find(value => value.startsWith(`${name}=`));

  if (!item) return null;

  return decodeURIComponent(item.slice(name.length + 1));
}

export function clearSessionCookie(res) {
  res.setHeader(
    "Set-Cookie",
    `${COOKIE_NAME}=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0`
  );
}

export async function requireAuthenticatedPinSession(req, res) {
  try {
    const token = getCookie(req, COOKIE_NAME);

    if (!token || !process.env.SESSION_SECRET) {
      return null;
    }

    const secret = new TextEncoder().encode(
      process.env.SESSION_SECRET
    );

    const { payload } = await jwtVerify(token, secret, {
      issuer: ISSUER,
      audience: AUDIENCE,
      algorithms: ["HS256"]
    });

    if (!payload.userId) {
      return null;
    }

    const sql = getSql();

    const users = await sql`
      SELECT
        id,
        police_id,
        full_name,
        rank,
        department,
        role,
        active
      FROM users
      WHERE id = ${payload.userId}
      LIMIT 1
    `;

    if (!users.length || !users[0].active) {
      return null;
    }

    const user = users[0];

    return {
      id: user.id,
      policeId: user.police_id,
      name: user.full_name,
      rank: user.rank,
      department: user.department,
      role: user.role
    };

  } catch (error) {
    return null;
  }
}
