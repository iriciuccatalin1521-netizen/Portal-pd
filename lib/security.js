
import crypto from "node:crypto";
import { promisify } from "node:util";
import { getSql } from "./db.js";

const scrypt = promisify(crypto.scrypt);

const COOKIE_NAME = "mdt_session";
const SESSION_DURATION = 7 * 24 * 60 * 60 * 1000;
const PIN_UNLOCK_DURATION = 30 * 60 * 1000;

export function createToken() {
  return crypto.randomBytes(32).toString("hex");
}

export function hashToken(token) {
  return crypto.createHash("sha256").update(token).digest("hex");
}

export function getSessionDuration() {
  return SESSION_DURATION;
}

function getCookie(req) {
  const cookies = req.headers?.cookie || "";
  const item = cookies.split(";").map(x => x.trim())
    .find(x => x.startsWith(COOKIE_NAME + "="));

  return item ? decodeURIComponent(item.slice(COOKIE_NAME.length + 1)) : null;
}

export function setSessionCookie(res, token) {
  const expires = new Date(Date.now() + SESSION_DURATION).toUTCString();

  res.setHeader("Set-Cookie",
    `${COOKIE_NAME}=${encodeURIComponent(token)}; HttpOnly; Secure; SameSite=Lax; Path=/; Expires=${expires}`
  );
}

export function clearSessionCookie(res) {
  res.setHeader("Set-Cookie",
    `${COOKIE_NAME}=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0`
  );
}

export async function hashPin(pin) {
  if (!/^\d{4}$/.test(String(pin))) {
    throw new Error("PIN-ul trebuie să conțină exact 4 cifre.");
  }

  const salt = crypto.randomBytes(16).toString("hex");
  const derived = await scrypt(String(pin), salt, 64);

  return `scrypt:${salt}:${derived.toString("hex")}`;
}

export async function verifyPin(pin, storedHash) {
  if (!/^\d{4}$/.test(String(pin)) || !storedHash) return false;

  try {
    const parts = storedHash.split(":");
    if (parts.length !== 3 || parts[0] !== "scrypt") return false;

    const expected = Buffer.from(parts[2], "hex");
    const actual = await scrypt(String(pin), parts[1], expected.length);

    return expected.length === actual.length &&
      crypto.timingSafeEqual(expected, actual);
  } catch {
    return false;
  }
}

export async function createSession(discordId, res) {
  const sql = getSql();
  const token = createToken();
  const tokenHash = hashToken(token);

  await sql`
    INSERT INTO sessions (token_hash, discord_id, expires_at)
    VALUES (
      ${tokenHash},
      ${discordId},
      ${new Date(Date.now() + SESSION_DURATION).toISOString()}
    )
  `;

  setSessionCookie(res, token);
  return token;
}

async function getSession(req) {
  const token = getCookie(req);
  if (!token) return null;

  const sql = getSql();
  const tokenHash = hashToken(token);

  const rows = await sql`
    SELECT
      s.token_hash,
      s.discord_id,
      s.pin_unlocked_until,
      u.username,
      u.display_name,
      u.avatar,
      u.grade,
      u.roles,
      u.pin_hash
    FROM sessions s
    JOIN users u ON u.discord_id = s.discord_id
    WHERE s.token_hash = ${tokenHash}
      AND s.expires_at > NOW()
    LIMIT 1
  `;

  if (!rows.length) return null;

  await sql`
    UPDATE sessions
    SET last_activity_at = NOW()
    WHERE token_hash = ${tokenHash}
  `;

  return rows[0];
}

function publicUser(user) {
  return {
    discordId: user.discord_id,
    username: user.username,
    displayName: user.display_name,
    avatar: user.avatar,
    grade: user.grade,
    roles: user.roles
  };
}

// Sesiune validă, dar PIN-ul poate să nu fie configurat/verificat.
export async function requirePinSession(req) {
  const user = await getSession(req);
  return user ? publicUser(user) : null;
}

// Permite configurarea PIN-ului sau afișarea formularului de PIN.
export async function requirePinSetupSession(req) {
  const user = await getSession(req);

  if (!user) return null;

  return {
    ...publicUser(user),
    hasPin: Boolean(user.pin_hash),
    pinUnlocked: Boolean(
      user.pin_unlocked_until &&
      new Date(user.pin_unlocked_until).getTime() > Date.now()
    )
  };
}

// Deblochează sesiunea numai după verificarea sau configurarea PIN-ului.
export async function unlockPinSession(req) {
  const token = getCookie(req);
  if (!token) return false;

  const sql = getSql();
  const tokenHash = hashToken(token);

  const rows = await sql`
    UPDATE sessions
    SET pin_unlocked_until = NOW() + INTERVAL '30 minutes'
    WHERE token_hash = ${tokenHash}
      AND expires_at > NOW()
    RETURNING token_hash
  `;

  return rows.length > 0;
}

export async function requireAuthenticatedPinSession(req, res) {
  const user = await getSession(req);
  if (!user) return null;

  const unlocked = user.pin_unlocked_until &&
    new Date(user.pin_unlocked_until).getTime() > Date.now();

  if (!unlocked) return null;

  return publicUser(user);
}

export { PIN_UNLOCK_DURATION };

import crypto from "node:crypto";
import { promisify } from "node:util";
import { getSql } from "./db.js";

const scrypt = promisify(crypto.scrypt);

const COOKIE_NAME = "mdt_session";
const SESSION_DURATION = 7 * 24 * 60 * 60 * 1000;
const PIN_UNLOCK_DURATION = 30 * 60 * 1000;

export function createToken() {
  return crypto.randomBytes(32).toString("hex");
}

export function hashToken(token) {
  return crypto.createHash("sha256").update(token).digest("hex");
}

export function getSessionDuration() {
  return SESSION_DURATION;
}

function getCookie(req) {
  const cookies = req.headers?.cookie || "";
  const item = cookies.split(";").map(x => x.trim())
    .find(x => x.startsWith(COOKIE_NAME + "="));

  return item ? decodeURIComponent(item.slice(COOKIE_NAME.length + 1)) : null;
}

export function setSessionCookie(res, token) {
  const expires = new Date(Date.now() + SESSION_DURATION).toUTCString();

  res.setHeader("Set-Cookie",
    `${COOKIE_NAME}=${encodeURIComponent(token)}; HttpOnly; Secure; SameSite=Lax; Path=/; Expires=${expires}`
  );
}

export function clearSessionCookie(res) {
  res.setHeader("Set-Cookie",
    `${COOKIE_NAME}=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0`
  );
}

export async function hashPin(pin) {
  if (!/^\d{4}$/.test(String(pin))) {
    throw new Error("PIN-ul trebuie să conțină exact 4 cifre.");
  }

  const salt = crypto.randomBytes(16).toString("hex");
  const derived = await scrypt(String(pin), salt, 64);

  return `scrypt:${salt}:${derived.toString("hex")}`;
}

export async function verifyPin(pin, storedHash) {
  if (!/^\d{4}$/.test(String(pin)) || !storedHash) {
    return false;
  }

  try {
    const parts = storedHash.split(":");
    if (parts.length !== 3 || parts[0] !== "scrypt") return false;

    const expected = Buffer.from(parts[2], "hex");
    const actual = await scrypt(String(pin), parts[1], expected.length);

    return expected.length === actual.length &&
      crypto.timingSafeEqual(expected, actual);
  } catch {
    return false;
  }
}

export async function createSession(discordId, res) {
  const sql = getSql();
  const token = createToken();
  const tokenHash = hashToken(token);

  await sql`
    INSERT INTO sessions (token_hash, discord_id, expires_at)
    VALUES (
      ${tokenHash},
      ${discordId},
      ${new Date(Date.now() + SESSION_DURATION).toISOString()}
    )
  `;

  setSessionCookie(res, token);
  return token;
}

export async function requireAuthenticatedPinSession(req, res) {
  const token = getCookie(req);
  if (!token) return null;

  const sql = getSql();
  const tokenHash = hashToken(token);

  const rows = await sql`
    SELECT
      s.discord_id,
      s.expires_at,
      s.pin_unlocked_until,
      u.username,
      u.display_name,
      u.avatar,
      u.grade,
      u.roles
    FROM sessions s
    JOIN users u ON u.discord_id = s.discord_id
    WHERE s.token_hash = ${tokenHash}
      AND s.expires_at > NOW()
      AND s.pin_unlocked_until > NOW()
    LIMIT 1
  `;

  if (!rows.length) return null;

  await sql`
    UPDATE sessions
    SET last_activity_at = NOW()
    WHERE token_hash = ${tokenHash}
  `;

  return {
    discordId: rows[0].discord_id,
    username: rows[0].username,
    displayName: rows[0].display_name,
    avatar: rows[0].avatar,
    grade: rows[0].grade,
    roles: rows[0].roles
  };
}

export { PIN_UNLOCK_DURATION };

