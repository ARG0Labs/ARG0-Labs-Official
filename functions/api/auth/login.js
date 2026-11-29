import { checkSameOrigin, createSession, hashPassword, json, normalizeEmail, readJson, setSessionCookie, verifyPassword } from '../../_lib/auth.js';

const WINDOW_SECONDS = 15 * 60;
const MAX_ATTEMPTS = 8;

export async function onRequestPost({ request, env }) {
  if (!env.DB) return json({ message: 'Account database is not configured yet.' }, 503);
  if (!checkSameOrigin(request)) return json({ message: 'Request origin rejected.' }, 403);

  let body;
  try { body = await readJson(request); }
  catch (error) {
    const message = error.message === 'PAYLOAD_TOO_LARGE' ? 'Request is too large.' : 'A JSON request body is required.';
    return json({ message }, error.message === 'PAYLOAD_TOO_LARGE' ? 413 : 415);
  }

  const email = normalizeEmail(body.email);
  const password = typeof body.password === 'string' ? body.password : '';
  if (!email || email.length > 254 || !password || password.length > 128) return json({ message: 'Invalid email or password.' }, 400);

  const now = Math.floor(Date.now() / 1000);
  const attempt = await env.DB.prepare('SELECT attempts, window_start, blocked_until FROM auth_attempts WHERE email_key = ?')
    .bind(email).first();
  if (attempt?.blocked_until && attempt.blocked_until > now) {
    return json({ message: 'Too many attempts. Try again in a few minutes.' }, 429, { 'Retry-After': String(attempt.blocked_until - now) });
  }

  const user = await env.DB.prepare('SELECT id, username, email, password_hash, password_salt, created_at FROM users WHERE email = ? COLLATE NOCASE LIMIT 1')
    .bind(email).first();

  // Run a comparable PBKDF2 operation even when the account does not exist.
  const dummySalt = 'MDEyMzQ1Njc4OWFiY2RlZg==';
  const valid = user
    ? await verifyPassword(password, user.password_salt, user.password_hash)
    : await verifyPassword(password, dummySalt, 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=');

  if (!user || !valid) {
    const sameWindow = attempt && now - attempt.window_start < WINDOW_SECONDS;
    const attempts = sameWindow ? attempt.attempts + 1 : 1;
    const windowStart = sameWindow ? attempt.window_start : now;
    const blockedUntil = attempts >= MAX_ATTEMPTS ? now + WINDOW_SECONDS : 0;
    await env.DB.prepare(`INSERT INTO auth_attempts (email_key, attempts, window_start, blocked_until)
      VALUES (?, ?, ?, ?)
      ON CONFLICT(email_key) DO UPDATE SET attempts = excluded.attempts, window_start = excluded.window_start, blocked_until = excluded.blocked_until`)
      .bind(email, attempts, windowStart, blockedUntil).run();
    return json({ message: blockedUntil ? 'Too many attempts. Try again in 15 minutes.' : 'Invalid email or password.' }, blockedUntil ? 429 : 401,
      blockedUntil ? { 'Retry-After': String(WINDOW_SECONDS) } : {});
  }

  await env.DB.prepare('DELETE FROM auth_attempts WHERE email_key = ?').bind(email).run();
  const token = await createSession(env.DB, user.id);
  return json({ message: 'Signed in successfully.', user: { id: user.id, username: user.username, email: user.email, createdAt: user.created_at } }, 200, {
    'Set-Cookie': setSessionCookie(token),
  });
}
