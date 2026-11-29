import { checkSameOrigin, createSession, hashPassword, json, normalizeEmail, readJson, setSessionCookie, validEmail, validUsername } from '../../_lib/auth.js';

export async function onRequestPost({ request, env }) {
  if (!env.DB) return json({ message: 'Account database is not configured yet.' }, 503);
  if (!checkSameOrigin(request)) return json({ message: 'Request origin rejected.' }, 403);

  let body;
  try { body = await readJson(request); }
  catch (error) {
    const message = error.message === 'PAYLOAD_TOO_LARGE' ? 'Request is too large.' : 'A JSON request body is required.';
    return json({ message }, error.message === 'PAYLOAD_TOO_LARGE' ? 413 : 415);
  }

  const username = typeof body.username === 'string' ? body.username.trim() : '';
  const email = normalizeEmail(body.email);
  const password = typeof body.password === 'string' ? body.password : '';

  if (!validUsername(username)) return json({ message: 'Username must be 3–24 characters and use only letters, numbers, or underscores.' }, 400);
  if (!validEmail(email)) return json({ message: 'Enter a valid email address.' }, 400);
  if (password.length < 12 || password.length > 128) return json({ message: 'Password must contain 12–128 characters.' }, 400);

  const existing = await env.DB.prepare('SELECT id FROM users WHERE email = ? COLLATE NOCASE OR username = ? COLLATE NOCASE LIMIT 1')
    .bind(email, username).first();
  if (existing) return json({ message: 'That email or username is already registered.' }, 409);

  const { salt, hash } = await hashPassword(password);
  const userId = crypto.randomUUID();
  const now = Math.floor(Date.now() / 1000);

  try {
    await env.DB.prepare('INSERT INTO users (id, username, email, password_hash, password_salt, created_at) VALUES (?, ?, ?, ?, ?, ?)')
      .bind(userId, username, email, hash, salt, now).run();
  } catch (error) {
    return json({ message: 'That email or username is already registered.' }, 409);
  }

  const token = await createSession(env.DB, userId);
  return json({ message: 'Account created successfully.', user: { id: userId, username, email, createdAt: now } }, 201, {
    'Set-Cookie': setSessionCookie(token),
  });
}
