import { checkSameOrigin, clearSessionCookie, deleteSession, json } from '../../_lib/auth.js';

export async function onRequestPost({ request, env }) {
  if (!checkSameOrigin(request)) return json({ message: 'Request origin rejected.' }, 403);
  if (env.DB) await deleteSession(request, env);
  return json({ message: 'Signed out.' }, 200, { 'Set-Cookie': clearSessionCookie() });
}
