import { getSessionUser, json } from '../../_lib/auth.js';

export async function onRequestGet({ request, env }) {
  if (!env.DB) return json({ message: 'Account database is not configured yet.' }, 503);
  const user = await getSessionUser(request, env);
  if (!user) return json({ authenticated: false }, 200);
  return json({ authenticated: true, user });
}
