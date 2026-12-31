import type { IncomingMessage, ServerResponse } from 'node:http';
import {
  DISCORD_SCOPE,
  STATE_COOKIE_NAME,
  createOAuthState,
  getRedirectUri,
  serializeCookie,
} from '../../server/discordOAuth.ts';

export default function handler(_req: IncomingMessage, res: ServerResponse) {
  const clientId = (process.env['DISCORD_CLIENT_ID'] || '').trim();
  const clientSecret = (process.env['DISCORD_CLIENT_SECRET'] || '').trim();
  if (!clientId || !clientSecret) {
    res.statusCode = 500;
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.end(JSON.stringify({ error: 'Falta configurar DISCORD_CLIENT_ID y DISCORD_CLIENT_SECRET en Vercel.' }));
    return;
  }

  const { state, nonce } = createOAuthState();
  res.setHeader(
    'Set-Cookie',
    serializeCookie(STATE_COOKIE_NAME, nonce, {
      httpOnly: true,
      secure: true,
      sameSite: 'None',
      path: '/auth/callback',
      maxAge: 600,
    }),
  );

  const params = new URLSearchParams({
    client_id: clientId,
    redirect_uri: getRedirectUri('/auth/callback'),
    response_type: 'code',
    scope: DISCORD_SCOPE,
    state,
  });

  res.statusCode = 200;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.end(JSON.stringify({ url: `https://discord.com/oauth2/authorize?${params.toString()}` }));
}
