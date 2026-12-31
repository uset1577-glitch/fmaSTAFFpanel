import type { IncomingMessage, ServerResponse } from 'node:http';
import {
  DISCORD_TOKEN_URL,
  SESSION_COOKIE_NAME,
  STATE_COOKIE_NAME,
  consumeOAuthState,
  getRedirectUri,
  parseCookieHeader,
  renderOAuthCallbackHtml,
  serializeCookie,
  signSessionCookie,
  verifyDiscordUserAndRole,
} from '../../server/discordOAuth.ts';

export default async function handler(req: IncomingMessage, res: ServerResponse) {
  const urlObj = new URL(req.url || '/', 'https://localhost');
  const error = urlObj.searchParams.get('error') || undefined;
  const code = urlObj.searchParams.get('code') || undefined;
  const state = urlObj.searchParams.get('state') || undefined;
  const cookies = parseCookieHeader(req.headers.cookie);
  const stateNonce = cookies[STATE_COOKIE_NAME];

  const clearStateCookie = serializeCookie(STATE_COOKIE_NAME, '', {
    httpOnly: true,
    secure: true,
    sameSite: 'None',
    path: '/auth/callback',
    maxAge: 0,
  });

  if (error || !code || !consumeOAuthState(state, stateNonce)) {
    res.statusCode = 400;
    res.setHeader('Set-Cookie', clearStateCookie);
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.end(
      renderOAuthCallbackHtml(
        false,
        error === 'access_denied' ? 'Inicio con Discord cancelado.' : 'Estado de autenticación inválido o expirado.',
      ),
    );
    return;
  }

  try {
    const tokenResp = await fetch(DISCORD_TOKEN_URL, {
      method: 'POST',
      headers: {
        Accept: 'application/json',
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: (process.env['DISCORD_CLIENT_ID'] || '').trim(),
        client_secret: (process.env['DISCORD_CLIENT_SECRET'] || '').trim(),
        code,
        redirect_uri: getRedirectUri('/auth/callback'),
      }),
    });

    const tokenData = (await tokenResp.json()) as { access_token?: string; error?: string; error_description?: string };
    if (!tokenResp.ok || !tokenData.access_token) {
      throw new Error(tokenData.error_description || tokenData.error || 'No se pudo validar el código de Discord.');
    }

    const verifiedUser = await verifyDiscordUserAndRole(tokenData.access_token);
    const sessionToken = signSessionCookie(verifiedUser);

    res.statusCode = 200;
    res.setHeader('Set-Cookie', [
      clearStateCookie,
      serializeCookie(SESSION_COOKIE_NAME, sessionToken, {
        httpOnly: true,
        secure: true,
        sameSite: 'None',
        path: '/',
        maxAge: 30 * 24 * 60 * 60,
      }),
    ]);
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.end(renderOAuthCallbackHtml(true));
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Error al validar tu perfil de Discord.';
    res.statusCode = 400;
    res.setHeader('Set-Cookie', clearStateCookie);
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.end(renderOAuthCallbackHtml(false, msg));
  }
}
