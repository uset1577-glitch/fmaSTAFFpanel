import path from 'node:path';
import express from 'express';
import cookieParser from 'cookie-parser';
import { createServer as createViteServer } from 'vite';
import {
  DISCORD_SCOPE,
  DISCORD_TOKEN_URL,
  SESSION_COOKIE_NAME,
  STATE_COOKIE_NAME,
  buildFirebaseBridgeCreds,
  consumeOAuthState,
  createOAuthState,
  getOwnerDiscordIds,
  getRedirectUri,
  isAllowedRequestOrigin,
  renderOAuthCallbackHtml,
  signSessionCookie,
  verifyDiscordUserAndRole,
  verifySessionCookie,
} from './server/discordOAuth.ts';

const app = express();
app.set('trust proxy', 1);
app.use(express.json());
app.use(cookieParser());

const BASE_COOKIE_OPTIONS = {
  httpOnly: true,
  secure: true,
  sameSite: 'none' as const,
  path: '/',
};

const STATE_COOKIE_BASE = {
  httpOnly: true,
  secure: true,
  sameSite: 'none' as const,
  path: '/auth/callback',
};

app.get('/api/auth/url', (_req, res) => {
  const clientId = (process.env['DISCORD_CLIENT_ID'] || '').trim();
  const clientSecret = (process.env['DISCORD_CLIENT_SECRET'] || '').trim();
  if (!clientId || !clientSecret) {
    res.status(500).json({
      error: 'Falta configurar DISCORD_CLIENT_ID y DISCORD_CLIENT_SECRET en Settings > Secrets.',
    });
    return;
  }

  const { state, nonce } = createOAuthState();
  res.cookie(STATE_COOKIE_NAME, nonce, {
    ...STATE_COOKIE_BASE,
    maxAge: 10 * 60 * 1000,
  });

  const params = new URLSearchParams({
    client_id: clientId,
    redirect_uri: getRedirectUri('/auth/callback'),
    response_type: 'code',
    scope: DISCORD_SCOPE,
    state,
  });

  res.json({ url: `https://discord.com/oauth2/authorize?${params.toString()}` });
});

app.get(['/auth/callback', '/auth/callback/'], async (req, res) => {
  const error = typeof req.query['error'] === 'string' ? req.query['error'] : undefined;
  const code = typeof req.query['code'] === 'string' ? req.query['code'] : undefined;
  const state = typeof req.query['state'] === 'string' ? req.query['state'] : undefined;
  const cookies = req.cookies as Record<string, string | undefined> | undefined;
  const stateNonce = cookies ? cookies[STATE_COOKIE_NAME] : undefined;

  res.clearCookie(STATE_COOKIE_NAME, STATE_COOKIE_BASE);

  if (error || !code || !consumeOAuthState(state, stateNonce)) {
    res.status(400).type('html').send(
      renderOAuthCallbackHtml(false, error === 'access_denied' ? 'Inicio con Discord cancelado.' : 'Estado de autenticación inválido o expirado.'),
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

    res.cookie(SESSION_COOKIE_NAME, sessionToken, {
      ...BASE_COOKIE_OPTIONS,
      maxAge: 30 * 24 * 60 * 60 * 1000,
    });
    res.type('html').send(renderOAuthCallbackHtml(true));
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Error al validar tu perfil de Discord.';
    console.error('Discord OAuth callback error:', msg);
    res.status(400).type('html').send(renderOAuthCallbackHtml(false, msg));
  }
});

app.get('/api/auth/status', (req, res) => {
  const cookies = req.cookies as Record<string, string | undefined> | undefined;
  const sessionCookie = cookies ? cookies[SESSION_COOKIE_NAME] : undefined;
  const user = verifySessionCookie(sessionCookie);
  if (!user) {
    res.json({ connected: false, user: null });
    return;
  }
  res.json({
    connected: true,
    user,
    ownerDiscordIds: user.role === 'owner' ? getOwnerDiscordIds() : [],
    fbBridge: buildFirebaseBridgeCreds(user.discordId),
  });
});

app.post('/api/auth/logout', (req, res) => {
  if (!isAllowedRequestOrigin(req.headers.origin)) {
    res.status(403).json({ error: 'Forbidden origin' });
    return;
  }
  res.clearCookie(SESSION_COOKIE_NAME, BASE_COOKIE_OPTIONS);
  res.json({ ok: true });
});

async function startServer() {
  const port = Number(process.env['PORT'] || 3000);
  if (process.env['NODE_ENV'] !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve('dist');
    app.use(express.static(distPath));
    app.get(/.*/, (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }
  app.listen(port, '0.0.0.0', () => {
    console.log(`Server listening on http://0.0.0.0:${port}`);
  });
}

startServer();
