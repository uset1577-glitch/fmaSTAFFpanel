import crypto from 'node:crypto';

const STATE_TTL_MS = 10 * 60 * 1000; // 10 minutes
const MAX_PENDING_STATES = 1000;
const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000; // 30 days

export const STATE_COOKIE_NAME = 'oauth_state_nonce';
export const SESSION_COOKIE_NAME = 'oauth_session';

export const DISCORD_AUTHORIZE_URL = 'https://discord.com/oauth2/authorize';
export const DISCORD_TOKEN_URL = 'https://discord.com/api/oauth2/token';
export const DISCORD_API_BASE = 'https://discord.com/api/v10';
export const DISCORD_SCOPE = 'identify guilds guilds.members.read';

export interface DiscordVerifiedUser {
  discordId: string;
  username: string;
  globalName: string;
  alias: string;
  avatarUrl: string;
  role: 'owner' | 'staff';
  roles: string[];
  guildVerified: boolean;
}

interface PendingStateEntry {
  nonceHash: string;
  expiresAt: number;
}

interface SignedSessionPayload {
  user: DiscordVerifiedUser;
  exp: number;
}

const globalStore = globalThis as typeof globalThis & {
  __fmaDiscordPendingStates?: Map<string, PendingStateEntry>;
};

const pendingStates = (globalStore.__fmaDiscordPendingStates ??= new Map<string, PendingStateEntry>());

function getSigningSecret(): string {
  const explicit = (process.env['DISCORD_SESSION_SECRET'] || '').trim();
  if (explicit) return explicit;
  const clientSecret = (process.env['DISCORD_CLIENT_SECRET'] || '').trim();
  if (clientSecret) {
    return crypto.createHash('sha256').update(`fma-session:${clientSecret}`).digest('hex');
  }
  return 'fma-dev-fallback-secret';
}

function sha256Hex(value: string): string {
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex');
}

function hmacSign(data: string): string {
  return crypto.createHmac('sha256', getSigningSecret()).update(data, 'utf8').digest('base64url');
}

function timingSafeEqualUtf8(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  return bufA.length === bufB.length && crypto.timingSafeEqual(bufA, bufB);
}

export function getAppUrl(): string {
  const envUrl = (process.env['APP_URL'] || '').trim();
  if (envUrl) return envUrl.replace(/\/+$/, '');
  const vercelProd = (process.env['VERCEL_PROJECT_PRODUCTION_URL'] || '').trim();
  if (vercelProd) {
    return (vercelProd.startsWith('http') ? vercelProd : `https://${vercelProd}`).replace(/\/+$/, '');
  }
  const vercelUrl = (process.env['VERCEL_URL'] || '').trim();
  if (vercelUrl) {
    return (vercelUrl.startsWith('http') ? vercelUrl : `https://${vercelUrl}`).replace(/\/+$/, '');
  }
  return 'http://localhost:3000';
}

export function getExpectedOrigin(): string {
  return new URL(getAppUrl()).origin;
}

export function isAllowedRequestOrigin(originHeader: string | undefined): boolean {
  if (!originHeader) return false;
  const expected = getExpectedOrigin();
  if (originHeader === expected) return true;
  const vercelUrl = (process.env['VERCEL_URL'] || '').trim();
  if (vercelUrl && originHeader === `https://${vercelUrl}`) return true;
  const vercelProd = (process.env['VERCEL_PROJECT_PRODUCTION_URL'] || '').trim();
  if (vercelProd && originHeader === `https://${vercelProd}`) return true;
  return false;
}

export function getRedirectUri(callbackPath = '/auth/callback'): string {
  return `${getAppUrl()}${callbackPath}`;
}

export function createOAuthState(): { state: string; nonce: string } {
  const now = Date.now();
  for (const [key, entry] of pendingStates.entries()) {
    if (entry.expiresAt <= now) pendingStates.delete(key);
  }
  while (pendingStates.size >= MAX_PENDING_STATES) {
    const oldestKey = pendingStates.keys().next().value;
    if (!oldestKey) break;
    pendingStates.delete(oldestKey);
  }

  const nonce = crypto.randomBytes(32).toString('hex');
  const nonceHash = sha256Hex(nonce);
  const exp = now + STATE_TTL_MS;
  const randId = crypto.randomBytes(16).toString('hex');
  const payloadB64 = Buffer.from(JSON.stringify({ id: randId, n: nonceHash, exp }), 'utf8').toString('base64url');
  const sig = hmacSign(payloadB64);
  const state = `${payloadB64}.${sig}`;

  pendingStates.set(state, { nonceHash, expiresAt: exp });
  return { state, nonce };
}

export function consumeOAuthState(
  incomingState: string | undefined,
  cookieNonce: string | undefined,
): boolean {
  if (!incomingState || !cookieNonce) return false;
  const actualHash = sha256Hex(cookieNonce);

  const memEntry = pendingStates.get(incomingState);
  if (memEntry) {
    pendingStates.delete(incomingState);
    if (memEntry.expiresAt <= Date.now()) return false;
    return timingSafeEqualUtf8(memEntry.nonceHash, actualHash);
  }

  // Stateless HMAC verification fallback for multi-instance serverless environments (e.g., Vercel)
  const dotIdx = incomingState.indexOf('.');
  if (dotIdx <= 0) return false;
  const payloadB64 = incomingState.slice(0, dotIdx);
  const sig = incomingState.slice(dotIdx + 1);
  if (!sig) return false;
  const expectedSig = hmacSign(payloadB64);
  if (!timingSafeEqualUtf8(expectedSig, sig)) return false;

  try {
    const parsed = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8')) as {
      n?: string;
      exp?: number;
    };
    if (!parsed || typeof parsed.n !== 'string' || typeof parsed.exp !== 'number') return false;
    if (parsed.exp <= Date.now()) return false;
    return timingSafeEqualUtf8(parsed.n, actualHash);
  } catch {
    return false;
  }
}

export function signSessionCookie(user: DiscordVerifiedUser): string {
  const payload: SignedSessionPayload = {
    user,
    exp: Date.now() + SESSION_TTL_MS,
  };
  const body = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = hmacSign(body);
  return `${body}.${sig}`;
}

export function verifySessionCookie(token: string | undefined): DiscordVerifiedUser | null {
  if (!token) return null;
  const dotIdx = token.indexOf('.');
  if (dotIdx <= 0) return null;
  const body = token.slice(0, dotIdx);
  const sig = token.slice(dotIdx + 1);
  if (!sig) return null;
  if (!timingSafeEqualUtf8(hmacSign(body), sig)) return null;

  try {
    const parsed = JSON.parse(Buffer.from(body, 'base64url').toString('utf8')) as SignedSessionPayload;
    if (!parsed || !parsed.user || typeof parsed.exp !== 'number') return null;
    if (parsed.exp <= Date.now()) return null;
    return parsed.user;
  } catch {
    return null;
  }
}

export function buildFirebaseBridgeCreds(discordId: string): { email: string; password: string } {
  const cleanId = discordId.replace(/[^0-9a-zA-Z]/g, '');
  const pass = crypto
    .createHmac('sha256', getSigningSecret())
    .update(`fma_fb_bridge_v1:${cleanId}`, 'utf8')
    .digest('hex')
    .slice(0, 28);
  return {
    email: `dc_${cleanId}@fma.local`,
    password: `${pass}Aa1!`,
  };
}

function parseIdList(raw: string | undefined): string[] {
  return String(raw || '')
    .split(/[\s,;]+/)
    .map((x) => x.trim())
    .filter((x) => {
      const lower = x.toLowerCase();
      return x.length > 0 && lower !== 'none' && lower !== 'null' && lower !== 'ninguno' && x !== '-';
    });
}

export function getOwnerDiscordIds(): string[] {
  return parseIdList(process.env['DISCORD_OWNER_USER_ID']);
}

function buildDiscordAvatar(userId: string, avatarHash: string | null | undefined): string {
  if (avatarHash) {
    const ext = avatarHash.startsWith('a_') ? 'gif' : 'png';
    return `https://cdn.discordapp.com/avatars/${userId}/${avatarHash}.${ext}?size=128`;
  }
  return '/fma-logo.png';
}

function sanitizeAlias(raw: string): string {
  const clean = raw.replace(/\s+/g, ' ').trim().slice(0, 24).toUpperCase();
  return clean.length >= 2 ? clean : 'STAFF';
}

export async function verifyDiscordUserAndRole(accessToken: string): Promise<DiscordVerifiedUser> {
  const userResp = await fetch(`${DISCORD_API_BASE}/users/@me`, {
    headers: { Authorization: `Bearer ${accessToken}` },
  });
  if (!userResp.ok) {
    throw new Error('No se pudo leer tu perfil de Discord.');
  }
  const userData = (await userResp.json()) as {
    id: string;
    username: string;
    global_name?: string | null;
    avatar?: string | null;
  };
  if (!userData || !userData.id) {
    throw new Error('Perfil de Discord inválido.');
  }

  const guildId = (process.env['DISCORD_GUILD_ID'] || '').trim();
  const staffRoleIds = parseIdList(process.env['DISCORD_STAFF_ROLE_ID']);
  const ownerRoleIds = parseIdList(process.env['DISCORD_OWNER_ROLE_ID']);
  const ownerUserIds = parseIdList(process.env['DISCORD_OWNER_USER_ID']);

  let memberRoles: string[] = [];
  let serverNick = '';
  let guildVerified = false;

  if (guildId) {
    const memberResp = await fetch(`${DISCORD_API_BASE}/users/@me/guilds/${encodeURIComponent(guildId)}/member`, {
      headers: { Authorization: `Bearer ${accessToken}` },
    });
    if (memberResp.status === 404 || memberResp.status === 403) {
      throw new Error('Tu cuenta de Discord no pertenece al servidor autorizado.');
    }
    if (!memberResp.ok) {
      throw new Error('No se pudieron verificar tus roles desde tu perfil de Discord.');
    }
    const memberData = (await memberResp.json()) as {
      nick?: string | null;
      roles?: string[];
    };
    memberRoles = Array.isArray(memberData.roles) ? memberData.roles : [];
    serverNick = typeof memberData.nick === 'string' ? memberData.nick : '';
    guildVerified = true;
  }

  const isOwnerUser = ownerUserIds.includes(userData.id);
  const allowedRoleIds = Array.from(new Set([...staffRoleIds, ...ownerRoleIds]));
  const hasAllowedRole = allowedRoleIds.some((rid) => memberRoles.includes(rid));

  if (allowedRoleIds.length > 0 && !isOwnerUser && !hasAllowedRole) {
    throw new Error('Tu perfil de Discord no tiene el rol de Staff o Admin autorizado en el servidor.');
  }

  const rawDisplay = serverNick || userData.global_name || userData.username || `STAFF_${userData.id.slice(-4)}`;
  // Solo los IDs exactos de DISCORD_OWNER_USER_ID reciben acceso Admin/Owner en la página; los roles de Discord solo dan acceso Staff
  const role: 'owner' | 'staff' = isOwnerUser ? 'owner' : 'staff';

  return {
    discordId: userData.id,
    username: userData.username,
    globalName: userData.global_name || userData.username,
    alias: sanitizeAlias(rawDisplay),
    avatarUrl: buildDiscordAvatar(userData.id, userData.avatar),
    role,
    roles: memberRoles,
    guildVerified,
  };
}

export function renderOAuthCallbackHtml(success: boolean, errorMessage?: string): string {
  const payload = success
    ? { type: 'OAUTH_AUTH_SUCCESS' }
    : { type: 'OAUTH_AUTH_ERROR', error: errorMessage || 'No se pudo iniciar sesión con Discord.' };
  const safeJson = JSON.stringify(payload).replace(/</g, '\\u003c');
  const titleText = success ? 'Discord verificado' : 'Acceso denegado';
  const statusText = success
    ? 'Sesión de Discord verificada. Esta ventana se cerrará automáticamente.'
    : (errorMessage || 'No se pudo completar el inicio de sesión con Discord.');

  return `<!doctype html>
<html lang="es">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>${titleText}</title>
    <style>
      body {
        margin: 0;
        min-height: 100vh;
        display: grid;
        place-items: center;
        background: #080610;
        color: #f5f3ff;
        font-family: system-ui, -apple-system, sans-serif;
        text-align: center;
        padding: 24px;
      }
      .card {
        max-width: 380px;
        padding: 24px;
        border-radius: 14px;
        background: #120d22;
        border: 1px solid rgba(168, 85, 247, 0.35);
      }
      h1 { margin: 0 0 8px; font-size: 18px; }
      p { margin: 0; font-size: 14px; color: #c9c3dc; line-height: 1.5; }
    </style>
  </head>
  <body>
    <div class="card">
      <h1>${titleText}</h1>
      <p>${statusText.replace(/</g, '&lt;').replace(/>/g, '&gt;')}</p>
    </div>
    <script>
      (function () {
        var msg = ${safeJson};
        if (window.opener) {
          window.opener.postMessage(msg, window.location.origin);
          window.close();
        } else {
          window.location.href = '/';
        }
      })();
    </script>
  </body>
</html>`;
}

export function buildDiscordAuthUrlResult(): { url?: string; error?: string; status: number } {
  const clientId = (process.env['DISCORD_CLIENT_ID'] || '').trim();
  if (!clientId) {
    return {
      status: 500,
      error: 'Falta configurar DISCORD_CLIENT_ID y DISCORD_CLIENT_SECRET en Secrets/Variables.',
    };
  }
  const { state, nonce } = createOAuthState();
  const params = new URLSearchParams({
    client_id: clientId,
    redirect_uri: getRedirectUri('/auth/callback'),
    response_type: 'code',
    scope: DISCORD_SCOPE,
    state,
    prompt: 'consent',
  });
  return {
    status: 200,
    url: `${DISCORD_AUTHORIZE_URL}?${params.toString()}`,
    // nonce returned via helper wrapper below
    ...( { nonce } as object ),
  };
}

export function parseCookieHeader(header: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!header) return out;
  const parts = header.split(';');
  for (const part of parts) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    try {
      out[key] = decodeURIComponent(val);
    } catch {
      out[key] = val;
    }
  }
  return out;
}

export function serializeCookie(
  name: string,
  value: string,
  opts: {
    httpOnly?: boolean;
    secure?: boolean;
    sameSite?: 'None' | 'Lax' | 'Strict';
    path?: string;
    maxAge?: number;
  },
): string {
  const parts = [`${name}=${encodeURIComponent(value)}`];
  if (opts.path) parts.push(`Path=${opts.path}`);
  if (typeof opts.maxAge === 'number') parts.push(`Max-Age=${Math.max(0, Math.floor(opts.maxAge))}`);
  if (opts.httpOnly) parts.push('HttpOnly');
  if (opts.secure) parts.push('Secure');
  if (opts.sameSite) parts.push(`SameSite=${opts.sameSite}`);
  return parts.join('; ');
}
