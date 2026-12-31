import type { IncomingMessage, ServerResponse } from 'node:http';
import {
  SESSION_COOKIE_NAME,
  buildFirebaseBridgeCreds,
  getOwnerDiscordIds,
  parseCookieHeader,
  verifySessionCookie,
} from '../../server/discordOAuth.ts';

export default function handler(req: IncomingMessage, res: ServerResponse) {
  const cookies = parseCookieHeader(req.headers.cookie);
  const user = verifySessionCookie(cookies[SESSION_COOKIE_NAME]);
  res.statusCode = 200;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  if (!user) {
    res.end(JSON.stringify({ connected: false, user: null }));
    return;
  }
  res.end(
    JSON.stringify({
      connected: true,
      user,
      ownerDiscordIds: user.role === 'owner' ? getOwnerDiscordIds() : [],
      fbBridge: buildFirebaseBridgeCreds(user.discordId),
    }),
  );
}
