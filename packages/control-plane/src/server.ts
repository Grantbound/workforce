import { createHash, timingSafeEqual } from 'node:crypto';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { existsSync, readFileSync, realpathSync, statSync } from 'node:fs';
import { extname, join, resolve, sep } from 'node:path';
import { gzipSync } from 'node:zlib';
import { detectLocalProviders, type ModelProviderKind } from '@grantbound/workforce-model-router';
import {
  buildClearSessionCookie,
  buildSessionCookie,
  generateSessionToken,
  hashPassword,
  hashSessionToken,
  parseCookies,
  SESSION_COOKIE_NAME,
  SESSION_TTL_SECONDS,
  verifyPassword,
  verifyPasswordDummy,
} from './auth.js';
import { executeTypedBotHandoff } from './handoff.js';
import { handleMcpJsonRpc, type JsonRpcRequest } from './mcp.js';
import type { WorkforceEngine } from './runtime.js';
import { exportAuditCsv, toCefLine, toOcsfEvent } from './siem.js';
import {
  WORKFORCE_ROLE_DEFINITIONS,
  type AuditEvent,
  type ChannelPermissions,
  type InitiatorKind,
  type PendingApproval,
  type WorkforceUser,
} from './types.js';

export interface WorkforceServerOptions {
  engine: WorkforceEngine;
  host?: string;
  port?: number;
  staticDir?: string;
  allowedOrigins?: string[];
}

const MIME_TYPES: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.webmanifest': 'application/manifest+json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.webp': 'image/webp',
  '.ico': 'image/x-icon',
};

const COMPRESSIBLE_EXTS = new Set(['.html', '.js', '.css', '.json', '.webmanifest', '.svg']);

const MAX_BODY_BYTES = 1024 * 1024; // 1 MiB
const MAX_PUSH_SUBSCRIPTIONS = 500;
const LOGIN_RATE_WINDOW_MS = 15 * 60 * 1000;
const LOGIN_MAX_FAILURES = 15;
const MAX_RATE_BUCKETS = 5000;
const MIN_PASSWORD_LENGTH = 8;

class PayloadTooLargeError extends Error {
  constructor() {
    super('PAYLOAD_TOO_LARGE: Request body exceeds 1 MiB limit.');
  }
}

interface CachedStaticAsset {
  raw: Buffer;
  gz?: Buffer;
  etag: string;
  mime: string;
  mtimeMs: number;
}

export function createWorkforceServer(options: WorkforceServerOptions): Server {
  const { engine } = options;
  const staticRoot = options.staticDir && existsSync(options.staticDir) ? realpathSync(resolve(options.staticDir)) : undefined;
  const staticCache = new Map<string, CachedStaticAsset>();

  const loadStaticAsset = (realPath: string): CachedStaticAsset => {
    const st = statSync(realPath);
    const cached = staticCache.get(realPath);
    if (cached && cached.mtimeMs === st.mtimeMs) return cached;
    const raw = readFileSync(realPath);
    const ext = extname(realPath);
    const mime = MIME_TYPES[ext] ?? 'application/octet-stream';
    const etag = `"${createHash('sha1').update(raw).digest('hex').slice(0, 16)}"`;
    const gz = COMPRESSIBLE_EXTS.has(ext) && raw.length >= 1024 ? gzipSync(raw, { level: 6 }) : undefined;
    const entry: CachedStaticAsset = { raw, gz, etag, mime, mtimeMs: st.mtimeMs };
    if (staticCache.size > 200) staticCache.clear();
    staticCache.set(realPath, entry);
    return entry;
  };
  const pushSubscriptions = new Map<string, Record<string, unknown>>();
  const loginFailures = new Map<string, { count: number; resetAt: number }>();

  const configuredOrigins = new Set<string>(
    [
      ...(options.allowedOrigins ?? []),
      ...(process.env.GRANTBOUND_ALLOWED_ORIGINS ?? '')
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean),
    ].map((o) => o.toLowerCase().replace(/\/$/, '')),
  );
  if (process.env.NODE_ENV !== 'production') {
    configuredOrigins.add('http://localhost:5173');
    configuredOrigins.add('http://127.0.0.1:5173');
  }

  function isOriginAllowed(originHeader: string, req: IncomingMessage, isHttps: boolean): boolean {
    const normalized = originHeader.trim().toLowerCase().replace(/\/$/, '');
    if (!normalized) return false;
    if (configuredOrigins.has(normalized)) return true;
    const hostHeader = req.headers.host?.toLowerCase().trim();
    if (hostHeader) {
      const expectedProto = isHttps ? 'https' : 'http';
      if (normalized === `${expectedProto}://${hostHeader}`) return true;
      // Also allow loopback alias between localhost and 127.0.0.1 on the same port
      const portMatch = hostHeader.match(/:(\d+)$/);
      const portSuffix = portMatch ? `:${portMatch[1]}` : '';
      if (hostHeader.startsWith('127.0.0.1') && normalized === `${expectedProto}://localhost${portSuffix}`) return true;
      if (hostHeader.startsWith('localhost') && normalized === `${expectedProto}://127.0.0.1${portSuffix}`) return true;
    }
    return false;
  }

  function checkRateLimit(key: string, now = Date.now()): boolean {
    const bucket = loginFailures.get(key);
    if (!bucket) return true;
    if (bucket.resetAt <= now) {
      loginFailures.delete(key);
      return true;
    }
    return bucket.count < LOGIN_MAX_FAILURES;
  }

  function recordLoginFailure(key: string, now = Date.now()): void {
    const existing = loginFailures.get(key);
    if (!existing || existing.resetAt <= now) {
      if (loginFailures.size >= MAX_RATE_BUCKETS) {
        const oldest = loginFailures.keys().next().value;
        if (oldest !== undefined) loginFailures.delete(oldest);
      }
      loginFailures.set(key, { count: 1, resetAt: now + LOGIN_RATE_WINDOW_MS });
    } else {
      existing.count += 1;
    }
  }

  function clearLoginFailures(key: string): void {
    loginFailures.delete(key);
  }

  function setSecurityHeaders(res: ServerResponse, isHttps: boolean): void {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; font-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
    );
    if (isHttps) {
      res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    }
  }

  async function requireAdmin(
    res: ServerResponse,
    actor: WorkforceUser,
    resourceId: string,
  ): Promise<boolean> {
    const authz = await engine.kernel.authorizeControlPlaneAction({ actor, resourceId });
    if (!authz.allowed) {
      sendJson(res, 403, {
        error: 'forbidden',
        detail: `Admin authorization required for "${resourceId}" (${authz.reasonCode}).`,
      });
      return false;
    }
    return true;
  }

  function resolveSessionFromRequest(req: IncomingMessage): {
    user?: WorkforceUser;
    tokenHash?: string;
    viaCookie: boolean;
  } {
    // 1. Check HttpOnly session cookie
    const cookies = parseCookies(req.headers.cookie);
    const cookieTok = cookies[SESSION_COOKIE_NAME];
    if (cookieTok) {
      const tokenHash = hashSessionToken(cookieTok);
      const sess = engine.store.getSessionByTokenHash(tokenHash);
      if (sess && sess.orgId === engine.orgId) {
        if (Date.parse(sess.expiresAt) <= Date.now()) {
          engine.store.deleteSessionByTokenHash(sess.tokenHash);
        } else {
          const u = engine.store.getUser(sess.userId, engine.orgId);
          if (u && u.active) {
            return { user: u, tokenHash, viaCookie: true };
          }
          engine.store.deleteSessionByTokenHash(sess.tokenHash);
        }
      }
    }

    // 2. Check Authorization: Bearer <sessionToken or configured API token>
    const bearer = extractBearer(req);
    if (bearer) {
      const tokenHash = hashSessionToken(bearer);
      const sess = engine.store.getSessionByTokenHash(tokenHash);
      if (sess && sess.orgId === engine.orgId) {
        if (Date.parse(sess.expiresAt) <= Date.now()) {
          engine.store.deleteSessionByTokenHash(sess.tokenHash);
        } else {
          const u = engine.store.getUser(sess.userId, engine.orgId);
          if (u && u.active) {
            return { user: u, tokenHash, viaCookie: false };
          }
          engine.store.deleteSessionByTokenHash(sess.tokenHash);
        }
      }
      const envApiToken = process.env.GRANTBOUND_API_TOKEN;
      if (envApiToken && bearer.length === envApiToken.length) {
        const match = timingSafeEqual(Buffer.from(bearer, 'utf8'), Buffer.from(envApiToken, 'utf8'));
        if (match) {
          const adminUser = engine.store.listUsers(engine.orgId).find((u) => u.active && u.roles.includes('admin'));
          if (adminUser) {
            return { user: adminUser, viaCookie: false };
          }
        }
      }
    }

    return { viaCookie: false };
  }

  return createServer(async (req, res) => {
    try {
      const isHttpsReq = req.headers['x-forwarded-proto'] === 'https';
      setSecurityHeaders(res, isHttpsReq);

      const url = new URL(req.url ?? '/', `${isHttpsReq ? 'https' : 'http'}://${req.headers.host ?? '127.0.0.1'}`);
      const pathname = url.pathname;
      const method = req.method ?? 'GET';
      const originHeader = typeof req.headers.origin === 'string' ? req.headers.origin : undefined;

      // Strict CORS allowlist (never blindly reflect arbitrary origins or '*')
      if (originHeader) {
        res.setHeader('Vary', 'Origin');
        if (isOriginAllowed(originHeader, req, isHttpsReq)) {
          res.setHeader('Access-Control-Allow-Origin', originHeader);
          res.setHeader('Access-Control-Allow-Credentials', 'true');
          res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PATCH, DELETE, OPTIONS');
          res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, Idempotency-Key');
        } else if (method === 'OPTIONS') {
          return sendJson(res, 403, { error: 'cors_origin_denied', detail: 'Origin is not allowed.' });
        }
      }

      if (method === 'OPTIONS') {
        res.writeHead(204);
        res.end();
        return;
      }

      // --- PUBLIC / EXTERNALLY-AUTHENTICATED ROUTES ---

      // 1. Minimal non-sensitive health check
      if ((pathname === '/api/v1/health' || pathname === '/healthz') && method === 'GET') {
        return sendJson(res, 200, { ok: true, status: 'healthy' });
      }

      // 2. SCIM 2.0 Directory Provisioning & Instant Offboarding (strictly bearer-authenticated, fail-closed)
      if (pathname === '/scim/v2/Users' && method === 'POST') {
        const bearer = extractBearer(req);
        const body = await readJson(req);
        const scimUser = engine.identity.provisionScimUser(bearer, {
          id: String(body.id ?? `usr_${Date.now()}`),
          externalId: body.externalId ? String(body.externalId) : undefined,
          userName: String(body.userName),
          displayName: String(body.displayName ?? body.userName),
          active: body.active !== false,
          groups: Array.isArray(body.groups) ? (body.groups as string[]) : ['all-employees'],
        });
        engine.createUser({
          id: scimUser.id,
          email: scimUser.userName,
          displayName: scimUser.displayName,
          groups: scimUser.groups,
        });
        return sendJson(res, 201, scimUser);
      }

      const scimUserMatch = pathname.match(/^\/scim\/v2\/Users\/([^/]+)$/);
      if (scimUserMatch && (method === 'DELETE' || method === 'PATCH')) {
        const bearer = extractBearer(req);
        const result = await engine.deactivateUserScim(bearer, decodeURIComponent(scimUserMatch[1]!));
        return sendJson(res, 200, result);
      }

      const orgPrefix = `/api/v1/orgs/${engine.orgId}`;

      // 3. Signed Slack & Microsoft Teams Bridge Webhooks (strictly signature-authenticated, fail-closed)
      const slackEventsMatch = pathname.match(new RegExp(`^${orgPrefix}/bridges/slack/([^/]+)/events$`));
      if (slackEventsMatch && method === 'POST') {
        const rawBody = await readRawBody(req);
        const result = await engine.bridges.handleSlackEventsWebhook(
          decodeURIComponent(slackEventsMatch[1]!),
          rawBody,
          req.headers,
        );
        return sendJson(res, result.status, result.body);
      }

      const slackInteractMatch = pathname.match(new RegExp(`^${orgPrefix}/bridges/slack/([^/]+)/interactions$`));
      if (slackInteractMatch && method === 'POST') {
        const rawBody = await readRawBody(req);
        const result = await engine.bridges.handleSlackInteractionWebhook(
          decodeURIComponent(slackInteractMatch[1]!),
          rawBody,
          req.headers,
        );
        return sendJson(res, result.status, result.body);
      }

      const teamsMsgMatch = pathname.match(new RegExp(`^${orgPrefix}/bridges/teams/([^/]+)/messages$`));
      if (teamsMsgMatch && method === 'POST') {
        const rawBody = await readRawBody(req);
        const result = await engine.bridges.handleTeamsActivityWebhook(
          decodeURIComponent(teamsMsgMatch[1]!),
          rawBody,
          req.headers,
        );
        return sendJson(res, result.status, result.body);
      }

      // 4. Static Web UI & PWA Assets (GET/HEAD only, non-API/SCIM/MCP paths, cached with ETag + gzip)
      const isApiOrMcpRoute =
        pathname.startsWith('/api/') || pathname.startsWith('/scim/') || pathname === '/mcp';
      if (!isApiOrMcpRoute && staticRoot && (method === 'GET' || method === 'HEAD')) {
        const serveCachedFile = (realPath: string, rel: string) => {
          const asset = loadStaticAsset(realPath);
          const headers: Record<string, string> = {
            'Content-Type': asset.mime,
            ETag: asset.etag,
            Vary: 'Accept-Encoding',
          };
          if (rel === 'sw.js') {
            headers['Cache-Control'] = 'no-cache, no-store, must-revalidate';
            headers['Service-Worker-Allowed'] = '/';
          } else if (rel === 'manifest.webmanifest' || rel === 'index.html') {
            headers['Cache-Control'] = 'no-cache, no-store, must-revalidate';
          } else if (rel.startsWith('assets/')) {
            headers['Cache-Control'] = 'public, max-age=31536000, immutable';
          }
          if (req.headers['if-none-match'] === asset.etag) {
            res.writeHead(304, headers);
            res.end();
            return;
          }
          const acceptEncoding = String(req.headers['accept-encoding'] ?? '');
          if (asset.gz && /\bgzip\b/i.test(acceptEncoding)) {
            headers['Content-Encoding'] = 'gzip';
            res.writeHead(200, headers);
            res.end(method === 'HEAD' ? undefined : asset.gz);
            return;
          }
          res.writeHead(200, headers);
          res.end(method === 'HEAD' ? undefined : asset.raw);
        };

        const rel = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
        const candidate = resolve(staticRoot, rel);
        if (existsSync(candidate)) {
          const realCandidate = realpathSync(candidate);
          if (realCandidate.startsWith(staticRoot + sep) && statSync(realCandidate).isFile()) {
            serveCachedFile(realCandidate, rel);
            return;
          }
        }
        const indexHtml = join(staticRoot, 'index.html');
        if (existsSync(indexHtml)) {
          const realIndex = realpathSync(indexHtml);
          if (realIndex.startsWith(staticRoot + sep)) {
            serveCachedFile(realIndex, 'index.html');
            return;
          }
        }
      }

      // --- SESSION & CSRF HELPERS ---
      const issueSessionCookie = (userId: string): string => {
        const { token, tokenHash } = generateSessionToken();
        const now = new Date();
        const expiresAt = new Date(now.getTime() + SESSION_TTL_SECONDS * 1000).toISOString();
        engine.store.saveSession({
          tokenHash,
          orgId: engine.orgId,
          userId,
          expiresAt,
          createdAt: now.toISOString(),
        });
        return buildSessionCookie(token, SESSION_TTL_SECONDS, isHttpsReq);
      };

      const authCtx = resolveSessionFromRequest(req);
      const isStateChanging = method !== 'GET' && method !== 'HEAD' && method !== 'OPTIONS';

      // CSRF protection for cookie-authenticated state-changing requests
      if (isStateChanging && authCtx.viaCookie) {
        const secFetchSite = typeof req.headers['sec-fetch-site'] === 'string' ? req.headers['sec-fetch-site'].toLowerCase() : undefined;
        if (secFetchSite === 'cross-site') {
          return sendJson(res, 403, { error: 'csrf_cross_site_denied', detail: 'Cross-site request blocked.' });
        }
        if (originHeader && !isOriginAllowed(originHeader, req, isHttpsReq)) {
          return sendJson(res, 403, { error: 'csrf_origin_denied', detail: 'Cross-origin request blocked.' });
        }
      }

      const isScopeVisibleToUser = (scopeKey: string, uid: string, visibleChannelIds: Set<string>): boolean => {
        if (scopeKey === `user_${uid}`) return true;
        if (scopeKey.startsWith('channel_')) {
          return visibleChannelIds.has(scopeKey.slice('channel_'.length));
        }
        return false;
      };

      const canUserSeeAuditEvent = (
        u: WorkforceUser,
        ev: AuditEvent,
        visibleBotIds: Set<string>,
        visibleChannelIds: Set<string>,
      ): boolean => {
        if (u.roles.includes('admin')) return true;
        if (ev.actorId === u.id) return true;
        if (ev.channelId) return visibleChannelIds.has(ev.channelId);
        // Bot-level / automated event with no channel: allow only for accessible bots & non-personal triggers
        return Boolean(ev.botId && visibleBotIds.has(ev.botId) && ev.initiatorKind !== 'person');
      };

      // --- PUBLIC AUTH ENDPOINTS ---
      if (pathname === `${orgPrefix}/auth/me` && method === 'GET') {
        const users = engine.store.listUsers(engine.orgId);
        return sendJson(res, 200, {
          authenticated: Boolean(authCtx.user),
          hasUsers: users.length > 0,
          user: authCtx.user,
          idpProviders: engine.identity.listProviders(engine.orgId).map((p) => ({
            id: p.id,
            name: p.name,
            protocol: p.protocol,
            emailDomains: p.emailDomains,
          })),
        });
      }

      if (pathname === `${orgPrefix}/auth/login` && method === 'POST') {
        const body = await readJson(req);
        const email = String(body.email ?? '').trim().toLowerCase();
        const password = String(body.password ?? '');
        if (!email || !password) {
          return sendJson(res, 400, { error: 'validation_error', detail: 'Email and password are required.' });
        }

        const clientIp = req.socket.remoteAddress ?? 'unknown';
        const ipKey = `ip:${clientIp}`;
        const emailKey = `email:${email}`;
        if (!checkRateLimit(ipKey) || !checkRateLimit(emailKey)) {
          return sendJson(res, 429, { error: 'rate_limited', detail: 'Too many failed login attempts. Try again later.' });
        }

        const user = engine.store.getUserByEmail(engine.orgId, email);
        if (!user) {
          verifyPasswordDummy(password);
          recordLoginFailure(ipKey);
          recordLoginFailure(emailKey);
          return sendJson(res, 401, { error: 'invalid_credentials', detail: 'Invalid email or password.' });
        }

        const storedHash = engine.store.getUserPasswordHash(user.id);
        if (!storedHash) {
          // Fail closed: accounts without a password hash cannot be enrolled passwordlessly
          verifyPasswordDummy(password);
          recordLoginFailure(ipKey);
          recordLoginFailure(emailKey);
          return sendJson(res, 401, { error: 'invalid_credentials', detail: 'Invalid email or password.' });
        }

        if (!verifyPassword(password, storedHash)) {
          recordLoginFailure(ipKey);
          recordLoginFailure(emailKey);
          return sendJson(res, 401, { error: 'invalid_credentials', detail: 'Invalid email or password.' });
        }

        if (!user.active) {
          return sendJson(res, 403, {
            error: 'account_deactivated',
            detail: 'This account has been deactivated. Contact a workspace admin.',
          });
        }

        clearLoginFailures(ipKey);
        clearLoginFailures(emailKey);

        const setCookie = issueSessionCookie(user.id);
        engine.store.appendAuditEvent({
          orgId: engine.orgId,
          actorId: user.id,
          initiatorKind: 'person',
          credentialKind: 'local_session',
          guardrailTriggered: false,
          capability: 'auth.login',
          decision: 'allowed',
          summary: `${user.displayName} signed in`,
        });
        res.writeHead(200, {
          'Content-Type': 'application/json; charset=utf-8',
          'Set-Cookie': setCookie,
        });
        res.end(JSON.stringify({ user }));
        return;
      }

      if (pathname === `${orgPrefix}/auth/logout` && method === 'POST') {
        const cookies = parseCookies(req.headers.cookie);
        const rawTok = cookies[SESSION_COOKIE_NAME];
        if (rawTok) {
          engine.store.deleteSessionByTokenHash(hashSessionToken(rawTok));
        }
        res.writeHead(200, {
          'Content-Type': 'application/json; charset=utf-8',
          'Set-Cookie': buildClearSessionCookie(isHttpsReq),
        });
        res.end(JSON.stringify({ ok: true }));
        return;
      }

      // First-Admin Bootstrap ONLY when zero users exist in the org
      if (pathname === `${orgPrefix}/users` && method === 'POST' && engine.store.listUsers(engine.orgId).length === 0) {
        const body = await readJson(req);
        const displayName = String(body.displayName ?? '').trim();
        const email = String(body.email ?? '').trim();
        const password = typeof body.password === 'string' ? body.password : '';
        if (!displayName || !email) {
          return sendJson(res, 400, { error: 'validation_error', detail: 'displayName and email are required.' });
        }
        if (password.length < MIN_PASSWORD_LENGTH) {
          return sendJson(res, 400, {
            error: 'password_too_short',
            detail: `Initial admin password must be at least ${MIN_PASSWORD_LENGTH} characters.`,
          });
        }
        const user = engine.createUser({
          displayName,
          email,
          roles: ['admin', 'member'],
          groups: Array.isArray(body.groups) ? (body.groups as string[]) : ['all-employees', 'approvers'],
        });
        engine.store.setUserPasswordHash(user.id, hashPassword(password));
        const setCookie = issueSessionCookie(user.id);
        res.writeHead(201, {
          'Content-Type': 'application/json; charset=utf-8',
          'Set-Cookie': setCookie,
        });
        res.end(JSON.stringify({ user }));
        return;
      }

      // =========================================================================
      // GLOBAL FAIL-CLOSED AUTHENTICATION BOUNDARY FOR ALL REMAINING ROUTES
      // =========================================================================
      const sessionUser = authCtx.user;
      if (!sessionUser) {
        return sendJson(res, 401, {
          error: 'unauthenticated',
          detail: 'Authentication required. Sign in to access Grantbound Workforce.',
        });
      }
      const isAdmin = engine.kernel.isOrgAdmin(sessionUser);
      const isSecurityAdmin = engine.kernel.isSecurityAdmin(sessionUser);
      const canReadOrgAudit = engine.kernel.canReadOrgAudit(sessionUser);
      const canManageGroups = engine.kernel.canManageGroups(sessionUser);
      const canWriteWorkspace = engine.kernel.canWriteWorkspace(sessionUser);

      // Native MCP Server over HTTP (JSON-RPC 2.0 behind session auth + Grantbound RBAC)
      if (pathname === '/mcp' && method === 'POST') {
        const body = (await readJson(req)) as unknown as JsonRpcRequest;
        const rpcResponse = await handleMcpJsonRpc(engine, body, { actorUser: sessionUser });
        if (!rpcResponse) {
          res.writeHead(204);
          res.end();
          return;
        }
        return sendJson(res, 200, rpcResponse);
      }

      // SSE realtime stream with Last-Event-ID replay, live auth/revocation checks, and 20s keepalive heartbeat
      if (pathname === `${orgPrefix}/events` && method === 'GET') {
        const channelId = url.searchParams.get('channelId') ?? '*';
        const initialChannels = engine.store.listChannelsForUser(engine.orgId, sessionUser.id);
        if (channelId !== '*' && !isAdmin && !initialChannels.some((c) => c.id === channelId)) {
          return sendJson(res, 403, { error: 'forbidden', detail: 'You do not have access to this channel stream.' });
        }

        const filterAndProjectEvent = (ev: { seq: number; type: string; channelId: string; payload: Record<string, unknown> }) => {
          // Re-verify live user active status & channel membership so revocations/removals take effect immediately
          const liveUser = engine.store.getUser(sessionUser.id, engine.orgId);
          if (!liveUser || !liveUser.active) {
            return 'REVOKE_STREAM' as const;
          }
          const liveIsAdmin = engine.kernel.isOrgAdmin(liveUser);
          const liveChannel = ev.channelId !== '*' ? engine.store.getChannel(ev.channelId, engine.orgId) : undefined;
          const isMember = Boolean(liveChannel?.memberUserIds.includes(liveUser.id));

          if (ev.channelId !== '*' && !liveIsAdmin && !isMember) return null;
          if (ev.channelId === '*' && !liveIsAdmin && ev.type !== 'run_killed' && ev.type !== 'group_updated') return null;

          if (ev.type === 'approval_required' && ev.payload.approval && typeof ev.payload.approval === 'object') {
            const rawAp = ev.payload.approval as PendingApproval;
            const storedAp = engine.store.getPendingApproval(rawAp.requestId, engine.orgId);
            if (!storedAp) return null;
            const apChannel = engine.store.getChannel(storedAp.channelId, engine.orgId);
            const apMember = Boolean(apChannel?.memberUserIds.includes(liveUser.id));
            if (!liveIsAdmin && storedAp.actorUserId !== liveUser.id && !apMember) {
              return null;
            }
            return {
              ...ev,
              payload: { ...ev.payload, approval: engine.presentApprovalForUser(liveUser, storedAp) },
            };
          }

          // Strip actionToken from any agui_event custom approval payloads so tokens never leak across channel members
          if (ev.type === 'agui_event' && ev.payload.event && typeof ev.payload.event === 'object') {
            const agEv = ev.payload.event as Record<string, unknown>;
            if (
              agEv.type === 'CUSTOM' &&
              agEv.name === 'grantbound.approval_required' &&
              agEv.value &&
              typeof agEv.value === 'object'
            ) {
              const val = agEv.value as Record<string, unknown>;
              if (val.approval && typeof val.approval === 'object') {
                const rawAp = val.approval as PendingApproval;
                const storedAp = engine.store.getPendingApproval(rawAp.requestId, engine.orgId);
                return {
                  ...ev,
                  payload: {
                    ...ev.payload,
                    event: {
                      ...agEv,
                      value: {
                        ...val,
                        approval: storedAp
                          ? engine.presentApprovalForUser(liveUser, storedAp)
                          : { ...rawAp, actionToken: '' },
                      },
                    },
                  },
                };
              }
            }
          }
          return ev;
        };

        const lastSeq = Number(req.headers['last-event-id'] ?? url.searchParams.get('afterSeq') ?? 0);
        res.writeHead(200, {
          'Content-Type': 'text/event-stream',
          'Cache-Control': 'no-cache',
          Connection: 'keep-alive',
          'X-Accel-Buffering': 'no',
        });

        let closed = false;
        const cleanupFns: Array<() => void> = [];
        const closeStream = () => {
          if (closed) return;
          closed = true;
          for (const fn of cleanupFns) fn();
          if (!res.writableEnded) res.end();
        };

        const safeWrite = (chunk: string) => {
          if (closed || res.writableEnded) return;
          // Backpressure guard: drop non-critical frames if slow client has >512 KiB buffered
          if (res.writableLength > 512 * 1024) return;
          res.write(chunk);
        };

        for (const ev of engine.realtime.replay(channelId, lastSeq)) {
          const projected = filterAndProjectEvent(ev);
          if (projected === 'REVOKE_STREAM') {
            closeStream();
            return;
          }
          if (projected) {
            safeWrite(`id: ${projected.seq}\nevent: ${projected.type}\ndata: ${JSON.stringify(projected)}\n\n`);
          }
        }
        const unsubscribe = engine.realtime.subscribe(channelId, (ev) => {
          if (ev.type === 'user_revoked' && ev.payload.userId === sessionUser.id) {
            closeStream();
            return;
          }
          const projected = filterAndProjectEvent(ev);
          if (projected === 'REVOKE_STREAM') {
            closeStream();
            return;
          }
          if (projected) {
            safeWrite(`id: ${projected.seq}\nevent: ${projected.type}\ndata: ${JSON.stringify(projected)}\n\n`);
          }
        });
        cleanupFns.push(unsubscribe);
        const heartbeat = setInterval(() => {
          safeWrite(': ping\n\n');
        }, 20_000);
        heartbeat.unref();
        cleanupFns.push(() => clearInterval(heartbeat));
        req.on('close', closeStream);
        return;
      }

      // Password change / admin reset (with session revocation)
      if (pathname === `${orgPrefix}/auth/password` && method === 'POST') {
        const body = await readJson(req);
        const targetUserId = String(body.targetUserId ?? sessionUser.id).trim();
        const newPassword = String(body.newPassword ?? '');
        if (newPassword.length < MIN_PASSWORD_LENGTH) {
          return sendJson(res, 400, {
            error: 'password_too_short',
            detail: `New password must be at least ${MIN_PASSWORD_LENGTH} characters.`,
          });
        }
        const isSelf = targetUserId === sessionUser.id;
        if (!isSelf && !(await requireAdmin(res, sessionUser, 'cp.admin.users'))) {
          return;
        }
        if (isSelf) {
          const existingHash = engine.store.getUserPasswordHash(sessionUser.id);
          if (existingHash) {
            const currentPassword = String(body.currentPassword ?? '');
            if (!verifyPassword(currentPassword, existingHash)) {
              return sendJson(res, 401, { error: 'invalid_password', detail: 'Current password is incorrect.' });
            }
          }
        }
        const target = engine.store.getUser(targetUserId, engine.orgId);
        if (!target) return sendJson(res, 404, { error: 'user_not_found' });
        engine.store.setUserPasswordHash(target.id, hashPassword(newPassword));
        if (isSelf && authCtx.tokenHash) {
          engine.store.deleteSessionsForUserExcept(target.id, authCtx.tokenHash);
        } else {
          engine.store.deleteSessionsForUser(target.id);
        }
        return sendJson(res, 200, { ok: true });
      }

      // Active Session Management (Self or Org Admin)
      const userSessionsMatch = pathname.match(new RegExp(`^${orgPrefix}/users/([^/]+)/sessions$`));
      if (userSessionsMatch && method === 'GET') {
        const uid = decodeURIComponent(userSessionsMatch[1]!);
        if (uid !== sessionUser.id && !(await requireAdmin(res, sessionUser, 'cp.admin.users'))) return;
        const sessions = engine.store.listUserSessions(
          engine.orgId,
          uid,
          uid === sessionUser.id ? authCtx.tokenHash : undefined,
        );
        return sendJson(res, 200, { sessions });
      }
      if (userSessionsMatch && method === 'DELETE') {
        const uid = decodeURIComponent(userSessionsMatch[1]!);
        if (uid !== sessionUser.id && !(await requireAdmin(res, sessionUser, 'cp.admin.users'))) return;
        const prefix = url.searchParams.get('prefix');
        let revoked = 0;
        if (prefix) {
          revoked = engine.store.revokeUserSessionByPrefix(engine.orgId, uid, prefix);
        } else if (uid === sessionUser.id && authCtx.tokenHash && url.searchParams.get('keepCurrent') === '1') {
          engine.store.deleteSessionsForUserExcept(uid, authCtx.tokenHash);
          revoked = 1;
        } else {
          engine.store.deleteSessionsForUser(uid);
          engine.realtime.publish('*', 'user_revoked', { userId: uid, actorUserId: sessionUser.id });
          revoked = 1;
        }
        return sendJson(res, 200, { revoked });
      }

      // Admin One-Click Full User Offboard
      const userOffboardMatch = pathname.match(new RegExp(`^${orgPrefix}/users/([^/]+)/offboard$`));
      if (userOffboardMatch && method === 'POST') {
        if (!(await requireAdmin(res, sessionUser, 'cp.admin.users'))) return;
        const uid = decodeURIComponent(userOffboardMatch[1]!);
        if (uid === sessionUser.id) {
          return sendJson(res, 400, { error: 'cannot_self_offboard', detail: 'You cannot offboard your own active account.' });
        }
        const summary = await engine.offboardUser(sessionUser.id, uid);
        engine.store.appendAuditEvent({
          orgId: engine.orgId,
          actorId: sessionUser.id,
          initiatorKind: 'person',
          credentialKind: 'local_session',
          guardrailTriggered: false,
          capability: 'user.offboard',
          decision: 'killed',
          summary: `Offboarded user ${uid} (${summary.revokedOAuthCount} OAuth revoked, ${summary.pausedRoutinesCount} routines paused, ${summary.frozenBotsCount} personal bots frozen)`,
        });
        return sendJson(res, 200, { offboarded: true, userId: uid, ...summary });
      }

      // Teams / Groups CRUD
      if (pathname === `${orgPrefix}/groups` && method === 'GET') {
        return sendJson(res, 200, { groups: engine.store.listGroups(engine.orgId) });
      }
      if (pathname === `${orgPrefix}/groups` && method === 'POST') {
        const body = await readJson(req);
        const group = engine.createGroup({
          actorUserId: sessionUser.id,
          name: String(body.name ?? ''),
          slug: body.slug ? String(body.slug) : undefined,
          description: body.description ? String(body.description) : undefined,
          memberUserIds: Array.isArray(body.memberUserIds) ? (body.memberUserIds as string[]) : undefined,
          adminUserIds: Array.isArray(body.adminUserIds) ? (body.adminUserIds as string[]) : undefined,
        });
        return sendJson(res, 201, { group });
      }
      const groupSingleMatch = pathname.match(new RegExp(`^${orgPrefix}/groups/([^/]+)$`));
      if (groupSingleMatch && method === 'PATCH') {
        const gid = decodeURIComponent(groupSingleMatch[1]!);
        const body = await readJson(req);
        const group = engine.updateGroup(gid, sessionUser.id, {
          name: body.name !== undefined ? String(body.name) : undefined,
          description:
            body.description === null ? null : body.description !== undefined ? String(body.description) : undefined,
          memberUserIds: Array.isArray(body.memberUserIds) ? (body.memberUserIds as string[]) : undefined,
          adminUserIds: Array.isArray(body.adminUserIds) ? (body.adminUserIds as string[]) : undefined,
        });
        return sendJson(res, 200, { group });
      }
      if (groupSingleMatch && method === 'DELETE') {
        const gid = decodeURIComponent(groupSingleMatch[1]!);
        const removed = engine.deleteGroup(gid, sessionUser.id);
        return sendJson(res, 200, { removed });
      }

      // Effective Permissions Inspector (Self, or Org Admin / Security Admin / Auditor for any user)
      if (pathname === `${orgPrefix}/permissions/effective` && method === 'GET') {
        const targetUserId = url.searchParams.get('userId') || sessionUser.id;
        if (targetUserId !== sessionUser.id && !canReadOrgAudit && !canManageGroups) {
          return sendJson(res, 403, {
            error: 'forbidden',
            detail: 'Inspecting another user’s effective permissions requires Admin, Security Admin, Auditor, or Team Admin role.',
          });
        }
        const botId = url.searchParams.get('botId') || undefined;
        const channelId = url.searchParams.get('channelId') || undefined;
        const guardrailParam = url.searchParams.get('guardrail');
        const guardrailOverride = guardrailParam === '1' ? true : guardrailParam === '0' ? false : undefined;
        const report = await engine.inspectEffectivePermissions({
          targetUserId,
          botId,
          channelId,
          guardrailOverride,
        });
        return sendJson(res, 200, { report });
      }

      // Paginated, Filterable Audit Explorer Endpoint
      if (pathname === `${orgPrefix}/audit` && method === 'GET') {
        const limit = Number(url.searchParams.get('limit') ?? 50);
        const beforeSeq = url.searchParams.get('beforeSeq') ? Number(url.searchParams.get('beforeSeq')) : undefined;
        const actorId = url.searchParams.get('actorId') || undefined;
        const botId = url.searchParams.get('botId') || undefined;
        const channelId = url.searchParams.get('channelId') || undefined;
        const decision = url.searchParams.get('decision') || undefined;
        const initiatorKind = url.searchParams.get('initiatorKind') || undefined;
        const guardrailOnly = url.searchParams.get('guardrailOnly') === '1';
        const q = url.searchParams.get('q') || undefined;

        const queried = engine.store.queryAuditEvents(engine.orgId, {
          actorId,
          botId,
          channelId,
          decision,
          initiatorKind,
          guardrailOnly,
          q,
          beforeSeq,
          limit: canReadOrgAudit ? limit : Math.min(200, limit * 2),
        });

        if (canReadOrgAudit) {
          return sendJson(res, 200, queried);
        }
        const sharesByBot = engine.store.listBotSharesByBotMap(engine.orgId);
        const visibleBotIds = new Set(
          engine.store
            .listBots(engine.orgId)
            .filter((b) => engine.store.canUserAccessBot(sessionUser, b, sharesByBot.get(b.id) ?? []))
            .map((b) => b.id),
        );
        const visibleChannelIds = new Set(
          engine.store.listChannelsForUser(engine.orgId, sessionUser.id).map((c) => c.id),
        );
        const filtered = queried.events
          .filter((ev) => canUserSeeAuditEvent(sessionUser, ev, visibleBotIds, visibleChannelIds))
          .slice(0, limit);
        return sendJson(res, 200, {
          events: filtered,
          hasMore: queried.hasMore,
          nextBeforeSeq: queried.nextBeforeSeq,
        });
      }

      // On-Demand Full Cryptographic Hash-Chain Verification (Admin / Security Admin / Auditor)
      if (pathname === `${orgPrefix}/audit/verify` && method === 'GET') {
        if (!canReadOrgAudit) {
          return sendJson(res, 403, { error: 'forbidden', detail: 'Hash-chain verification requires Admin, Security Admin, or Auditor role.' });
        }
        const auditChain = engine.store.verifyAuditChain(engine.orgId);
        return sendJson(res, 200, { auditChain });
      }

      // Aggregated workspace & governance state for UI bootstrap (strictly scoped + zero N+1 + O(1) audit summary)
      if (pathname === `${orgPrefix}/state` && method === 'GET') {
        const activeUser = sessionUser;
        const rawUsers = engine.store.listUsers(engine.orgId);
        const canSeeAllEmails = isAdmin || canReadOrgAudit || canManageGroups;
        const users = canSeeAllEmails
          ? rawUsers
          : rawUsers.map((u) => (u.id === activeUser.id ? u : { ...u, email: '' }));

        const groups = engine.store.listGroups(engine.orgId);
        const allShares = engine.store.listBotShares(engine.orgId);
        const sharesByBot = new Map<string, typeof allShares>();
        for (const s of allShares) {
          const list = sharesByBot.get(s.botId);
          if (list) list.push(s);
          else sharesByBot.set(s.botId, [s]);
        }

        const allBots = engine.store.listBots(engine.orgId);
        const bots =
          isAdmin || canReadOrgAudit
            ? allBots
            : allBots.filter((b) => engine.store.canUserAccessBot(activeUser, b, sharesByBot.get(b.id) ?? []));
        const visibleBotIds = new Set(bots.map((b) => b.id));

        const channels = engine.store.listChannelsForUser(engine.orgId, activeUser.id);
        const visibleChannelIds = new Set(channels.map((c) => c.id));

        const allApprovals = engine.store.listPendingApprovals(engine.orgId);
        const approvals = (
          isSecurityAdmin
            ? allApprovals
            : allApprovals.filter(
                (ap) => ap.actorUserId === activeUser.id || visibleChannelIds.has(ap.channelId),
              )
        ).map((ap) => engine.presentApprovalForUser(activeUser, ap));

        const allAuditEvents = engine.store.listAuditEvents(engine.orgId, 150);
        const auditEvents = canReadOrgAudit
          ? allAuditEvents.slice(0, 100)
          : allAuditEvents
              .filter((ev) => canUserSeeAuditEvent(activeUser, ev, visibleBotIds, visibleChannelIds))
              .slice(0, 100);

        const auditChain = canReadOrgAudit
          ? engine.store.getAuditChainSummary(engine.orgId)
          : { valid: true, checked: auditEvents.length };

        const allMemories = engine.store.listMemories(engine.orgId);
        const memories = allMemories.filter((m) => {
          if (m.scope === 'personal') return m.ownerUserId === activeUser.id;
          if (m.scope === 'channel') return isSecurityAdmin || Boolean(m.channelId && visibleChannelIds.has(m.channelId));
          return isSecurityAdmin || visibleBotIds.has(m.botId);
        });

        const shares = isAdmin || canReadOrgAudit ? allShares : allShares.filter((s) => visibleBotIds.has(s.botId));

        const allComputers = engine.supervisor.listSnapshots(engine.orgId);
        const computers = isSecurityAdmin
          ? allComputers
          : allComputers.filter(
              (c) => visibleBotIds.has(c.botId) && isScopeVisibleToUser(c.scopeKey, activeUser.id, visibleChannelIds),
            );

        const allRoutines = engine.routines.listRoutines();
        const routines = isAdmin
          ? allRoutines
          : allRoutines.filter(
              (r) =>
                r.ownerUserId === activeUser.id ||
                (visibleBotIds.has(r.botId) && visibleChannelIds.has(r.channelId)),
            );

        const allCheckpoints = engine.store.listCheckpoints(engine.orgId, 50);
        const checkpoints = isSecurityAdmin
          ? allCheckpoints
          : allCheckpoints.filter(
              (cp) => visibleBotIds.has(cp.botId) && isScopeVisibleToUser(cp.scopeKey, activeUser.id, visibleChannelIds),
            );

        const allGuardrails = engine.store.listChannelGuardrails(engine.orgId);
        const channelGuardrails = isSecurityAdmin
          ? allGuardrails
          : allGuardrails.filter((g) => visibleChannelIds.has(g.channelId));

        const policyMatrix = engine.kernel.getPolicyMatrix(bots);
        const connectors = engine.connectors.listConnectors().map((c) => ({
          ...c,
          userConnected: engine.connectors.isUserConnected(activeUser.id, c.id),
          accessByBot: Object.fromEntries(
            bots.map((b) => [b.id, engine.connectors.resolveAccessState(activeUser.id, b.id, c.id)]),
          ),
        }));

        const accessRequests = engine.connectors
          .listAccessRequests(engine.orgId)
          .filter((r) => isAdmin || r.userId === activeUser.id);

        const activeRuns = engine
          .listActiveRuns()
          .filter((r) => isSecurityAdmin || visibleChannelIds.has(r.channelId));

        const bridges = isAdmin ? engine.bridges.listSnapshots() : [];

        // Scope spend/token usage strictly to bots visible to the caller
        const rawUsage = engine.modelRouter.circuitBreaker.snapshot();
        const usage = canReadOrgAudit
          ? rawUsage
          : Object.fromEntries(
              Object.entries(rawUsage).filter(([scopeKey]) => {
                const botIdPart = scopeKey.includes(':') ? scopeKey.split(':')[1] : scopeKey;
                return Boolean(botIdPart && visibleBotIds.has(botIdPart));
              }),
            );

        return sendJson(res, 200, {
          orgId: engine.orgId,
          activeUser,
          permissions: {
            isAdmin,
            isSecurityAdmin,
            canReadOrgAudit,
            canManageGroups,
            canWriteWorkspace,
          },
          roleDefinitions: WORKFORCE_ROLE_DEFINITIONS,
          users,
          groups,
          bots,
          shares,
          channels,
          approvals,
          memories,
          auditEvents,
          auditChain,
          computers,
          routines,
          checkpoints,
          channelGuardrails,
          policyMatrix,
          connectors,
          accessRequests,
          secrets: isSecurityAdmin ? engine.vault.listMetadata(engine.orgId) : [],
          idpProviders: isSecurityAdmin ? engine.identity.listProviders(engine.orgId) : [],
          modelEndpoints: engine.modelRouter.listEndpoints(),
          dlpStats: canReadOrgAudit ? engine.modelRouter.getDlpStats() : { totalRedactions: 0, byCategory: {} },
          usage,
          pushSubscribersCount: isAdmin ? pushSubscriptions.size : 0,
          activeRuns,
          bridges,
        });
      }

      // Add Teammate (Admin only via Grantbound policy)
      if (pathname === `${orgPrefix}/users` && method === 'POST') {
        if (!(await requireAdmin(res, sessionUser, 'cp.admin.users'))) return;
        const body = await readJson(req);
        const displayName = String(body.displayName ?? '').trim();
        const email = String(body.email ?? '').trim();
        const password = typeof body.password === 'string' ? body.password : '';
        if (!displayName || !email) {
          return sendJson(res, 400, { error: 'validation_error', detail: 'displayName and email are required.' });
        }
        if (password && password.length < MIN_PASSWORD_LENGTH) {
          return sendJson(res, 400, {
            error: 'password_too_short',
            detail: `Password must be at least ${MIN_PASSWORD_LENGTH} characters.`,
          });
        }
        const existingEmail = engine.store.getUserByEmail(engine.orgId, email);
        if (existingEmail) {
          return sendJson(res, 409, { error: 'email_exists', detail: `A user with email "${email}" already exists.` });
        }
        const roles = Array.isArray(body.roles) ? (body.roles as string[]) : ['member'];
        const groups = Array.isArray(body.groups) ? (body.groups as string[]) : ['all-employees'];
        const user = engine.createUser({
          displayName,
          email,
          roles,
          groups,
        });
        if (password.length >= MIN_PASSWORD_LENGTH) {
          engine.store.setUserPasswordHash(user.id, hashPassword(password));
        }
        // Keep persisted ws_groups in sync with new user's group list
        for (const gSlug of user.groups) {
          const grp = engine.store.getGroup(gSlug, engine.orgId);
          if (grp && !grp.memberUserIds.includes(user.id)) {
            engine.store.saveGroup({
              ...grp,
              memberUserIds: [...grp.memberUserIds, user.id],
              updatedAt: new Date().toISOString(),
            });
          }
        }
        return sendJson(res, 201, { user });
      }

      // Update User (Self may update displayName only; role/active/password/other-user requires Admin via Grantbound)
      const userPatchMatch = pathname.match(new RegExp(`^${orgPrefix}/users/([^/]+)$`));
      if (userPatchMatch && method === 'PATCH') {
        const uid = decodeURIComponent(userPatchMatch[1]!);
        const existing = engine.store.getUser(uid, engine.orgId);
        if (!existing) return sendJson(res, 404, { error: 'user_not_found' });
        const body = await readJson(req);
        const isSelf = uid === sessionUser.id;
        const touchesPrivilegedFields =
          body.roles !== undefined ||
          body.groups !== undefined ||
          body.active !== undefined ||
          (body.email !== undefined && String(body.email).trim() !== existing.email) ||
          body.password !== undefined;
        if (!isSelf || touchesPrivilegedFields) {
          if (!(await requireAdmin(res, sessionUser, 'cp.admin.users'))) return;
        }
        const updated = {
          ...existing,
          displayName: body.displayName !== undefined ? String(body.displayName).trim() || existing.displayName : existing.displayName,
          email: isAdmin && body.email !== undefined ? String(body.email).trim() || existing.email : existing.email,
          roles: isAdmin && Array.isArray(body.roles) ? (body.roles as string[]) : existing.roles,
          groups: isAdmin && Array.isArray(body.groups) ? (body.groups as string[]) : existing.groups,
          active: isAdmin && body.active !== undefined ? Boolean(body.active) : existing.active,
        };
        engine.store.upsertUser(updated);
        if (isAdmin && body.groups !== undefined) {
          for (const grp of engine.store.listGroups(engine.orgId)) {
            const shouldHave = updated.groups.includes(grp.slug);
            const has = grp.memberUserIds.includes(updated.id);
            if (shouldHave && !has) {
              engine.store.saveGroup({ ...grp, memberUserIds: [...grp.memberUserIds, updated.id], updatedAt: new Date().toISOString() });
            } else if (!shouldHave && has) {
              engine.store.saveGroup({ ...grp, memberUserIds: grp.memberUserIds.filter((id) => id !== updated.id), updatedAt: new Date().toISOString() });
            }
          }
        }
        if (isAdmin && typeof body.password === 'string' && body.password.length >= MIN_PASSWORD_LENGTH) {
          engine.store.setUserPasswordHash(updated.id, hashPassword(body.password));
          engine.store.deleteSessionsForUser(updated.id);
        }
        if (!updated.active) {
          await engine.offboardUser(sessionUser.id, updated.id);
        }
        return sendJson(res, 200, { user: updated });
      }

      // Create Bot (ownerUserId ALWAYS derived from sessionUser.id)
      if (pathname === `${orgPrefix}/bots` && method === 'POST') {
        const body = await readJson(req);
        const ownerUserId = sessionUser.id;
        const bot = engine.createBot({
          name: String(body.name),
          kind: (body.kind as 'personal' | 'specialist') ?? 'personal',
          ownerUserId,
          rolePrompt: String(body.rolePrompt ?? 'You are a helpful enterprise AI coworker.'),
          egressPolicy: (body.egressPolicy as 'deny_all' | 'allowlist_only' | 'internal_only') ?? 'allowlist_only',
          egressAllowlist: Array.isArray(body.egressAllowlist) ? (body.egressAllowlist as string[]) : undefined,
          allowedCapabilities: Array.isArray(body.allowedCapabilities) ? (body.allowedCapabilities as string[]) : undefined,
          dailyBudgetUsd: body.dailyBudgetUsd ? Number(body.dailyBudgetUsd) : undefined,
        });
        let channel;
        if (body.createDirectChannel !== false) {
          channel = engine.createChannel({
            name: `${bot.name} (Direct)`,
            kind: 'direct',
            createdByUserId: ownerUserId,
            memberUserIds: [ownerUserId],
            botIds: [bot.id],
          });
        }
        return sendJson(res, 201, { bot, channel });
      }

      // Portable .gb-bot.yaml Export & Import (scoped to accessible bots)
      const yamlMatch = pathname.match(new RegExp(`^${orgPrefix}/bots/([^/]+)/yaml$`));
      if (yamlMatch && method === 'GET') {
        const botId = decodeURIComponent(yamlMatch[1]!);
        const bot = engine.store.getBot(botId, engine.orgId);
        if (!bot) return sendProblem(res, 404, 'NOT_FOUND', `Bot not found: ${botId}`);
        if (!engine.store.canUserAccessBot(sessionUser, bot)) {
          return sendJson(res, 403, { error: 'forbidden', detail: 'You do not have access to export this coworker.' });
        }
        const yaml = engine.exportBotYaml(bot.id);
        res.writeHead(200, { 'Content-Type': 'application/x-yaml; charset=utf-8' });
        res.end(yaml);
        return;
      }
      if (pathname === `${orgPrefix}/bots/import-yaml` && method === 'POST') {
        const body = await readJson(req);
        const bot = engine.importBotYaml(String(body.yaml), sessionUser.id);
        return sendJson(res, 201, { bot });
      }

      // Share Bot & Revoke Share
      const shareMatch = pathname.match(new RegExp(`^${orgPrefix}/bots/([^/]+)/share$`));
      if (shareMatch && method === 'POST') {
        const body = await readJson(req);
        const share = engine.shareBot({
          botId: decodeURIComponent(shareMatch[1]!),
          grantedByUserId: sessionUser.id,
          targetType: body.targetType as 'user' | 'group' | 'org',
          targetId: String(body.targetId),
        });
        return sendJson(res, 201, { share });
      }
      const shareRevokeMatch = pathname.match(new RegExp(`^${orgPrefix}/bots/([^/]+)/shares/([^/]+)$`));
      if (shareRevokeMatch && method === 'DELETE') {
        const removed = engine.revokeBotShare(decodeURIComponent(shareRevokeMatch[2]!), sessionUser.id);
        return sendJson(res, 200, { removed });
      }

      // Update / Delete Bot
      const botSingleMatch = pathname.match(new RegExp(`^${orgPrefix}/bots/([^/]+)$`));
      if (botSingleMatch && method === 'PATCH') {
        const botId = decodeURIComponent(botSingleMatch[1]!);
        const body = await readJson(req);
        const bot = engine.updateBot(botId, sessionUser.id, {
          name: body.name !== undefined ? String(body.name) : undefined,
          rolePrompt: body.rolePrompt !== undefined ? String(body.rolePrompt) : undefined,
          kind: body.kind === 'personal' || body.kind === 'specialist' ? body.kind : undefined,
          modelEndpointId:
            body.modelEndpointId === null
              ? null
              : body.modelEndpointId !== undefined
                ? String(body.modelEndpointId)
                : undefined,
          egressPolicy:
            body.egressPolicy === 'deny_all' || body.egressPolicy === 'allowlist_only' || body.egressPolicy === 'internal_only'
              ? body.egressPolicy
              : undefined,
          egressAllowlist: Array.isArray(body.egressAllowlist) ? (body.egressAllowlist as string[]) : undefined,
          allowedCapabilities: Array.isArray(body.allowedCapabilities) ? (body.allowedCapabilities as string[]) : undefined,
          dailyBudgetUsd: body.dailyBudgetUsd !== undefined ? Number(body.dailyBudgetUsd) : undefined,
          dailyBudgetTokens: body.dailyBudgetTokens !== undefined ? Number(body.dailyBudgetTokens) : undefined,
        });
        return sendJson(res, 200, { bot });
      }
      if (botSingleMatch && method === 'DELETE') {
        const botId = decodeURIComponent(botSingleMatch[1]!);
        const removed = engine.deleteBot(botId, sessionUser.id);
        return sendJson(res, 200, { removed });
      }

      // Kill Switch & Resume (Bot & Org)
      const killMatch = pathname.match(new RegExp(`^${orgPrefix}/bots/([^/]+)/kill$`));
      if (killMatch && method === 'POST') {
        const result = await engine.killBot(decodeURIComponent(killMatch[1]!), sessionUser.id);
        return sendJson(res, 200, result);
      }
      const resumeMatch = pathname.match(new RegExp(`^${orgPrefix}/bots/([^/]+)/resume$`));
      if (resumeMatch && method === 'POST') {
        const botId = decodeURIComponent(resumeMatch[1]!);
        engine.unfreezeBot(botId, sessionUser.id);
        return sendJson(res, 200, { resumed: true, botId });
      }
      if (pathname === `${orgPrefix}/kill-org` && method === 'POST') {
        if (!(await requireAdmin(res, sessionUser, 'cp.security.kill_org'))) return;
        const result = await engine.killOrg(sessionUser.id);
        return sendJson(res, 200, result);
      }
      if (pathname === `${orgPrefix}/resume-all` && method === 'POST') {
        if (!(await requireAdmin(res, sessionUser, 'cp.security.resume_all'))) return;
        const bots = engine.store.listBots(engine.orgId);
        for (const b of bots) {
          if (b.frozen) engine.unfreezeBot(b.id, sessionUser.id);
        }
        return sendJson(res, 200, { resumedCount: bots.length });
      }

      // Isolated Bot Computer Controls ("Take Control", scoped to sessionUser)
      const takeCtrlMatch = pathname.match(new RegExp(`^${orgPrefix}/computers/([^/]+)/take-control$`));
      if (takeCtrlMatch && method === 'POST') {
        const body = await readJson(req);
        const botId = decodeURIComponent(takeCtrlMatch[1]!);
        const scopeKey = String(body.scopeKey);
        const computer = engine.takeComputerControl(botId, scopeKey, sessionUser.id);
        return sendJson(res, 200, { computer });
      }
      const relCtrlMatch = pathname.match(new RegExp(`^${orgPrefix}/computers/([^/]+)/release-control$`));
      if (relCtrlMatch && method === 'POST') {
        const body = await readJson(req);
        const botId = decodeURIComponent(relCtrlMatch[1]!);
        const scopeKey = String(body.scopeKey);
        if (!isSecurityAdmin) {
          const b = engine.store.getBot(botId, engine.orgId);
          const visChIds = new Set(engine.store.listChannelsForUser(engine.orgId, sessionUser.id).map((c) => c.id));
          if (!b || !engine.store.canUserAccessBot(sessionUser, b) || !isScopeVisibleToUser(scopeKey, sessionUser.id, visChIds)) {
            return sendJson(res, 403, { error: 'forbidden', detail: 'You do not have permission to release control of this computer.' });
          }
        }
        const computer = engine.releaseComputerControl(botId, scopeKey, sessionUser.id);
        return sendJson(res, 200, { computer });
      }

      // Dry-Run Policy Simulator (scoped to accessible bots + sessionUser)
      if (pathname === `${orgPrefix}/policies/simulate` && method === 'POST') {
        const body = await readJson(req);
        const bot = engine.store.getBot(String(body.botId), engine.orgId);
        if (!bot) return sendProblem(res, 404, 'NOT_FOUND', 'Bot not found');
        if (!engine.store.canUserAccessBot(sessionUser, bot)) {
          return sendJson(res, 403, { error: 'forbidden', detail: 'Cannot simulate policy for inaccessible bot.' });
        }
        const simulation = await engine.kernel.simulatePolicy({
          bot,
          actorUser: sessionUser,
          capability: String(body.capability),
          initiatorKind: (body.initiatorKind as InitiatorKind) ?? 'person',
          externalInputGuardrail: Boolean(body.externalInputGuardrail),
        });
        return sendJson(res, 200, { simulation });
      }

      // One-Click Checkpoint Revert (actorUserId strictly from sessionUser)
      const revertMatch = pathname.match(new RegExp(`^${orgPrefix}/checkpoints/([^/]+)/revert$`));
      if (revertMatch && method === 'POST') {
        const checkpointId = decodeURIComponent(revertMatch[1]!);
        if (!isAdmin) {
          const cp = engine.store.getCheckpoint(checkpointId, engine.orgId);
          const b = cp ? engine.store.getBot(cp.botId, engine.orgId) : undefined;
          const visChIds = new Set(engine.store.listChannelsForUser(engine.orgId, sessionUser.id).map((c) => c.id));
          if (!cp || !b || !engine.store.canUserAccessBot(sessionUser, b) || !isScopeVisibleToUser(cp.scopeKey, sessionUser.id, visChIds)) {
            return sendJson(res, 403, { error: 'forbidden', detail: 'You do not have permission to revert this checkpoint.' });
          }
        }
        const result = engine.revertCheckpoint(checkpointId, sessionUser.id);
        return sendJson(res, 200, result);
      }

      // Proactive Routines
      if (pathname === `${orgPrefix}/routines` && method === 'POST') {
        const body = await readJson(req);
        const botId = String(body.botId);
        const channelId = String(body.channelId);
        const bot = engine.store.getBot(botId, engine.orgId);
        const ch = engine.store.getChannel(channelId, engine.orgId);
        if (!bot || !engine.store.canUserAccessBot(sessionUser, bot)) {
          return sendJson(res, 403, { error: 'forbidden', detail: 'You do not have access to this coworker.' });
        }
        if (!ch || !ch.memberUserIds.includes(sessionUser.id)) {
          return sendJson(res, 403, { error: 'forbidden', detail: 'You are not a member of this channel.' });
        }
        const routine = engine.routines.registerRoutine({
          name: String(body.name),
          botId,
          channelId,
          ownerUserId: sessionUser.id,
          triggerKind: (body.triggerKind as 'interval' | 'webhook') ?? 'interval',
          intervalMs: body.intervalMs ? Number(body.intervalMs) : 3600_000,
          prompt: String(body.prompt),
          maxDailyUsd: body.maxDailyUsd ? Number(body.maxDailyUsd) : 2.0,
        });
        return sendJson(res, 201, { routine });
      }
      const runRoutineMatch = pathname.match(new RegExp(`^${orgPrefix}/routines/([^/]+)/run$`));
      if (runRoutineMatch && method === 'POST') {
        const rid = decodeURIComponent(runRoutineMatch[1]!);
        const routine = engine.routines.getRoutine(rid);
        if (!routine) return sendProblem(res, 404, 'NOT_FOUND', `Routine not found: ${rid}`);
        const authz = await engine.kernel.authorizeControlPlaneAction({
          actor: sessionUser,
          resourceId: 'cp.owner.routine_manage',
          isResourceOwner: routine.ownerUserId === sessionUser.id,
        });
        if (!authz.allowed) {
          return sendJson(res, 403, { error: 'forbidden', detail: 'Only the routine owner or an admin may run this routine.' });
        }
        const body = await readJson(req);
        const result = await engine.routines.fireRoutine(
          rid,
          body.webhookPayload ? String(body.webhookPayload) : undefined,
        );
        return sendJson(res, 200, result);
      }
      const toggleRoutineMatch = pathname.match(new RegExp(`^${orgPrefix}/routines/([^/]+)/toggle$`));
      if (toggleRoutineMatch && method === 'POST') {
        const rid = decodeURIComponent(toggleRoutineMatch[1]!);
        const routine = engine.routines.getRoutine(rid);
        if (!routine) return sendProblem(res, 404, 'NOT_FOUND', `Routine not found: ${rid}`);
        const authz = await engine.kernel.authorizeControlPlaneAction({
          actor: sessionUser,
          resourceId: 'cp.owner.routine_manage',
          isResourceOwner: routine.ownerUserId === sessionUser.id,
        });
        if (!authz.allowed) {
          return sendJson(res, 403, { error: 'forbidden', detail: 'Only the routine owner or an admin may toggle this routine.' });
        }
        const body = await readJson(req);
        engine.routines.setEnabled(rid, Boolean(body.enabled));
        return sendJson(res, 200, { id: rid, enabled: Boolean(body.enabled) });
      }

      // Enterprise Connectors, MCP Gateway & Access Requests
      if (pathname === `${orgPrefix}/connectors/access-requests` && method === 'POST') {
        const body = await readJson(req);
        const botId = String(body.botId);
        if (!isAdmin) {
          const b = engine.store.getBot(botId, engine.orgId);
          if (!b || !engine.store.canUserAccessBot(sessionUser, b)) {
            return sendJson(res, 403, { error: 'forbidden', detail: 'You do not have access to this coworker.' });
          }
        }
        const request = engine.connectors.fileAccessRequest(
          engine.orgId,
          sessionUser.id,
          botId,
          String(body.connectorId),
          String(body.reason ?? 'Workspace operational need'),
        );
        engine.persistConnectorsState();
        return sendJson(res, 201, { request });
      }
      const approveAccMatch = pathname.match(new RegExp(`^${orgPrefix}/connectors/access-requests/([^/]+)/approve$`));
      if (approveAccMatch && method === 'POST') {
        if (!(await requireAdmin(res, sessionUser, 'cp.admin.connectors_approve'))) return;
        const request = engine.connectors.approveAccessRequest(decodeURIComponent(approveAccMatch[1]!));
        engine.persistConnectorsState();
        return sendJson(res, 200, { request });
      }
      if (pathname === `${orgPrefix}/connectors/connect` && method === 'POST') {
        const body = await readJson(req);
        const cid = String(body.connectorId);
        engine.connectors.connectUserOAuth(sessionUser.id, cid);
        if (body.grantAllBots) {
          for (const b of engine.store.listBots(engine.orgId)) {
            if (isAdmin || b.ownerUserId === sessionUser.id) {
              try {
                engine.connectors.grantConnectorToBot(b.id, cid, { enableIfDisabled: isAdmin });
              } catch {
                // Skip org-disabled connectors for non-admin users
              }
            }
          }
        }
        engine.persistConnectorsState();
        return sendJson(res, 200, { connected: true });
      }
      if (pathname === `${orgPrefix}/connectors/disconnect` && method === 'POST') {
        const body = await readJson(req);
        engine.connectors.disconnectUserOAuth(sessionUser.id, String(body.connectorId));
        engine.persistConnectorsState();
        return sendJson(res, 200, { disconnected: true });
      }
      if (pathname === `${orgPrefix}/connectors/grant` && method === 'POST') {
        const body = await readJson(req);
        const botId = String(body.botId);
        const connectorId = String(body.connectorId);
        const bot = engine.store.getBot(botId, engine.orgId);
        if (!bot) return sendProblem(res, 404, 'NOT_FOUND', `Bot not found: ${botId}`);
        const authz = await engine.kernel.authorizeControlPlaneAction({
          actor: sessionUser,
          resourceId: 'cp.owner.connector_grant',
          isResourceOwner: bot.ownerUserId === sessionUser.id,
        });
        if (!authz.allowed) {
          return sendJson(res, 403, { error: 'forbidden', detail: 'Only the coworker owner or an admin may grant connectors.' });
        }
        const granted = body.granted !== false;
        if (granted) {
          engine.connectors.grantConnectorToBot(botId, connectorId, { enableIfDisabled: isAdmin });
        } else {
          engine.connectors.revokeConnectorFromBot(botId, connectorId);
        }
        engine.persistConnectorsState();
        return sendJson(res, 200, { botId, connectorId, granted });
      }
      if (pathname === `${orgPrefix}/connectors/mcp` && method === 'POST') {
        if (!(await requireAdmin(res, sessionUser, 'cp.admin.connectors_mcp'))) return;
        const body = await readJson(req);
        const id = String(body.id ?? '').trim().toLowerCase().replace(/[^a-z0-9_-]/g, '-');
        const name = String(body.name ?? '').trim();
        const urlStr = String(body.url ?? '').trim();
        const connector = engine.connectors.registerCustomMcpServer({
          id,
          name,
          url: urlStr,
          tools: Array.isArray(body.tools) ? (body.tools as Array<{ name: string; description: string; effect: 'read' | 'write' }>) : [],
        });
        if (body.apiKey && String(body.apiKey).trim()) {
          const secName = `MCP_KEY_${id.toUpperCase().replace(/[^A-Z0-9_]/g, '_')}`;
          engine.setVaultSecret(secName, String(body.apiKey).trim(), [connector.id]);
        }
        if (body.grantAllBots !== false) {
          for (const b of engine.store.listBots(engine.orgId)) {
            engine.connectors.grantConnectorToBot(b.id, connector.id, { enableIfDisabled: true });
          }
        }
        engine.persistConnectorsState();
        return sendJson(res, 201, { connector });
      }

      // Enterprise Messaging Bridges Management (Admin only via Grantbound policy)
      if (pathname === `${orgPrefix}/bridges` && method === 'GET') {
        if (!(await requireAdmin(res, sessionUser, 'cp.admin.bridges'))) return;
        return sendJson(res, 200, { bridges: engine.bridges.listSnapshots() });
      }
      if (pathname === `${orgPrefix}/bridges` && method === 'POST') {
        if (!(await requireAdmin(res, sessionUser, 'cp.admin.bridges'))) return;
        const body = await readJson(req);
        const provider = body.provider === 'teams' ? 'teams' : 'slack';
        const botId = String(body.botId ?? '').trim();
        if (!botId) {
          return sendJson(res, 400, { error: 'validation_error', detail: 'botId is required.' });
        }
        const allowlist = Array.isArray(body.externalChannelAllowlist)
          ? (body.externalChannelAllowlist as string[])
          : typeof body.externalChannelAllowlist === 'string'
            ? body.externalChannelAllowlist.split(',').map((s) => s.trim()).filter(Boolean)
            : [];
        const bridge = engine.bridges.configureBridge({
          id: body.id ? String(body.id) : undefined,
          provider,
          name: body.name ? String(body.name) : undefined,
          botId,
          targetChannelId: body.targetChannelId ? String(body.targetChannelId) : undefined,
          mode: body.mode ? (String(body.mode) as 'socket_mode' | 'events_api' | 'bot_framework') : undefined,
          enabled: body.enabled !== false,
          externalSenderPolicy: body.externalSenderPolicy === 'guardrail_p50' ? 'guardrail_p50' : 'deny',
          externalChannelAllowlist: allowlist,
          appId: body.appId ? String(body.appId) : undefined,
          tenantId: body.tenantId ? String(body.tenantId) : undefined,
          botToken: body.botToken ? String(body.botToken) : undefined,
          signingSecret: body.signingSecret ? String(body.signingSecret) : undefined,
          appToken: body.appToken ? String(body.appToken) : undefined,
        });
        if (bridge.provider === 'slack' && bridge.mode === 'socket_mode' && bridge.enabled && !process.env.GRANTBOUND_DISABLE_BRIDGE_OUTBOUND) {
          void engine.bridges.startSocketMode(bridge.id);
        }
        return sendJson(res, 201, { bridge });
      }
      const bridgePatchMatch = pathname.match(new RegExp(`^${orgPrefix}/bridges/([^/]+)$`));
      if (bridgePatchMatch && method === 'PATCH') {
        if (!(await requireAdmin(res, sessionUser, 'cp.admin.bridges'))) return;
        const bid = decodeURIComponent(bridgePatchMatch[1]!);
        const body = await readJson(req);
        const bridge = engine.bridges.updateBridge(bid, {
          enabled: body.enabled !== undefined ? Boolean(body.enabled) : undefined,
          botId: body.botId ? String(body.botId) : undefined,
          name: body.name ? String(body.name) : undefined,
          externalSenderPolicy:
            body.externalSenderPolicy === 'guardrail_p50' || body.externalSenderPolicy === 'deny'
              ? body.externalSenderPolicy
              : undefined,
          externalChannelAllowlist: Array.isArray(body.externalChannelAllowlist)
            ? (body.externalChannelAllowlist as string[])
            : undefined,
        });
        if (bridge.provider === 'slack' && bridge.mode === 'socket_mode' && bridge.enabled && !process.env.GRANTBOUND_DISABLE_BRIDGE_OUTBOUND) {
          void engine.bridges.startSocketMode(bridge.id);
        }
        return sendJson(res, 200, { bridge });
      }
      if (bridgePatchMatch && method === 'DELETE') {
        if (!(await requireAdmin(res, sessionUser, 'cp.admin.bridges'))) return;
        const removed = engine.bridges.deleteBridge(decodeURIComponent(bridgePatchMatch[1]!));
        return sendJson(res, 200, { removed });
      }

      // Typed Multi-Bot Handoff (actorUserId strictly from sessionUser, guardrail inherited server-side)
      if (pathname === `${orgPrefix}/handoff` && method === 'POST') {
        const body = await readJson(req);
        const channelId = String(body.channelId);
        if (!isAdmin) {
          const ch = engine.store.getChannel(channelId, engine.orgId);
          if (!ch || !ch.memberUserIds.includes(sessionUser.id)) {
            return sendJson(res, 403, { error: 'forbidden', detail: 'You do not have access to this channel.' });
          }
        }
        const liveGuardrail = Boolean(engine.store.getChannelGuardrail(channelId, engine.orgId)?.armed);
        const result = await executeTypedBotHandoff(engine, {
          channelId,
          fromBotId: String(body.fromBotId),
          targetBotId: String(body.targetBotId),
          actorUserId: sessionUser.id,
          objective: String(body.objective),
          constraints: Array.isArray(body.constraints) ? (body.constraints as string[]) : [],
          expectedOutput: String(body.expectedOutput ?? 'Summary'),
          currentDepth: body.currentDepth ? Number(body.currentDepth) : 0,
          externalInputGuardrail: Boolean(body.externalInputGuardrail) || liveGuardrail,
        });
        return sendJson(res, 200, result);
      }

      // BYOM Model Provider Management & Local Ollama/MLX Auto-Detection (Admin only via Grantbound policy)
      if (pathname === `${orgPrefix}/models/detect-local` && method === 'GET') {
        if (!(await requireAdmin(res, sessionUser, 'cp.admin.models'))) return;
        const detected = await detectLocalProviders();
        return sendJson(res, 200, detected);
      }
      if (pathname === `${orgPrefix}/models/test` && method === 'POST') {
        if (!(await requireAdmin(res, sessionUser, 'cp.admin.models'))) return;
        const body = await readJson(req);
        const result = await engine.testModelEndpoint({
          provider: String(body.provider ?? 'openai-compat') as ModelProviderKind,
          model: String(body.model ?? ''),
          baseUrl: body.baseUrl ? String(body.baseUrl) : undefined,
          apiKey: body.apiKey ? String(body.apiKey) : undefined,
          sovereignVpcOnly: body.sovereignVpcOnly !== undefined ? Boolean(body.sovereignVpcOnly) : undefined,
        });
        return sendJson(res, 200, result);
      }
      if (pathname === `${orgPrefix}/models` && method === 'POST') {
        if (!(await requireAdmin(res, sessionUser, 'cp.admin.models'))) return;
        const body = await readJson(req);
        const provider = String(body.provider ?? '').trim() as ModelProviderKind;
        const model = String(body.model ?? '').trim();
        if (!provider || !model) {
          return sendJson(res, 400, { error: 'validation_error', detail: 'provider and model are required.' });
        }
        const endpoint = engine.configureModelEndpoint({
          id: body.id ? String(body.id) : undefined,
          label: String(body.label ?? `${provider} (${model})`),
          provider,
          model,
          baseUrl: body.baseUrl ? String(body.baseUrl) : undefined,
          apiKey: body.apiKey ? String(body.apiKey) : undefined,
          sovereignVpcOnly: body.sovereignVpcOnly !== undefined ? Boolean(body.sovereignVpcOnly) : undefined,
          costPer1kInputUsd: body.costPer1kInputUsd !== undefined ? Number(body.costPer1kInputUsd) : undefined,
          costPer1kOutputUsd: body.costPer1kOutputUsd !== undefined ? Number(body.costPer1kOutputUsd) : undefined,
          makeDefault: body.makeDefault !== undefined ? Boolean(body.makeDefault) : true,
        });
        return sendJson(res, 201, { endpoint });
      }
      const modelDefaultMatch = pathname.match(new RegExp(`^${orgPrefix}/models/([^/]+)/default$`));
      if (modelDefaultMatch && method === 'POST') {
        if (!(await requireAdmin(res, sessionUser, 'cp.admin.models'))) return;
        const eid = decodeURIComponent(modelDefaultMatch[1]!);
        engine.setDefaultModelEndpoint(eid);
        return sendJson(res, 200, { defaultEndpointId: eid });
      }
      const modelDeleteMatch = pathname.match(new RegExp(`^${orgPrefix}/models/([^/]+)$`));
      if (modelDeleteMatch && method === 'DELETE') {
        if (!(await requireAdmin(res, sessionUser, 'cp.admin.models'))) return;
        const removed = engine.removeModelEndpoint(decodeURIComponent(modelDeleteMatch[1]!));
        return sendJson(res, 200, { removed });
      }

      // Setup Architect Bot Provisioning (Admin only via Grantbound policy)
      if (pathname === `${orgPrefix}/setup/architect` && method === 'POST') {
        if (!(await requireAdmin(res, sessionUser, 'cp.admin.setup_architect'))) return;
        const provisioned = engine.provisionSetupArchitect(sessionUser.id);
        return sendJson(res, 201, provisioned);
      }

      // Mobile PWA Web Push Subscription (bounded + bound strictly to sessionUser.id)
      if (pathname === `${orgPrefix}/push/subscribe` && method === 'POST') {
        const body = await readJson(req);
        if (!pushSubscriptions.has(sessionUser.id) && pushSubscriptions.size >= MAX_PUSH_SUBSCRIPTIONS) {
          const oldest = pushSubscriptions.keys().next().value;
          if (oldest !== undefined) pushSubscriptions.delete(oldest);
        }
        pushSubscriptions.set(sessionUser.id, body);
        return sendJson(res, 201, { subscribed: true, userId: sessionUser.id });
      }

      // Enterprise SSO Identity Providers (Admin only via Grantbound policy)
      if (pathname === `${orgPrefix}/idp` && method === 'POST') {
        if (!(await requireAdmin(res, sessionUser, 'cp.admin.idp'))) return;
        const body = await readJson(req);
        const domains = Array.isArray(body.emailDomains)
          ? (body.emailDomains as string[])
          : String(body.emailDomains ?? '')
              .split(',')
              .map((s) => s.trim())
              .filter(Boolean);
        const name = String(body.name ?? '').trim();
        const issuerUrl = String(body.issuerUrl ?? '').trim();
        if (!name || !issuerUrl || domains.length === 0) {
          return sendJson(res, 400, { error: 'validation_error', detail: 'name, issuerUrl, and emailDomains are required.' });
        }
        const id = String(body.id ?? `idp_${name.toLowerCase().replace(/[^a-z0-9]+/g, '_')}`);
        const provider = engine.identity.registerProvider({
          id,
          orgId: engine.orgId,
          name,
          protocol: body.protocol === 'saml' || body.protocol === 'saml2' ? 'saml2' : 'oidc',
          emailDomains: domains,
          issuerUrl,
          clientId: body.clientId ? String(body.clientId).trim() : undefined,
          clientSecretOrCert: body.clientSecretOrCert ? String(body.clientSecretOrCert).trim() : undefined,
          actorIsAdmin: true,
        });
        engine.persistIdentityState();
        return sendJson(res, 201, { provider });
      }

      // Encrypted AES-256-GCM Workspace Backup Export (Admin only via Grantbound policy)
      if (pathname === `${orgPrefix}/backup/export` && method === 'POST') {
        if (!(await requireAdmin(res, sessionUser, 'cp.admin.backup'))) return;
        const body = await readJson(req);
        const passphrase = String(body.passphrase ?? '').trim();
        if (passphrase.length < 8) {
          return sendJson(res, 400, {
            error: 'validation_error',
            detail: 'Provide a backup passphrase of at least 8 characters.',
          });
        }
        const backup = engine.createEncryptedBackup(passphrase);
        return sendJson(res, 200, { backup });
      }

      // Channels (Create, Edit Members/Coworkers/Permissions, Delete)
      if (pathname === `${orgPrefix}/channels` && method === 'POST') {
        if (!canWriteWorkspace) {
          return sendJson(res, 403, { error: 'forbidden', detail: 'Read-only roles cannot create channels.' });
        }
        const body = await readJson(req);
        const kind = (body.kind as 'direct' | 'shared_bot' | 'group_multi_bot') ?? 'direct';
        const requestedMembers = Array.isArray(body.memberUserIds) ? (body.memberUserIds as string[]) : [];
        const memberUserIds =
          kind === 'direct' ? [sessionUser.id] : [...new Set([sessionUser.id, ...requestedMembers])];
        const channel = engine.createChannel({
          name: String(body.name),
          description: body.description ? String(body.description) : undefined,
          kind,
          createdByUserId: sessionUser.id,
          memberUserIds,
          botIds: Array.isArray(body.botIds) ? (body.botIds as string[]) : [],
          permissions:
            body.permissions && typeof body.permissions === 'object'
              ? (body.permissions as Partial<ChannelPermissions>)
              : undefined,
        });
        return sendJson(res, 201, { channel });
      }
      const channelSingleMatch = pathname.match(new RegExp(`^${orgPrefix}/channels/([^/]+)$`));
      if (channelSingleMatch && method === 'PATCH') {
        const chId = decodeURIComponent(channelSingleMatch[1]!);
        const body = await readJson(req);
        const channel = engine.updateChannel(chId, sessionUser.id, {
          name: body.name !== undefined ? String(body.name) : undefined,
          description:
            body.description === null ? null : body.description !== undefined ? String(body.description) : undefined,
          memberUserIds: Array.isArray(body.memberUserIds) ? (body.memberUserIds as string[]) : undefined,
          botIds: Array.isArray(body.botIds) ? (body.botIds as string[]) : undefined,
          permissions:
            body.permissions && typeof body.permissions === 'object'
              ? (body.permissions as Partial<ChannelPermissions>)
              : undefined,
        });
        return sendJson(res, 200, { channel });
      }
      if (channelSingleMatch && method === 'DELETE') {
        const chId = decodeURIComponent(channelSingleMatch[1]!);
        const removed = engine.deleteChannel(chId, sessionUser.id);
        return sendJson(res, 200, { removed });
      }

      // Channel Messages (strictly membership-gated + cursor pagination + actorUserId from sessionUser)
      const msgMatch = pathname.match(new RegExp(`^${orgPrefix}/channels/([^/]+)/messages$`));
      if (msgMatch && method === 'GET') {
        const chId = decodeURIComponent(msgMatch[1]!);
        const ch = engine.store.getChannel(chId, engine.orgId);
        if (!ch) return sendProblem(res, 404, 'NOT_FOUND', `Channel not found: ${chId}`);
        if (!ch.memberUserIds.includes(sessionUser.id)) {
          return sendJson(res, 403, { error: 'forbidden', detail: 'You are not a member of this channel.' });
        }
        const limit = Number(url.searchParams.get('limit') ?? 200);
        const before = url.searchParams.get('before') || undefined;
        const messages = engine.store.listMessages(chId, Number.isFinite(limit) ? limit : 200, before);
        return sendJson(res, 200, { messages });
      }
      if (msgMatch && method === 'POST') {
        const chId = decodeURIComponent(msgMatch[1]!);
        const ch = engine.store.getChannel(chId, engine.orgId);
        if (!ch) return sendProblem(res, 404, 'NOT_FOUND', `Channel not found: ${chId}`);
        if (!ch.memberUserIds.includes(sessionUser.id)) {
          return sendJson(res, 403, { error: 'forbidden', detail: 'You do not have access to post in this channel.' });
        }
        const body = await readJson(req);
        const result = await engine.sendMessage({
          channelId: chId,
          actorUserId: sessionUser.id,
          content: String(body.content),
          initiatorKind: (body.initiatorKind as 'person' | 'routine') ?? 'person',
        });
        return sendJson(res, 201, {
          ...result,
          pendingApprovals: result.pendingApprovals.map((ap) => engine.presentApprovalForUser(sessionUser, ap)),
        });
      }

      // AG-UI Protocol SSE Streaming Endpoint (membership-gated + actorUserId from sessionUser)
      const aguiMatch = pathname.match(new RegExp(`^${orgPrefix}/channels/([^/]+)/agui$`));
      if (aguiMatch && method === 'POST') {
        const channelId = decodeURIComponent(aguiMatch[1]!);
        const ch = engine.store.getChannel(channelId, engine.orgId);
        if (!ch) return sendProblem(res, 404, 'NOT_FOUND', `Channel not found: ${channelId}`);
        if (!ch.memberUserIds.includes(sessionUser.id)) {
          return sendJson(res, 403, { error: 'forbidden', detail: 'You are not a member of this channel.' });
        }
        const body = await readJson(req);
        const messagesArr = Array.isArray(body.messages)
          ? (body.messages as Array<{ role?: string; content?: string }>)
          : [];
        const lastUserMsg = [...messagesArr].reverse().find((m) => m.role === 'user')?.content;
        const content = String(body.content ?? lastUserMsg ?? '').trim();
        if (!content) {
          return sendJson(res, 400, { error: 'validation_error', detail: 'content is required.' });
        }

        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache',
          Connection: 'keep-alive',
        });
        const unsubscribe = engine.realtime.subscribe(channelId, (ev) => {
          if (ev.type === 'agui_event' && ev.payload.event) {
            res.write(`data: ${JSON.stringify(ev.payload.event)}\n\n`);
          }
        });
        try {
          await engine.sendMessage({
            channelId,
            actorUserId: sessionUser.id,
            content,
            initiatorKind: (body.initiatorKind as 'person' | 'routine') ?? 'person',
          });
        } catch (err) {
          const errEv = {
            type: 'RUN_ERROR',
            threadId: channelId,
            runId: `run_err_${Date.now()}`,
            message: err instanceof Error ? err.message : String(err),
            timestamp: Date.now(),
          };
          res.write(`data: ${JSON.stringify(errEv)}\n\n`);
        } finally {
          unsubscribe();
          res.end();
        }
        return;
      }

      // Resolve Approval (approverUserId strictly from sessionUser.id)
      const apMatch = pathname.match(new RegExp(`^${orgPrefix}/approvals/([^/]+)$`));
      if (apMatch && method === 'POST') {
        const body = await readJson(req);
        const result = await engine.resolveApproval({
          requestId: decodeURIComponent(apMatch[1]!),
          approverUserId: sessionUser.id,
          decision: body.decision as 'approve' | 'deny',
          actionToken: String(body.actionToken ?? ''),
          inputHash: String(body.inputHash ?? ''),
        });
        return sendJson(res, 200, result);
      }

      // Memory Review (routed through Grantbound policy with sessionUser.id)
      const memReviewMatch = pathname.match(new RegExp(`^${orgPrefix}/memories/([^/]+)/review$`));
      if (memReviewMatch && method === 'POST') {
        const memId = decodeURIComponent(memReviewMatch[1]!);
        const mem = engine.store.getMemory(memId, engine.orgId);
        if (!mem) return sendJson(res, 404, { error: 'memory_not_found' });
        const body = await readJson(req);
        const memory = engine.reviewMemory(
          memId,
          body.status as 'approved' | 'paused' | 'expired',
          sessionUser.id,
        );
        return sendJson(res, 200, { memory });
      }

      // SIEM & Audit Export (Owner / Admin / Security Admin / Auditor via Grantbound cp.audit.export)
      if (pathname === `${orgPrefix}/audit/export.csv` && method === 'GET') {
        if (!(await requireAdmin(res, sessionUser, 'cp.audit.export'))) return;
        const events = engine.store.listAuditEvents(engine.orgId, 5000);
        res.writeHead(200, {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': 'attachment; filename="grantbound-audit.csv"',
        });
        res.end(exportAuditCsv(events));
        return;
      }
      if (pathname === `${orgPrefix}/audit/export.ocsf` && method === 'GET') {
        if (!(await requireAdmin(res, sessionUser, 'cp.audit.export'))) return;
        const events = engine.store.listAuditEvents(engine.orgId, 5000);
        const ndjson = events.map((e) => JSON.stringify(toOcsfEvent(e))).join('\n') + '\n';
        res.writeHead(200, { 'Content-Type': 'application/x-ndjson; charset=utf-8' });
        res.end(ndjson);
        return;
      }
      if (pathname === `${orgPrefix}/audit/export.cef` && method === 'GET') {
        if (!(await requireAdmin(res, sessionUser, 'cp.audit.export'))) return;
        const events = engine.store.listAuditEvents(engine.orgId, 5000);
        const cef = events.map((e) => toCefLine(e)).join('\n') + '\n';
        res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end(cef);
        return;
      }

      sendProblem(res, 404, 'NOT_FOUND', `Route not found: ${method} ${pathname}`);
    } catch (err) {
      if (err instanceof PayloadTooLargeError) {
        sendProblem(res, 413, 'PAYLOAD_TOO_LARGE', err.message);
        return;
      }
      const msg = err instanceof Error ? err.message : String(err);
      const status =
        msg.includes('DENIED') ||
        msg.includes('UNAUTHORIZED') ||
        msg.includes('NOT_AUTHORIZED') ||
        msg.includes('FORBIDDEN') ||
        msg.includes('DISABLED') ||
        msg.includes('MISMATCH') ||
        msg.includes('INVALID')
          ? 403
          : 400;
      sendProblem(res, status, 'REQUEST_ERROR', msg);
    }
  });
}

function extractBearer(req: IncomingMessage): string {
  const auth = req.headers.authorization ?? '';
  return auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(body));
}

function sendProblem(res: ServerResponse, status: number, title: string, detail: string): void {
  res.writeHead(status, { 'Content-Type': 'application/problem+json; charset=utf-8' });
  res.end(JSON.stringify({ status, title, detail }));
}

async function readRawBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  let totalBytes = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    totalBytes += buf.length;
    if (totalBytes > MAX_BODY_BYTES) {
      throw new PayloadTooLargeError();
    }
    chunks.push(buf);
  }
  return Buffer.concat(chunks).toString('utf8');
}

async function readJson(req: IncomingMessage): Promise<Record<string, unknown>> {
  const raw = (await readRawBody(req)).trim();
  return raw ? (JSON.parse(raw) as Record<string, unknown>) : {};
}
