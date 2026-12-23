import { createHash, timingSafeEqual } from 'node:crypto';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { existsSync, realpathSync } from 'node:fs';
import { readFile, stat } from 'node:fs/promises';
import { extname, join, resolve, sep } from 'node:path';
import { promisify } from 'node:util';
import { gzip } from 'node:zlib';

const gzipAsync = promisify(gzip);
import { assertSafeMcpUrl, discoverCustomMcpTools } from '@grantbound/workforce-connectors';
import {
  buildScimError,
  buildScimGroupResource,
  buildScimResourceTypes,
  buildScimSchemas,
  buildScimServiceProviderConfig,
  buildScimUserResource,
  parseScimGroupPayload,
  parseScimUserPayload,
  type ScimPatchRequest,
} from '@grantbound/workforce-identity';
import { assertSafeOutboundUrl, detectLocalProviders, type ModelProviderKind } from '@grantbound/workforce-model-router';
import {
  buildClearSessionCookie,
  buildSessionCookie,
  generateSessionToken,
  hashPasswordAsync,
  hashSessionToken,
  parseCookies,
  SESSION_COOKIE_NAME,
  SESSION_TTL_SECONDS,
  verifyPasswordAsync,
  verifyPasswordDummyAsync,
} from './auth.js';
import {
  ARTIFACT_SANDBOX_CSP,
  normalizeArtifactKind,
  renderArtifactHtml,
  type ArtifactExportFormat,
} from './artifacts.js';
import { generateSlackManifestYaml, generateTeamsManifestJson } from './bridges.js';
import { executeTypedBotHandoff } from './handoff.js';
import { handleMcpJsonRpc, type JsonRpcRequest } from './mcp.js';
import { renderPrometheusMetrics } from './observability.js';
import type { WorkforceEngine } from './runtime.js';
import { AUDIT_CSV_HEADER, formatAuditCsvRow, toCefLine, toOcsfEvent } from './siem.js';
import {
  WORKFORCE_ROLE_DEFINITIONS,
  type AuditEvent,
  type ChannelPermissions,
  type InitiatorKind,
  type PendingApproval,
  type SubagentLimitsConfig,
  type WatchtowerVisibility,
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
const STATIC_ASSET_EXTS = new Set(['.js', '.css', '.map', '.png', '.jpg', '.jpeg', '.webp', '.svg', '.ico', '.woff2', '.woff', '.json', '.webmanifest']);

const MAX_BODY_BYTES = 1024 * 1024; // 1 MiB
const MAX_ATTACHMENT_BODY_BYTES = 16 * 1024 * 1024; // 16 MiB for base64-encoded 10 MiB attachments
const MAX_PUSH_SUBSCRIPTIONS = 500;
const LOGIN_RATE_WINDOW_MS = 15 * 60 * 1000;
const LOGIN_MAX_FAILURES = 15;
const MAX_RATE_BUCKETS = 5000;
const MIN_PASSWORD_LENGTH = 8;

class PayloadTooLargeError extends Error {
  constructor(limitBytes = MAX_BODY_BYTES) {
    const limitMb = Math.max(1, Math.round(limitBytes / (1024 * 1024)));
    super(`PAYLOAD_TOO_LARGE: Request body exceeds ${limitMb} MiB limit.`);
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

  const loadStaticAssetAsync = async (realPath: string): Promise<CachedStaticAsset> => {
    const st = await stat(realPath);
    const cached = staticCache.get(realPath);
    if (cached && cached.mtimeMs === st.mtimeMs) {
      // Refresh LRU ordering
      staticCache.delete(realPath);
      staticCache.set(realPath, cached);
      return cached;
    }
    const raw = await readFile(realPath);
    const ext = extname(realPath);
    const mime = MIME_TYPES[ext] ?? 'application/octet-stream';
    const etag = `"${createHash('sha1').update(raw).digest('hex').slice(0, 16)}"`;
    const gz = COMPRESSIBLE_EXTS.has(ext) && raw.length >= 1024 ? await gzipAsync(raw, { level: 6 }) : undefined;
    const entry: CachedStaticAsset = { raw, gz, etag, mime, mtimeMs: st.mtimeMs };
    if (staticCache.size >= 200) {
      const oldest = staticCache.keys().next().value;
      if (oldest !== undefined) staticCache.delete(oldest);
    }
    staticCache.set(realPath, entry);
    return entry;
  };
  const pushSubscriptions = new Map<string, Record<string, unknown>>();
  for (const persistedSub of engine.store.listPushSubscriptions(engine.orgId).slice(0, MAX_PUSH_SUBSCRIPTIONS)) {
    pushSubscriptions.set(`${persistedSub.userId}:${persistedSub.endpoint}`, {
      userId: persistedSub.userId,
      endpoint: persistedSub.endpoint,
      keys: { p256dh: persistedSub.p256dh, auth: persistedSub.auth },
    });
  }
  const userHasPushSubscription = (userId: string): boolean => {
    const prefix = `${userId}:`;
    for (const key of pushSubscriptions.keys()) {
      if (key.startsWith(prefix)) return true;
    }
    return false;
  };
  const countUserPushSubscriptions = (userId: string): number => {
    const prefix = `${userId}:`;
    let count = 0;
    for (const key of pushSubscriptions.keys()) {
      if (key.startsWith(prefix)) count += 1;
    }
    return count;
  };
  const activeSseCleanups = new Set<() => void>();
  const closeSseClients = (): void => {
    for (const closeFn of [...activeSseCleanups]) {
      try {
        closeFn();
      } catch {
        // ignore cleanup errors on shutdown
      }
    }
    activeSseCleanups.clear();
  };
  const loginFailures = new Map<string, { count: number; resetAt: number }>();
  const webhookRateBuckets = new Map<string, { count: number; resetAt: number }>();
  let httpRequestsTotal = 0;
  let httpErrorsTotal = 0;

  function getConfiguredPublicOrigin(): string | undefined {
    const raw = process.env.GRANTBOUND_PUBLIC_URL?.trim();
    if (!raw) return undefined;
    try {
      return new URL(raw).origin.toLowerCase().replace(/\/$/, '');
    } catch {
      return undefined;
    }
  }

  function isTrustedProxy(): boolean {
    return process.env.GRANTBOUND_TRUST_PROXY === '1' || process.env.GRANTBOUND_TRUST_PROXY === 'true';
  }

  const configuredOrigins = new Set<string>(
    [
      ...(options.allowedOrigins ?? []),
      ...(process.env.GRANTBOUND_ALLOWED_ORIGINS ?? '')
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean),
    ].map((o) => o.toLowerCase().replace(/\/$/, '')),
  );
  const bootPublicOrigin = getConfiguredPublicOrigin();
  if (bootPublicOrigin) {
    configuredOrigins.add(bootPublicOrigin);
  }
  if (process.env.NODE_ENV !== 'production') {
    configuredOrigins.add('http://localhost:5173');
    configuredOrigins.add('http://127.0.0.1:5173');
  }

  function getClientIp(req: IncomingMessage): string {
    if (isTrustedProxy()) {
      const xff = req.headers['x-forwarded-for'];
      const raw = Array.isArray(xff) ? xff.join(',') : xff;
      const parts = (raw ?? '')
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      // Rightmost hop appended by the trusted edge proxy cannot be spoofed by client-supplied XFF prefixes.
      const trustedHops = Math.max(1, Number(process.env.GRANTBOUND_TRUSTED_PROXY_HOPS ?? 1) || 1);
      if (parts.length > 0) {
        const idx = Math.max(0, parts.length - trustedHops);
        const hopIp = parts[idx];
        if (hopIp) return hopIp;
      }
    }
    return req.socket.remoteAddress ?? 'unknown';
  }

  function isOriginAllowed(originHeader: string, req: IncomingMessage, isHttps: boolean): boolean {
    const normalized = originHeader.trim().toLowerCase().replace(/\/$/, '');
    if (!normalized) return false;
    if (configuredOrigins.has(normalized)) return true;
    const dynamicPublicOrigin = getConfiguredPublicOrigin();
    if (dynamicPublicOrigin && normalized === dynamicPublicOrigin) return true;
    const hostHeader = req.headers.host?.toLowerCase().trim();
    if (hostHeader) {
      const expectedProto = isHttps ? 'https' : 'http';
      if (normalized === `${expectedProto}://${hostHeader}`) return true;
      // Also allow loopback alias between exact localhost and 127.0.0.1 on the same port (reject localhost.evil.com)
      try {
        const parsedHost = new URL(`${expectedProto}://${hostHeader}`);
        const portSuffix = parsedHost.port ? `:${parsedHost.port}` : '';
        if (parsedHost.hostname === '127.0.0.1' && normalized === `${expectedProto}://localhost${portSuffix}`) return true;
        if (parsedHost.hostname === 'localhost' && normalized === `${expectedProto}://127.0.0.1${portSuffix}`) return true;
      } catch {
        // Malformed Host header — fail closed
      }
    }
    return false;
  }

  function checkRateLimit(key: string, maxFailures = LOGIN_MAX_FAILURES, now = Date.now()): boolean {
    const bucket = loginFailures.get(key);
    if (!bucket) return true;
    if (bucket.resetAt <= now) {
      loginFailures.delete(key);
      return true;
    }
    return bucket.count < maxFailures;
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

  function checkWebhookRateLimit(key: string, maxPerMin = 60, now = Date.now()): boolean {
    const existing = webhookRateBuckets.get(key);
    if (!existing || existing.resetAt <= now) {
      if (webhookRateBuckets.size >= MAX_RATE_BUCKETS) {
        const oldest = webhookRateBuckets.keys().next().value;
        if (oldest !== undefined) webhookRateBuckets.delete(oldest);
      }
      webhookRateBuckets.set(key, { count: 1, resetAt: now + 60_000 });
      return true;
    }
    if (existing.count >= maxPerMin) return false;
    existing.count += 1;
    return true;
  }

  // Server-side OIDC PKCE / CSRF state + nonce store (10-minute TTL, bounded to 2,000 in-flight logins)
  const oidcPendingStates = new Map<
    string,
    { providerId: string; redirectUri: string; codeVerifier: string; nonce: string; expiresAt: number }
  >();
  function saveOidcState(
    state: string,
    record: { providerId: string; redirectUri: string; codeVerifier: string; nonce: string },
  ): void {
    const now = Date.now();
    for (const [k, v] of oidcPendingStates) {
      if (v.expiresAt <= now) oidcPendingStates.delete(k);
    }
    if (oidcPendingStates.size >= 2000) {
      const oldest = oidcPendingStates.keys().next().value;
      if (oldest) oidcPendingStates.delete(oldest);
    }
    oidcPendingStates.set(state, { ...record, expiresAt: now + 10 * 60_000 });
  }
  function consumeOidcState(
    state: string,
    providerId: string,
  ): { providerId: string; redirectUri: string; codeVerifier: string; nonce: string } | undefined {
    const rec = oidcPendingStates.get(state);
    oidcPendingStates.delete(state);
    if (!rec || rec.providerId !== providerId || rec.expiresAt <= Date.now()) return undefined;
    return rec;
  }

  function setSecurityHeaders(res: ServerResponse, isHttps: boolean): void {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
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
      if (envApiToken && safeEqualUtf8(bearer, envApiToken)) {
        const adminUser = engine.store.listUsers(engine.orgId).find((u) => u.active && engine.kernel.isOrgAdmin(u));
        if (adminUser) {
          return { user: adminUser, viaCookie: false };
        }
      }
    }

    return { viaCookie: false };
  }

  const server = createServer(async (req, res) => {
    httpRequestsTotal += 1;
    res.on('finish', () => {
      if (res.statusCode >= 500) {
        httpErrorsTotal += 1;
      }
    });
    try {
      const socketEncrypted = Boolean((req.socket as { encrypted?: boolean }).encrypted);
      const rawXfp = req.headers['x-forwarded-proto'];
      const xfpFirst = (Array.isArray(rawXfp) ? rawXfp[0] : rawXfp)?.split(',')[0]?.trim().toLowerCase();
      const isHttpsReq = isTrustedProxy() ? xfpFirst === 'https' : socketEncrypted;
      setSecurityHeaders(res, isHttpsReq);

      let url: URL;
      try {
        url = new URL(req.url ?? '/', `${isHttpsReq ? 'https' : 'http'}://${req.headers.host ?? '127.0.0.1'}`);
      } catch {
        return sendJson(res, 400, { error: 'bad_request', detail: 'Malformed request URL or Host header.' });
      }
      const publicOrigin = getConfiguredPublicOrigin() ?? url.origin;
      const pathname = url.pathname;
      const method = req.method ?? 'GET';
      const originHeader = typeof req.headers.origin === 'string' ? req.headers.origin : undefined;

      // Strict CORS allowlist (never blindly reflect arbitrary origins or '*')
      if (originHeader) {
        appendVaryHeader(res, 'Origin');
        if (isOriginAllowed(originHeader, req, isHttpsReq)) {
          res.setHeader('Access-Control-Allow-Origin', originHeader);
          res.setHeader('Access-Control-Allow-Credentials', 'true');
          res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
          res.setHeader(
            'Access-Control-Allow-Headers',
            'Content-Type, Authorization, Idempotency-Key, X-Setup-Token, X-Grantbound-Setup-Token',
          );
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

      // 1. Minimal non-sensitive health check (liveness)
      if ((pathname === '/api/v1/health' || pathname === '/healthz') && method === 'GET') {
        return sendJson(res, 200, { ok: true, status: 'healthy' });
      }

      // 1a. Readiness probe (verifies backing storage connectivity before receiving traffic)
      if ((pathname === '/readyz' || pathname === '/api/v1/readyz') && method === 'GET') {
        if (engine.pgStore) {
          try {
            const pgOk = await engine.pgStore.healthCheck();
            if (!pgOk) {
              return sendJson(res, 503, { ok: false, status: 'not_ready', storage: 'postgres' });
            }
          } catch {
            return sendJson(res, 503, { ok: false, status: 'not_ready', storage: 'postgres' });
          }
          return sendJson(res, 200, { ok: true, status: 'ready', storage: 'postgres' });
        }
        try {
          engine.store.getSchemaVersion();
          return sendJson(res, 200, { ok: true, status: 'ready', storage: 'sqlite' });
        } catch {
          return sendJson(res, 503, { ok: false, status: 'not_ready', storage: 'sqlite' });
        }
      }

      // 1b. Prometheus metrics endpoint (direct loopback without proxy forwarding, GRANTBOUND_METRICS_TOKEN, or authenticated admin)
      if (pathname === '/metrics' && method === 'GET' && process.env.GRANTBOUND_METRICS_ENABLED !== 'false') {
        const remoteAddr = req.socket.remoteAddress ?? '';
        const hasForwardedFor = Boolean(req.headers['x-forwarded-for']);
        const isDirectLoopbackClient =
          !isTrustedProxy() &&
          !hasForwardedFor &&
          (remoteAddr === '127.0.0.1' || remoteAddr === '::1' || remoteAddr === '::ffff:127.0.0.1');
        const metricsToken = process.env.GRANTBOUND_METRICS_TOKEN;
        const bearer = extractBearer(req);
        const tokenOk = Boolean(metricsToken && safeEqualUtf8(bearer, metricsToken));
        const metricsSession = resolveSessionFromRequest(req);
        const isAuthorizedAdmin = Boolean(metricsSession.user && engine.kernel.isOrgAdmin(metricsSession.user));
        if (!isDirectLoopbackClient && !tokenOk && !isAuthorizedAdmin) {
          return sendJson(res, 401, { error: 'unauthorized', detail: 'Metrics access requires direct loopback or admin/metrics bearer token.' });
        }
        const auditSummary = engine.store.getAuditChainSummary(engine.orgId);
        const body = renderPrometheusMetrics({
          httpRequestsTotal,
          httpErrorsTotal,
          activeRuns: engine.listActiveRuns().length,
          pendingApprovals: engine.store.listPendingApprovals(engine.orgId, 'pending').length,
          auditEventsTotal: auditSummary.checked,
          dlpRedactionsTotal: engine.modelRouter.getDlpStats().totalRedactions,
          siemDlqSize: engine.getSiemStats().dlqSize,
          registeredBots: engine.store.listBots(engine.orgId).length,
          registeredUsers: engine.store.listUsers(engine.orgId).length,
        });
        res.writeHead(200, { 'Content-Type': 'text/plain; version=0.0.4; charset=utf-8', 'Cache-Control': 'no-store' });
        res.end(body);
        return;
      }

      // 2. SCIM 2.0 Directory Provisioning, Groups, Discovery & Instant Offboarding (RFC 7643/7644, bearer-authenticated)
      const scimBaseUrl = `${publicOrigin}/scim/v2`;
      const sendScimJson = (status: number, payload: unknown): void => {
        res.writeHead(status, { 'Content-Type': 'application/scim+json; charset=utf-8' });
        res.end(JSON.stringify(payload));
      };

      if (pathname === '/scim/v2/ServiceProviderConfig' && method === 'GET') {
        const bearer = extractBearer(req);
        if (!engine.identity.verifyScimBearer(bearer)) {
          return sendScimJson(401, buildScimError(401, 'SCIM_UNAUTHORIZED'));
        }
        return sendScimJson(200, buildScimServiceProviderConfig(scimBaseUrl));
      }
      if (pathname === '/scim/v2/Schemas' && method === 'GET') {
        const bearer = extractBearer(req);
        if (!engine.identity.verifyScimBearer(bearer)) {
          return sendScimJson(401, buildScimError(401, 'SCIM_UNAUTHORIZED'));
        }
        return sendScimJson(200, buildScimSchemas(scimBaseUrl));
      }
      if (pathname === '/scim/v2/ResourceTypes' && method === 'GET') {
        const bearer = extractBearer(req);
        if (!engine.identity.verifyScimBearer(bearer)) {
          return sendScimJson(401, buildScimError(401, 'SCIM_UNAUTHORIZED'));
        }
        return sendScimJson(200, buildScimResourceTypes(scimBaseUrl));
      }

      if (pathname === '/scim/v2/Users' && method === 'GET') {
        const bearer = extractBearer(req);
        const filter = url.searchParams.get('filter') || undefined;
        const startIndex = url.searchParams.get('startIndex') ? Number(url.searchParams.get('startIndex')) : undefined;
        const count = url.searchParams.get('count') ? Number(url.searchParams.get('count')) : undefined;
        return sendScimJson(200, engine.identity.queryScimUsers(bearer, { filter, startIndex, count, baseUrl: scimBaseUrl }));
      }
      if (pathname === '/scim/v2/Users' && method === 'POST') {
        const bearer = extractBearer(req);
        const body = await readJson(req);
        const parsed = parseScimUserPayload(body);
        const scimUser = engine.identity.provisionScimUser(bearer, {
          ...parsed,
          groups: parsed.groups.length > 0 ? parsed.groups : ['all-employees'],
        });
        engine.createUser({
          id: scimUser.id,
          email: scimUser.userName,
          displayName: scimUser.displayName,
          groups: scimUser.groups,
        });
        engine.persistScimState();
        return sendScimJson(201, buildScimUserResource(scimUser, scimBaseUrl));
      }

      const scimUserMatch = pathname.match(/^\/scim\/v2\/Users\/([^/]+)$/);
      if (scimUserMatch && method === 'GET') {
        const bearer = extractBearer(req);
        const uid = decodeURIComponent(scimUserMatch[1]!);
        const user = engine.identity.getScimUser(bearer, uid);
        if (!user) return sendScimJson(404, buildScimError(404, `SCIM user not found: ${uid}`));
        return sendScimJson(200, buildScimUserResource(user, scimBaseUrl));
      }
      if (scimUserMatch && method === 'PUT') {
        const bearer = extractBearer(req);
        const uid = decodeURIComponent(scimUserMatch[1]!);
        const body = await readJson(req);
        const parsed = parseScimUserPayload(body, uid);
        const replaced = engine.identity.replaceScimUser(bearer, uid, parsed);
        const existingLocal = engine.store.getUser(uid, engine.orgId);
        if (existingLocal) {
          engine.store.upsertUser({
            ...existingLocal,
            email: replaced.userName,
            displayName: replaced.displayName,
            groups: replaced.groups,
            active: replaced.active,
          });
        }
        if (!replaced.active) {
          await engine.deactivateUserScim(bearer, uid);
        }
        engine.persistScimState();
        return sendScimJson(200, buildScimUserResource(replaced, scimBaseUrl));
      }
      if (scimUserMatch && method === 'DELETE') {
        const bearer = extractBearer(req);
        const result = await engine.deactivateUserScim(bearer, decodeURIComponent(scimUserMatch[1]!));
        return sendJson(res, 200, result);
      }
      if (scimUserMatch && method === 'PATCH') {
        const bearer = extractBearer(req);
        const uid = decodeURIComponent(scimUserMatch[1]!);
        const body = await readJson(req);

        // Determine if SCIM 2.0 PatchOp explicitly sets active=false (either top-level or inside Operations[])
        let shouldDeactivate = body.active === false;
        let nextDisplayName: string | undefined = typeof body.displayName === 'string' ? body.displayName : undefined;
        let nextGroups: string[] | undefined = Array.isArray(body.groups) ? (body.groups as string[]) : undefined;
        let nextActive: boolean | undefined = typeof body.active === 'boolean' ? body.active : undefined;

        if (Array.isArray(body.Operations)) {
          for (const rawOp of body.Operations as Array<{ op?: string; path?: string; value?: unknown }>) {
            const path = String(rawOp.path ?? '').toLowerCase();
            const val = rawOp.value;
            if (path === 'active' && val === false) {
              shouldDeactivate = true;
              nextActive = false;
            } else if (path === 'active' && val === true) {
              nextActive = true;
            } else if (path === 'displayname' && typeof val === 'string') {
              nextDisplayName = val;
            } else if (path === 'groups' && Array.isArray(val)) {
              nextGroups = val.map((g) => (typeof g === 'object' && g && 'value' in g ? String((g as { value: unknown }).value) : String(g)));
            } else if (!path && val && typeof val === 'object') {
              const obj = val as Record<string, unknown>;
              if (obj.active === false) {
                shouldDeactivate = true;
                nextActive = false;
              } else if (obj.active === true) {
                nextActive = true;
              }
              if (typeof obj.displayName === 'string') nextDisplayName = obj.displayName;
              if (Array.isArray(obj.groups)) nextGroups = obj.groups.map(String);
            }
          }
        }

        // Empty PATCH body maintains backwards compatibility with instant-deactivation callers
        const isEmptyPatch = Object.keys(body).length === 0;
        if (shouldDeactivate || isEmptyPatch) {
          const result = await engine.deactivateUserScim(bearer, uid);
          return sendJson(res, 200, result);
        }

        const updatedScim = engine.identity.updateScimUser(bearer, uid, {
          displayName: nextDisplayName,
          groups: nextGroups,
          active: nextActive,
        });
        const existingLocal = engine.store.getUser(uid, engine.orgId);
        if (existingLocal) {
          engine.store.upsertUser({
            ...existingLocal,
            displayName: updatedScim.displayName,
            groups: updatedScim.groups,
            active: updatedScim.active,
          });
        }
        engine.persistScimState();
        return sendScimJson(200, buildScimUserResource(updatedScim, scimBaseUrl));
      }

      // SCIM 2.0 Groups (GET / POST / PUT / PATCH / DELETE)
      if (pathname === '/scim/v2/Groups' && method === 'GET') {
        const bearer = extractBearer(req);
        const filter = url.searchParams.get('filter') || undefined;
        const startIndex = url.searchParams.get('startIndex') ? Number(url.searchParams.get('startIndex')) : undefined;
        const count = url.searchParams.get('count') ? Number(url.searchParams.get('count')) : undefined;
        return sendScimJson(200, engine.identity.queryScimGroups(bearer, { filter, startIndex, count, baseUrl: scimBaseUrl }));
      }
      const syncScimGroupToStore = (grp: { id: string; displayName: string; members: Array<{ value: string }> }) => {
        const slug = grp.displayName
          .toLowerCase()
          .replace(/[^a-z0-9]+/g, '-')
          .replace(/^-|-$/g, '') || grp.id;
        const existing = engine.store.getGroup(grp.id, engine.orgId);
        const now = new Date().toISOString();
        engine.store.saveGroup({
          id: grp.id,
          orgId: engine.orgId,
          name: grp.displayName,
          slug,
          description: existing?.description ?? 'Synced via SCIM 2.0',
          memberUserIds: grp.members.map((m) => m.value),
          adminUserIds: existing?.adminUserIds ?? [],
          createdByUserId: existing?.createdByUserId ?? 'scim',
          createdAt: existing?.createdAt ?? now,
          updatedAt: now,
        });
      };
      if (pathname === '/scim/v2/Groups' && method === 'POST') {
        const bearer = extractBearer(req);
        const body = await readJson(req);
        const parsed = parseScimGroupPayload(body);
        const created = engine.identity.createScimGroup(bearer, parsed);
        syncScimGroupToStore(created);
        for (const scimU of engine.identity.listScimUsers()) {
          const local = engine.store.getUser(scimU.id, engine.orgId);
          if (local) engine.store.upsertUser({ ...local, groups: scimU.groups });
        }
        engine.persistScimState();
        return sendScimJson(201, buildScimGroupResource(created, scimBaseUrl));
      }
      const scimGroupMatch = pathname.match(/^\/scim\/v2\/Groups\/([^/]+)$/);
      if (scimGroupMatch && method === 'GET') {
        const bearer = extractBearer(req);
        const gid = decodeURIComponent(scimGroupMatch[1]!);
        const grp = engine.identity.getScimGroup(bearer, gid);
        if (!grp) return sendScimJson(404, buildScimError(404, `SCIM group not found: ${gid}`));
        return sendScimJson(200, buildScimGroupResource(grp, scimBaseUrl));
      }
      if (scimGroupMatch && method === 'PUT') {
        const bearer = extractBearer(req);
        const gid = decodeURIComponent(scimGroupMatch[1]!);
        const body = await readJson(req);
        const parsed = parseScimGroupPayload(body, gid);
        const replaced = engine.identity.replaceScimGroup(bearer, gid, parsed);
        syncScimGroupToStore(replaced);
        for (const scimU of engine.identity.listScimUsers()) {
          const local = engine.store.getUser(scimU.id, engine.orgId);
          if (local) engine.store.upsertUser({ ...local, groups: scimU.groups });
        }
        engine.persistScimState();
        return sendScimJson(200, buildScimGroupResource(replaced, scimBaseUrl));
      }
      if (scimGroupMatch && method === 'PATCH') {
        const bearer = extractBearer(req);
        const gid = decodeURIComponent(scimGroupMatch[1]!);
        const body = (await readJson(req)) as unknown as ScimPatchRequest;
        const patched = engine.identity.patchScimGroup(bearer, gid, body);
        syncScimGroupToStore(patched);
        for (const scimU of engine.identity.listScimUsers()) {
          const local = engine.store.getUser(scimU.id, engine.orgId);
          if (local) engine.store.upsertUser({ ...local, groups: scimU.groups });
        }
        engine.persistScimState();
        return sendScimJson(200, buildScimGroupResource(patched, scimBaseUrl));
      }
      if (scimGroupMatch && method === 'DELETE') {
        const bearer = extractBearer(req);
        const gid = decodeURIComponent(scimGroupMatch[1]!);
        const deleted = engine.identity.deleteScimGroup(bearer, gid);
        if (deleted.deleted) {
          engine.store.deleteGroup(engine.orgId, gid);
        }
        for (const scimU of engine.identity.listScimUsers()) {
          const local = engine.store.getUser(scimU.id, engine.orgId);
          if (local) engine.store.upsertUser({ ...local, groups: scimU.groups });
        }
        engine.persistScimState();
        if (!deleted.deleted) return sendScimJson(404, buildScimError(404, `SCIM group not found: ${gid}`));
        res.writeHead(204);
        res.end();
        return;
      }

      const orgPrefix = `/api/v1/orgs/${engine.orgId}`;
      const orgPrefixRe = orgPrefix.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

      // 3. Signed Slack, Teams, Email, Telegram & WhatsApp Bridge Webhooks (rate-limited + signature-authenticated, fail-closed)
      const enforceBridgeWebhookRateLimit = (kind: string, bridgeId: string): boolean => {
        const ip = getClientIp(req);
        if (!checkWebhookRateLimit(`bridge:${kind}:${bridgeId}:${ip}`, 120)) {
          sendJson(res, 429, {
            error: 'rate_limited',
            detail: 'Too many webhook requests for this bridge. Try again shortly.',
          });
          return false;
        }
        return true;
      };

      const slackEventsMatch = pathname.match(new RegExp(`^${orgPrefixRe}/bridges/slack/([^/]+)/events$`));
      if (slackEventsMatch && method === 'POST') {
        const bridgeId = decodeURIComponent(slackEventsMatch[1]!);
        if (!enforceBridgeWebhookRateLimit('slack_events', bridgeId)) return;
        const rawBody = await readRawBody(req);
        const result = await engine.bridges.handleSlackEventsWebhook(bridgeId, rawBody, req.headers);
        return sendJson(res, result.status, result.body);
      }

      const slackInteractMatch = pathname.match(new RegExp(`^${orgPrefixRe}/bridges/slack/([^/]+)/interactions$`));
      if (slackInteractMatch && method === 'POST') {
        const bridgeId = decodeURIComponent(slackInteractMatch[1]!);
        if (!enforceBridgeWebhookRateLimit('slack_interactions', bridgeId)) return;
        const rawBody = await readRawBody(req);
        const result = await engine.bridges.handleSlackInteractionWebhook(bridgeId, rawBody, req.headers);
        return sendJson(res, result.status, result.body);
      }

      const teamsMsgMatch = pathname.match(new RegExp(`^${orgPrefixRe}/bridges/teams/([^/]+)/messages$`));
      if (teamsMsgMatch && method === 'POST') {
        const bridgeId = decodeURIComponent(teamsMsgMatch[1]!);
        if (!enforceBridgeWebhookRateLimit('teams', bridgeId)) return;
        const rawBody = await readRawBody(req);
        const result = await engine.bridges.handleTeamsActivityWebhook(bridgeId, rawBody, req.headers);
        return sendJson(res, result.status, result.body);
      }

      const emailInboundMatch = pathname.match(new RegExp(`^${orgPrefixRe}/bridges/email/([^/]+)/inbound$`));
      if (emailInboundMatch && method === 'POST') {
        const bridgeId = decodeURIComponent(emailInboundMatch[1]!);
        if (!enforceBridgeWebhookRateLimit('email', bridgeId)) return;
        const rawBody = await readRawBody(req);
        const result = await engine.bridges.handleEmailInbound(bridgeId, rawBody, req.headers);
        return sendJson(res, result.status, result.body);
      }

      const telegramWebhookMatch = pathname.match(new RegExp(`^${orgPrefixRe}/bridges/telegram/([^/]+)/webhook$`));
      if (telegramWebhookMatch && method === 'POST') {
        const bridgeId = decodeURIComponent(telegramWebhookMatch[1]!);
        if (!enforceBridgeWebhookRateLimit('telegram', bridgeId)) return;
        const rawBody = await readRawBody(req);
        const result = await engine.bridges.handleTelegramWebhook(bridgeId, rawBody, req.headers);
        return sendJson(res, result.status, result.body);
      }

      const whatsappWebhookMatch = pathname.match(new RegExp(`^${orgPrefixRe}/bridges/whatsapp/([^/]+)/webhook$`));
      if (whatsappWebhookMatch && (method === 'GET' || method === 'POST')) {
        const bridgeId = decodeURIComponent(whatsappWebhookMatch[1]!);
        if (!enforceBridgeWebhookRateLimit('whatsapp', bridgeId)) return;
        const rawBody = method === 'POST' ? await readRawBody(req) : '';
        const query: Record<string, string | undefined> = {};
        for (const [k, v] of url.searchParams.entries()) query[k] = v;
        const result = await engine.bridges.handleWhatsAppWebhook(bridgeId, rawBody, req.headers, query);
        if (method === 'GET' && result.status === 200 && typeof result.body.challenge === 'string') {
          res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
          res.end(result.body.challenge);
          return;
        }
        return sendJson(res, result.status, result.body);
      }

      // 3b. Signed Webhook Routine Trigger (HMAC-SHA256 or shared webhook secret, fail-closed, arms Priority-50)
      const routineWebhookMatch = pathname.match(new RegExp(`^${orgPrefixRe}/webhooks/routines/([^/]+)$`));
      if (routineWebhookMatch && method === 'POST') {
        const rid = decodeURIComponent(routineWebhookMatch[1]!);
        const webhookIp = getClientIp(req);
        if (!checkWebhookRateLimit(`wh:${rid}:${webhookIp}`, 60)) {
          return sendJson(res, 429, {
            error: 'rate_limited',
            detail: 'Too many webhook invocations for this routine. Try again shortly.',
          });
        }
        const rawBody = await readRawBody(req);
        const secretHeader =
          typeof req.headers['x-webhook-secret'] === 'string'
            ? req.headers['x-webhook-secret']
            : typeof req.headers['x-grantbound-webhook-secret'] === 'string'
              ? req.headers['x-grantbound-webhook-secret']
              : undefined;
        const signatureHeader =
          typeof req.headers['x-hub-signature-256'] === 'string'
            ? req.headers['x-hub-signature-256']
            : typeof req.headers['x-grantbound-signature-256'] === 'string'
              ? req.headers['x-grantbound-signature-256']
              : typeof req.headers['x-grantbound-signature'] === 'string'
                ? req.headers['x-grantbound-signature']
                : undefined;
        const verified = engine.routines.verifyWebhookAuth(rid, {
          rawBody,
          secretHeader,
          signatureHeader,
        });
        if (!verified) {
          return sendJson(res, 401, {
            error: 'invalid_webhook_auth',
            detail: 'Valid X-Webhook-Secret or X-Hub-Signature-256 header is required.',
          });
        }
        const result = await engine.routines.fireRoutine(rid, rawBody);
        return sendJson(res, 200, result);
      }

      // 4. Static Web UI & PWA Assets (GET/HEAD only, non-API/SCIM/MCP paths, async LRU + ETag + gzip)
      const isApiOrMcpRoute =
        pathname.startsWith('/api/') || pathname.startsWith('/scim/') || pathname === '/mcp';
      if (!isApiOrMcpRoute && staticRoot && (method === 'GET' || method === 'HEAD')) {
        const serveCachedFile = async (realPath: string, rel: string) => {
          const asset = await loadStaticAssetAsync(realPath);
          appendVaryHeader(res, 'Accept-Encoding');
          const headers: Record<string, string> = {
            'Content-Type': asset.mime,
            ETag: asset.etag,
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
          const st = await stat(realCandidate);
          if (realCandidate.startsWith(staticRoot + sep) && st.isFile()) {
            await serveCachedFile(realCandidate, rel);
            return;
          }
        }
        // Return 404 (never 200 index.html) for missing static assets/chunks
        if (rel.startsWith('assets/') || STATIC_ASSET_EXTS.has(extname(rel).toLowerCase())) {
          res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
          res.end('Not found');
          return;
        }
        const indexHtml = join(staticRoot, 'index.html');
        if (existsSync(indexHtml)) {
          const realIndex = realpathSync(indexHtml);
          if (realIndex.startsWith(staticRoot + sep)) {
            await serveCachedFile(realIndex, 'index.html');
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
      const isSamlAcsCallback = new RegExp(`^${orgPrefixRe}/auth/saml/[^/]+/acs$`).test(pathname);

      // M-6: Hardened CSRF protection for cookie-authenticated state-changing requests
      if (isStateChanging && authCtx.viaCookie && !isSamlAcsCallback) {
        const secFetchSite =
          typeof req.headers['sec-fetch-site'] === 'string'
            ? req.headers['sec-fetch-site'].trim().toLowerCase()
            : undefined;
        // Require strictly same-origin or direct navigation ('none') whenever Sec-Fetch-Site is provided (blocks cross-site AND same-site subdomain attacks)
        if (secFetchSite && secFetchSite !== 'same-origin' && secFetchSite !== 'none') {
          return sendJson(res, 403, { error: 'csrf_cross_site_denied', detail: 'Cross-site or same-site request blocked.' });
        }
        if (originHeader && !isOriginAllowed(originHeader, req, isHttpsReq)) {
          return sendJson(res, 403, { error: 'csrf_origin_denied', detail: 'Cross-origin request blocked.' });
        }
        // Block CORS-safelisted simple-request form/text Content-Types and require application/json when sending a body
        const rawCt = typeof req.headers['content-type'] === 'string' ? req.headers['content-type'].trim().toLowerCase() : '';
        const ctMediaType = rawCt.split(';')[0]?.trim() ?? '';
        const contentLenHeader = req.headers['content-length'];
        const hasBody =
          (typeof contentLenHeader === 'string' && Number(contentLenHeader) > 0) ||
          typeof req.headers['transfer-encoding'] === 'string';
        if (
          ctMediaType === 'application/x-www-form-urlencoded' ||
          ctMediaType === 'text/plain' ||
          ctMediaType === 'multipart/form-data' ||
          (hasBody && ctMediaType !== 'application/json')
        ) {
          return sendJson(res, 415, {
            error: 'csrf_content_type_denied',
            detail: 'Cookie-authenticated mutations require Content-Type: application/json.',
          });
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
        if (engine.kernel.canReadOrgAudit(u)) return true;
        if (ev.actorId === u.id) return true;
        if (ev.channelId) return visibleChannelIds.has(ev.channelId);
        // Bot-level / automated event with no channel: allow only for accessible bots & non-personal triggers
        return Boolean(ev.botId && visibleBotIds.has(ev.botId) && ev.initiatorKind !== 'person');
      };

      // --- PUBLIC AUTH & OIDC SSO ENDPOINTS ---
      if (pathname === `${orgPrefix}/auth/me` && method === 'GET') {
        const users = engine.store.listUsers(engine.orgId);
        return sendJson(res, 200, {
          authenticated: Boolean(authCtx.user),
          hasUsers: users.length > 0,
          setupTokenRequired: Boolean(process.env.GRANTBOUND_SETUP_TOKEN?.trim()),
          user: authCtx.user,
          idpProviders: engine.identity.listProviders(engine.orgId).map((p) => ({
            id: p.id,
            name: p.name,
            protocol: p.protocol,
            emailDomains: p.emailDomains,
          })),
        });
      }

      // OIDC Authorization Code + PKCE SSO Login Start (H-12: binds state to short-lived HttpOnly SameSite=Lax browser cookie)
      const OIDC_STATE_COOKIE_NAME = 'gb_oidc_state';
      const buildOidcStateCookie = (stateVal: string, maxAgeSec: number): string => {
        const parts = [
          `${OIDC_STATE_COOKIE_NAME}=${encodeURIComponent(stateVal)}`,
          'Path=/',
          'HttpOnly',
          'SameSite=Lax',
          `Max-Age=${maxAgeSec}`,
        ];
        if (isHttpsReq) parts.push('Secure');
        return parts.join('; ');
      };

      const oidcStartMatch = pathname.match(new RegExp(`^${orgPrefixRe}/auth/oidc/([^/]+)/start$`));
      if (oidcStartMatch && method === 'GET') {
        const providerId = decodeURIComponent(oidcStartMatch[1]!);
        const redirectUri = `${publicOrigin}${orgPrefix}/auth/oidc/${encodeURIComponent(providerId)}/callback`;
        const started = await engine.identity.startOidcLogin(providerId, redirectUri);
        saveOidcState(started.state, {
          providerId,
          redirectUri,
          codeVerifier: started.codeVerifier,
          nonce: started.nonce,
        });
        res.writeHead(302, {
          Location: started.authorizationUrl,
          'Set-Cookie': buildOidcStateCookie(started.state, 600),
        });
        res.end();
        return;
      }

      // OIDC Authorization Code + PKCE SSO Callback (JWKS RS256/ES256 verified + cookie-bound state anti-login-CSRF)
      const oidcCbMatch = pathname.match(new RegExp(`^${orgPrefixRe}/auth/oidc/([^/]+)/callback$`));
      if (oidcCbMatch && method === 'GET') {
        const providerId = decodeURIComponent(oidcCbMatch[1]!);
        const code = url.searchParams.get('code') ?? '';
        const state = url.searchParams.get('state') ?? '';
        if (!code || !state) {
          return sendJson(res, 400, { error: 'oidc_invalid_callback', detail: 'Missing code or state parameter.' });
        }
        const cookies = parseCookies(req.headers.cookie);
        const cookieState = cookies[OIDC_STATE_COOKIE_NAME] ?? '';
        if (!cookieState || !safeEqualUtf8(cookieState, state)) {
          return sendJson(res, 400, {
            error: 'oidc_state_cookie_mismatch',
            detail: 'OIDC login state cookie is missing or does not match the callback state.',
          });
        }
        const pending = consumeOidcState(state, providerId);
        if (!pending) {
          return sendJson(res, 400, { error: 'oidc_invalid_state', detail: 'Invalid or expired OIDC state parameter.' });
        }
        const claims = await engine.identity.completeOidcCallback({
          providerId,
          code,
          redirectUri: pending.redirectUri,
          codeVerifier: pending.codeVerifier,
          expectedNonce: pending.nonce,
        });
        let user = engine.store.getUserByEmail(engine.orgId, claims.email);
        if (!user) {
          // JIT provision verified SSO user as standard workspace member
          user = engine.createUser({
            displayName: claims.name,
            email: claims.email,
            roles: ['member'],
            groups: claims.groups && claims.groups.length > 0 ? claims.groups : ['all-employees'],
          });
        } else if (!user.active) {
          return sendJson(res, 403, { error: 'account_deactivated', detail: 'Account is deactivated.' });
        }
        const setCookie = issueSessionCookie(user.id);
        engine.store.appendAuditEvent({
          orgId: engine.orgId,
          actorId: user.id,
          initiatorKind: 'person',
          credentialKind: 'sso_session',
          guardrailTriggered: false,
          capability: 'auth.oidc_login',
          decision: 'allowed',
          summary: `${user.displayName} signed in via OIDC (${providerId})`,
        });
        res.writeHead(302, {
          Location: '/',
          'Set-Cookie': [setCookie, buildOidcStateCookie('', 0)],
        });
        res.end();
        return;
      }

      // SAML 2.0 SP Metadata XML
      const samlMetaMatch = pathname.match(new RegExp(`^${orgPrefixRe}/auth/saml/([^/]+)/metadata$`));
      if (samlMetaMatch && method === 'GET') {
        const providerId = decodeURIComponent(samlMetaMatch[1]!);
        const acsUrl = `${publicOrigin}${orgPrefix}/auth/saml/${encodeURIComponent(providerId)}/acs`;
        const xml = engine.identity.getSamlSpMetadata(engine.orgId, providerId, acsUrl);
        res.writeHead(200, { 'Content-Type': 'application/samlmetadata+xml; charset=utf-8' });
        res.end(xml);
        return;
      }

      // SAML 2.0 SP-Initiated Login Redirect (HTTP-Redirect AuthnRequest)
      const samlLoginMatch = pathname.match(new RegExp(`^${orgPrefixRe}/auth/saml/([^/]+)/login$`));
      if (samlLoginMatch && method === 'GET') {
        const providerId = decodeURIComponent(samlLoginMatch[1]!);
        const acsUrl = `${publicOrigin}${orgPrefix}/auth/saml/${encodeURIComponent(providerId)}/acs`;
        const relayState = url.searchParams.get('relayState') || undefined;
        const started = engine.identity.startSamlLogin(engine.orgId, providerId, acsUrl, relayState);
        res.writeHead(302, { Location: started.redirectUrl });
        res.end();
        return;
      }

      // SAML 2.0 Assertion Consumer Service (HTTP-POST XMLDSig + XSW + Replay verified)
      const samlAcsMatch = pathname.match(new RegExp(`^${orgPrefixRe}/auth/saml/([^/]+)/acs$`));
      if (samlAcsMatch && method === 'POST') {
        const providerId = decodeURIComponent(samlAcsMatch[1]!);
        const rawBody = await readRawBody(req);
        const ct = String(req.headers['content-type'] ?? '').toLowerCase();
        let samlResponse = '';
        let expectedInResponseTo: string | undefined;
        if (ct.includes('application/json')) {
          const parsed = JSON.parse(rawBody || '{}') as Record<string, unknown>;
          samlResponse = String(parsed.SAMLResponse ?? parsed.samlResponse ?? '');
          expectedInResponseTo = parsed.inResponseTo ? String(parsed.inResponseTo) : undefined;
        } else {
          const form = new URLSearchParams(rawBody);
          samlResponse = form.get('SAMLResponse') ?? '';
        }
        if (!samlResponse) {
          return sendJson(res, 400, { error: 'saml_missing_response', detail: 'SAMLResponse payload is required.' });
        }
        const acsUrl = `${publicOrigin}${orgPrefix}/auth/saml/${encodeURIComponent(providerId)}/acs`;
        const claims = engine.identity.verifySamlResponse({
          providerId,
          samlResponse,
          expectedDestination: acsUrl,
          expectedInResponseTo,
        });
        let user = engine.store.getUserByEmail(engine.orgId, claims.email);
        if (!user) {
          user = engine.createUser({
            displayName: claims.name,
            email: claims.email,
            roles: ['member'],
            groups: claims.groups && claims.groups.length > 0 ? claims.groups : ['all-employees'],
          });
        } else if (!user.active) {
          return sendJson(res, 403, { error: 'account_deactivated', detail: 'Account is deactivated.' });
        }
        const setCookie = issueSessionCookie(user.id);
        engine.store.appendAuditEvent({
          orgId: engine.orgId,
          actorId: user.id,
          initiatorKind: 'person',
          credentialKind: 'sso_session',
          guardrailTriggered: false,
          capability: 'auth.saml_login',
          decision: 'allowed',
          summary: `${user.displayName} signed in via SAML 2.0 (${providerId})`,
        });
        const wantsJson = String(req.headers.accept ?? '').includes('application/json');
        if (wantsJson) {
          res.writeHead(200, {
            'Content-Type': 'application/json; charset=utf-8',
            'Set-Cookie': setCookie,
          });
          res.end(JSON.stringify({ ok: true, user: { id: user.id, email: user.email, displayName: user.displayName, roles: user.roles } }));
          return;
        }
        res.writeHead(302, {
          Location: '/',
          'Set-Cookie': setCookie,
        });
        res.end();
        return;
      }

      // Connector OAuth2 PKCE Callback (session-authenticated browser redirect bound to initiating user)
      if (pathname === `${orgPrefix}/connectors/oauth/callback` && method === 'GET') {
        if (!authCtx.user) {
          return sendJson(res, 401, {
            error: 'unauthenticated',
            detail: 'An active authenticated session is required to complete connector OAuth.',
          });
        }
        const code = url.searchParams.get('code') ?? '';
        const state = url.searchParams.get('state') ?? '';
        if (!code || !state) {
          return sendJson(res, 400, { error: 'oauth_invalid_callback', detail: 'Missing code or state parameter.' });
        }
        const result = await engine.completeConnectorOAuth({
          state,
          code,
          expectedUserId: authCtx.user.id,
        });
        const wantsJson = String(req.headers.accept ?? '').includes('application/json');
        if (wantsJson) {
          return sendJson(res, 200, { connected: true, ...result });
        }
        res.writeHead(302, { Location: '/?tab=apps&oauth=connected' });
        res.end();
        return;
      }

      if (pathname === `${orgPrefix}/auth/login` && method === 'POST') {
        const body = await readJson(req);
        const email = String(body.email ?? '').trim().toLowerCase();
        const password = String(body.password ?? '');
        if (!email || !password) {
          return sendJson(res, 400, { error: 'validation_error', detail: 'Email and password are required.' });
        }

        const clientIp = getClientIp(req);
        const ipKey = `ip:${clientIp}`;
        const ipEmailKey = `ip_email:${clientIp}:${email}`;
        const globalEmailKey = `email:${email}`;
        // Per-(IP, email) & per-IP limits block brute-force without allowing a single remote attacker to lock out
        // a valid user on another IP (global email ceiling is intentionally higher: 3x).
        if (
          !checkRateLimit(ipKey) ||
          !checkRateLimit(ipEmailKey) ||
          !checkRateLimit(globalEmailKey, LOGIN_MAX_FAILURES * 3)
        ) {
          return sendJson(res, 429, { error: 'rate_limited', detail: 'Too many failed login attempts. Try again later.' });
        }

        const user = engine.store.getUserByEmail(engine.orgId, email);
        if (!user) {
          await verifyPasswordDummyAsync(password);
          recordLoginFailure(ipKey);
          recordLoginFailure(ipEmailKey);
          recordLoginFailure(globalEmailKey);
          return sendJson(res, 401, { error: 'invalid_credentials', detail: 'Invalid email or password.' });
        }

        const storedHash = engine.store.getUserPasswordHash(user.id);
        if (!storedHash) {
          // Fail closed: accounts without a password hash cannot be enrolled passwordlessly
          await verifyPasswordDummyAsync(password);
          recordLoginFailure(ipKey);
          recordLoginFailure(ipEmailKey);
          recordLoginFailure(globalEmailKey);
          return sendJson(res, 401, { error: 'invalid_credentials', detail: 'Invalid email or password.' });
        }

        if (!(await verifyPasswordAsync(password, storedHash))) {
          recordLoginFailure(ipKey);
          recordLoginFailure(ipEmailKey);
          recordLoginFailure(globalEmailKey);
          return sendJson(res, 401, { error: 'invalid_credentials', detail: 'Invalid email or password.' });
        }

        if (!user.active) {
          return sendJson(res, 403, {
            error: 'account_deactivated',
            detail: 'This account has been deactivated. Contact a workspace admin.',
          });
        }

        clearLoginFailures(ipKey);
        clearLoginFailures(ipEmailKey);
        clearLoginFailures(globalEmailKey);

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
        const bearerTok = extractBearer(req);
        if (bearerTok) {
          engine.store.deleteSessionByTokenHash(hashSessionToken(bearerTok));
        }
        res.writeHead(200, {
          'Content-Type': 'application/json; charset=utf-8',
          'Set-Cookie': buildClearSessionCookie(isHttpsReq),
        });
        res.end(JSON.stringify({ ok: true }));
        return;
      }

      const verifyBootstrapSetupToken = (body?: Record<string, unknown>): boolean => {
        const requiredSetupToken = process.env.GRANTBOUND_SETUP_TOKEN?.trim();
        if (!requiredSetupToken) return true;
        const headerTok =
          typeof req.headers['x-grantbound-setup-token'] === 'string'
            ? req.headers['x-grantbound-setup-token'].trim()
            : typeof req.headers['x-setup-token'] === 'string'
              ? req.headers['x-setup-token'].trim()
              : '';
        const providedSetupToken = headerTok || (typeof body?.setupToken === 'string' ? body.setupToken.trim() : '');
        return safeEqualUtf8(providedSetupToken, requiredSetupToken);
      };

      // First-Run SetupWizard Model Probes ONLY while zero users exist (bootstrap phase)
      if (engine.store.listUsers(engine.orgId).length === 0) {
        if (pathname === `${orgPrefix}/models/detect-local` && method === 'GET') {
          if (!verifyBootstrapSetupToken()) {
            return sendJson(res, 403, {
              error: 'setup_token_required',
              detail: 'Valid X-Grantbound-Setup-Token or X-Setup-Token header is required during initial setup.',
            });
          }
          const detected = await detectLocalProviders();
          return sendJson(res, 200, detected);
        }
        if (pathname === `${orgPrefix}/models/test` && method === 'POST') {
          if (!checkWebhookRateLimit(`bootstrap_model_test:${getClientIp(req)}`, 20)) {
            return sendJson(res, 429, { error: 'rate_limited', detail: 'Too many bootstrap model probes. Try again shortly.' });
          }
          const body = await readJson(req);
          if (!verifyBootstrapSetupToken(body)) {
            return sendJson(res, 403, {
              error: 'setup_token_required',
              detail: 'Valid X-Grantbound-Setup-Token or X-Setup-Token header is required during initial setup.',
            });
          }
          const provider = String(body.provider ?? 'openai-compat') as ModelProviderKind;
          const baseUrl = body.baseUrl ? String(body.baseUrl).trim() : undefined;
          // H-1: Never permit arbitrary SSRF or private VPC probing during unauthenticated bootstrap
          if (baseUrl) {
            const isLocalBootstrapProvider =
              provider === 'ollama' ||
              provider === 'vllm' ||
              provider === 'mlx' ||
              provider === 'openai-compat';
            await assertSafeOutboundUrl(baseUrl, {
              allowHttpLoopback: isLocalBootstrapProvider,
              allowPrivateVpc: false,
            });
          }
          const result = await engine.testModelEndpoint({
            provider,
            model: String(body.model ?? ''),
            baseUrl,
            apiKey: body.apiKey ? String(body.apiKey) : undefined,
            sovereignVpcOnly: body.sovereignVpcOnly !== undefined ? Boolean(body.sovereignVpcOnly) : undefined,
            allowAmbientCredentials: false,
          });
          return sendJson(res, 200, result);
        }
      }

      // First-Owner/Admin Bootstrap ONLY when zero users exist in the org (re-checked after async body read to close race)
      if (pathname === `${orgPrefix}/users` && method === 'POST' && engine.store.listUsers(engine.orgId).length === 0) {
        const body = await readJson(req);
        if (engine.store.listUsers(engine.orgId).length > 0) {
          return sendJson(res, 409, { error: 'already_bootstrapped', detail: 'Initial workspace admin already exists.' });
        }
        if (!verifyBootstrapSetupToken(body)) {
          return sendJson(res, 403, {
            error: 'setup_token_required',
            detail: 'Valid X-Setup-Token header or setupToken is required to bootstrap the initial workspace admin.',
          });
        }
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
        const groups = Array.isArray(body.groups) ? (body.groups as string[]) : ['all-employees', 'approvers'];
        const user = engine.createUser({
          displayName,
          email,
          roles: ['owner', 'admin', 'member'],
          groups,
        });
        engine.store.setUserPasswordHash(user.id, await hashPasswordAsync(password));
        // Sync initial owner into default groups so Teams & Groups shows accurate membership
        for (const gSlug of user.groups) {
          const grp = engine.store.getGroup(gSlug, engine.orgId);
          if (grp) {
            const nextMembers = grp.memberUserIds.includes(user.id) ? grp.memberUserIds : [...grp.memberUserIds, user.id];
            const nextAdmins = grp.adminUserIds.includes(user.id) ? grp.adminUserIds : [...grp.adminUserIds, user.id];
            engine.store.saveGroup({ ...grp, memberUserIds: nextMembers, adminUserIds: nextAdmins, updatedAt: new Date().toISOString() });
          }
        }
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
      const isOwner = engine.kernel.isOwner(sessionUser);
      const isAdmin = engine.kernel.isOrgAdmin(sessionUser);
      const isSecurityAdmin = engine.kernel.isSecurityAdmin(sessionUser);
      const canReadOrgAudit = engine.kernel.canReadOrgAudit(sessionUser);
      const canManageGroups = engine.kernel.canManageGroups(sessionUser);
      const canWriteWorkspace = engine.kernel.canWriteWorkspace(sessionUser);

      // Native MCP Server over HTTP (JSON-RPC 2.0 behind session auth + Grantbound RBAC)
      if (pathname === '/mcp' && method === 'POST') {
        const body = (await readJson(req)) as unknown as JsonRpcRequest;
        const rpcResponse = await handleMcpJsonRpc(engine, body, {
          actorUser: sessionUser,
          tokenHash: authCtx.tokenHash,
          publicOrigin,
        });
        if (!rpcResponse) {
          res.writeHead(204);
          res.end();
          return;
        }
        return sendJson(res, 200, rpcResponse);
      }

      // SSE realtime stream with Last-Event-ID replay, live auth/revocation checks, AG-UI auth cache, and 20s heartbeat
      if (pathname === `${orgPrefix}/events` && method === 'GET') {
        const channelId = url.searchParams.get('channelId') ?? '*';
        const initialChannels = engine.store.listChannelsForUser(engine.orgId, sessionUser.id);
        if (channelId !== '*' && !isSecurityAdmin && !initialChannels.some((c) => c.id === channelId)) {
          return sendJson(res, 403, { error: 'forbidden', detail: 'You do not have access to this channel stream.' });
        }

        // Per-connection auth/membership cache eliminates O(events * clients) SQLite query storms during AG-UI streaming,
        // while still verifying live on every non-streaming security event and closing immediately on user_revoked.
        let cachedUser: WorkforceUser | undefined = sessionUser;
        let cachedUserAt = Date.now();
        const channelMemberCache = new Map<string, { allowed: boolean; at: number }>();

        const getFreshUser = (forceLive: boolean): WorkforceUser | undefined => {
          const now = Date.now();
          if (!forceLive && cachedUser && now - cachedUserAt < 1_500) return cachedUser;
          cachedUser = engine.store.getUser(sessionUser.id, engine.orgId);
          cachedUserAt = now;
          return cachedUser;
        };

        const isChannelVisibleCached = (cid: string, liveUser: WorkforceUser, forceLive: boolean): boolean => {
          if (engine.kernel.isSecurityAdmin(liveUser)) return true;
          const now = Date.now();
          const hit = channelMemberCache.get(cid);
          if (!forceLive && hit && now - hit.at < 1_500) return hit.allowed;
          const liveChannel = engine.store.getChannel(cid, engine.orgId);
          const allowed = Boolean(liveChannel && engine.evaluateChannelAccess(liveUser, liveChannel).canRead);
          channelMemberCache.set(cid, { allowed, at: now });
          return allowed;
        };

        const filterAndProjectEvent = (ev: { seq: number; type: string; channelId: string; payload: Record<string, unknown> }) => {
          const isHighFreqStream = ev.type === 'agui_event';
          const liveUser = getFreshUser(!isHighFreqStream);
          if (!liveUser || !liveUser.active) {
            return 'REVOKE_STREAM' as const;
          }
          const liveIsSecurityAdmin = engine.kernel.isSecurityAdmin(liveUser);

          if (ev.channelId !== '*' && !isChannelVisibleCached(ev.channelId, liveUser, !isHighFreqStream)) return null;
          if (ev.channelId === '*' && !liveIsSecurityAdmin) {
            if (
              ev.type === 'run_killed' ||
              ev.type === 'org_resumed' ||
              ev.type === 'group_updated' ||
              ev.type === 'visibility_updated'
            ) {
              // Org-wide operational updates safe for signed-in members
            } else if (ev.type === 'computer_updated') {
              const comp = ev.payload.computer as { scopeKey?: string; botId?: string } | undefined;
              const scopeKey = String(comp?.scopeKey ?? ev.payload.scopeKey ?? '');
              const botId = String(comp?.botId ?? ev.payload.botId ?? '');
              const bot = botId ? engine.store.getBot(botId, engine.orgId) : undefined;
              const scopeOk =
                scopeKey === `user_${liveUser.id}` ||
                (scopeKey.startsWith('channel_') && isChannelVisibleCached(scopeKey.slice('channel_'.length), liveUser, false));
              if (!scopeOk || (bot && !engine.store.canUserAccessBot(liveUser, bot))) return null;
            } else if (ev.type === 'workspace_archived' || ev.type === 'workspace_restored') {
              const scopeKey = String(ev.payload.scopeKey ?? '');
              const botId = String(ev.payload.botId ?? '');
              const bot = botId ? engine.store.getBot(botId, engine.orgId) : undefined;
              const scopeOk =
                scopeKey === `user_${liveUser.id}` ||
                (scopeKey.startsWith('channel_') && isChannelVisibleCached(scopeKey.slice('channel_'.length), liveUser, false));
              if (!scopeOk || (bot && !engine.store.canUserAccessBot(liveUser, bot))) return null;
            } else if (ev.type === 'checkpoint_reverted') {
              const botId = String(ev.payload.botId ?? '');
              const bot = botId ? engine.store.getBot(botId, engine.orgId) : undefined;
              if (!bot || !engine.store.canUserAccessBot(liveUser, bot)) return null;
            } else if (ev.type === 'skill_updated') {
              const skill = ev.payload.skill as { scope?: string; ownerUserId?: string; botId?: string } | undefined;
              if (skill) {
                if (skill.scope === 'org' || skill.ownerUserId === liveUser.id) {
                  // visible
                } else if (skill.scope === 'bot' && skill.botId) {
                  const bot = engine.store.getBot(skill.botId, engine.orgId);
                  if (!bot || !engine.store.canUserAccessBot(liveUser, bot)) return null;
                } else {
                  return null;
                }
              } else if (!ev.payload.deletedId) {
                return null;
              }
            } else if (ev.type === 'browser_login_updated') {
              const login = ev.payload.login as { ownerUserId?: string } | undefined;
              if (login) {
                if (login.ownerUserId !== liveUser.id) return null;
              } else if (!ev.payload.deletedId) {
                return null;
              }
            } else {
              return null;
            }
          }

          if (ev.type === 'approval_required' && ev.payload.approval && typeof ev.payload.approval === 'object') {
            const rawAp = ev.payload.approval as PendingApproval;
            const storedAp = engine.store.getPendingApproval(rawAp.requestId, engine.orgId);
            if (!storedAp) return null;
            const apMember = isChannelVisibleCached(storedAp.channelId, liveUser, true);
            if (!liveIsSecurityAdmin && storedAp.actorUserId !== liveUser.id && !apMember) {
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
          activeSseCleanups.delete(closeStream);
          for (const fn of cleanupFns) fn();
          if (!res.writableEnded) res.end();
        };
        activeSseCleanups.add(closeStream);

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
            safeWrite(`id: ${ev.seq}\nevent: user_revoked\ndata: ${JSON.stringify(ev)}\n\n`);
            closeStream();
            return;
          }
          if (ev.type === 'group_updated') {
            cachedUserAt = 0;
            channelMemberCache.clear();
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

      // Password change / admin reset (non-blocking scrypt + owner protection + session revocation)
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
        if (newPassword.length > 128) {
          return sendJson(res, 400, {
            error: 'password_too_long',
            detail: 'New password must be at most 128 characters.',
          });
        }
        const isSelf = targetUserId === sessionUser.id;
        if (!isSelf && !(await requireAdmin(res, sessionUser, 'cp.admin.users'))) {
          return;
        }
        const target = engine.store.getUser(targetUserId, engine.orgId);
        if (!target) return sendJson(res, 404, { error: 'user_not_found' });
        if (!isSelf) {
          // Only an Owner can reset another Owner's password
          engine.validateUserMutation({ actor: sessionUser, target });
        }
        if (isSelf) {
          const existingHash = engine.store.getUserPasswordHash(sessionUser.id);
          if (existingHash) {
            const currentPassword = String(body.currentPassword ?? '');
            if (!(await verifyPasswordAsync(currentPassword, existingHash))) {
              return sendJson(res, 401, { error: 'invalid_password', detail: 'Current password is incorrect.' });
            }
          } else if (!isAdmin) {
            const idp = engine.identity.resolveProviderForEmail(sessionUser.email);
            if (idp && idp.orgId === engine.orgId) {
              return sendJson(res, 403, {
                error: 'sso_only_account',
                detail: 'Local password cannot be self-enrolled for SSO-managed accounts. Contact an admin.',
              });
            }
          }
        }
        engine.store.setUserPasswordHash(target.id, await hashPasswordAsync(newPassword));
        if (isSelf && authCtx.tokenHash) {
          engine.store.deleteSessionsForUserExcept(target.id, authCtx.tokenHash);
        } else {
          engine.store.deleteSessionsForUser(target.id);
        }
        return sendJson(res, 200, { ok: true });
      }

      // Active Session Management (Self or Org Admin)
      const userSessionsMatch = pathname.match(new RegExp(`^${orgPrefixRe}/users/([^/]+)/sessions$`));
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
        if (uid !== sessionUser.id) {
          if (!(await requireAdmin(res, sessionUser, 'cp.admin.users'))) return;
          const target = engine.store.getUser(uid, engine.orgId);
          if (!target) return sendJson(res, 404, { error: 'user_not_found' });
          engine.validateUserMutation({ actor: sessionUser, target });
        }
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
        engine.store.appendAuditEvent({
          orgId: engine.orgId,
          actorId: sessionUser.id,
          initiatorKind: 'person',
          credentialKind: 'local_session',
          guardrailTriggered: false,
          capability: 'user.revoke_sessions',
          decision: 'allowed',
          summary: `${sessionUser.displayName} revoked sessions for user ${uid}${prefix ? ` (prefix ${prefix})` : ''}`,
        });
        return sendJson(res, 200, { revoked });
      }

      // Admin One-Click Full User Offboard
      const userOffboardMatch = pathname.match(new RegExp(`^${orgPrefixRe}/users/([^/]+)/offboard$`));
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
      const groupSingleMatch = pathname.match(new RegExp(`^${orgPrefixRe}/groups/([^/]+)$`));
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

      // Paginated, Filterable Audit Explorer Endpoint (supports date ranges, capability, and accurate non-auditor pagination)
      if (pathname === `${orgPrefix}/audit` && method === 'GET') {
        const limit = Math.max(1, Math.min(200, Number(url.searchParams.get('limit') ?? 50)));
        const beforeSeq = url.searchParams.get('beforeSeq') ? Number(url.searchParams.get('beforeSeq')) : undefined;
        const afterSeq = url.searchParams.get('afterSeq') ? Number(url.searchParams.get('afterSeq')) : undefined;
        const actorId = url.searchParams.get('actorId') || undefined;
        const botId = url.searchParams.get('botId') || undefined;
        const channelId = url.searchParams.get('channelId') || undefined;
        const capability = url.searchParams.get('capability') || undefined;
        const decision = url.searchParams.get('decision') || undefined;
        const initiatorKind = url.searchParams.get('initiatorKind') || undefined;
        const guardrailOnly = url.searchParams.get('guardrailOnly') === '1';
        const q = url.searchParams.get('q') || undefined;
        const from = url.searchParams.get('from') || undefined;
        const to = url.searchParams.get('to') || undefined;

        if (canReadOrgAudit) {
          const queried = engine.store.queryAuditEvents(engine.orgId, {
            actorId,
            botId,
            channelId,
            capability,
            decision,
            initiatorKind,
            guardrailOnly,
            q,
            from,
            to,
            beforeSeq,
            afterSeq,
            limit,
          });
          return sendJson(res, 200, queried, req);
        }

        // For non-auditor roles, scan forward in bounded DB chunks until we fill `limit` visible events or exhaust the log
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
        const collected: AuditEvent[] = [];
        let cursor = beforeSeq;
        let hasMoreDb = true;
        for (let pass = 0; pass < 10 && collected.length <= limit && hasMoreDb; pass++) {
          const page = engine.store.queryAuditEvents(engine.orgId, {
            actorId,
            botId,
            channelId,
            capability,
            decision,
            initiatorKind,
            guardrailOnly,
            q,
            from,
            to,
            beforeSeq: cursor,
            afterSeq,
            limit: 150,
          });
          for (const ev of page.events) {
            if (canUserSeeAuditEvent(sessionUser, ev, visibleBotIds, visibleChannelIds)) {
              collected.push(ev);
              if (collected.length > limit) break;
            }
          }
          hasMoreDb = page.hasMore;
          cursor = page.nextBeforeSeq;
        }
        const hasMore = collected.length > limit || hasMoreDb;
        const events = collected.slice(0, limit);
        return sendJson(
          res,
          200,
          {
            events,
            hasMore,
            nextBeforeSeq: events.length > 0 ? events[events.length - 1]!.seq : cursor,
          },
          req,
        );
      }

      // On-Demand Full Cryptographic Hash-Chain Verification (Admin / Security Admin / Auditor)
      if (pathname === `${orgPrefix}/audit/verify` && method === 'GET') {
        if (!canReadOrgAudit) {
          return sendJson(res, 403, { error: 'forbidden', detail: 'Hash-chain verification requires Admin, Security Admin, or Auditor role.' });
        }
        const auditChain = engine.store.verifyAuditChain(engine.orgId);
        return sendJson(res, 200, { auditChain });
      }

      // Aggregated workspace & governance state for UI bootstrap (strictly scoped + lightweight + gzipped)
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

        // Fetch ONLY active pending approvals (avoids loading unbounded historical resolved approvals on every /state poll)
        const allApprovals = engine.store.listActivePendingApprovals(engine.orgId);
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
        const routines = (
          isAdmin
            ? allRoutines
            : allRoutines.filter(
                (r) =>
                  r.ownerUserId === activeUser.id ||
                  (visibleBotIds.has(r.botId) && visibleChannelIds.has(r.channelId)),
              )
        ).map(({ webhookSecret, ...rest }) => ({ ...rest, hasWebhookSecret: Boolean(webhookSecret) }));

        // Omit large `previous_content` file blobs from /state checkpoints payload
        const allCheckpoints = engine.store.listCheckpointsSummary(engine.orgId, 40);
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

        // Wave 5: Tasks, Subagent Runs, Human Decisions & Watchtower Snapshot (strictly scoped to caller)
        const watchtower = engine.getWatchtowerSnapshot(activeUser.id);
        const readableChannelIds = new Set<string>([...visibleChannelIds]);
        for (const item of watchtower.workingForOthers) {
          if (item.canOpenThread) readableChannelIds.add(item.channelId);
        }
        const tasks = engine.store
          .listTasks(engine.orgId, 200)
          .filter((t) => t.createdByUserId === activeUser.id || readableChannelIds.has(t.channelId));
        const subagentRuns = engine.store
          .listSubagentRuns(engine.orgId, { limit: 200 })
          .filter((s) => s.actorUserId === activeUser.id || readableChannelIds.has(s.channelId));
        const decisions = engine.store
          .listHumanDecisions(engine.orgId)
          .filter((d) => d.actorUserId === activeUser.id || readableChannelIds.has(d.channelId));

        // Wave 6: Artifacts & Proactive Computer Takeover Requests (strictly scoped to caller)
        const artifacts = engine.listArtifactsForUser(activeUser.id, { limit: 200 });
        const takeoverRequests = engine.listComputerTakeoverRequestsForUser(activeUser.id);

        // Wave 7: Skills Registry & Zero-Exposure Browser Login Vault (metadata only)
        const skills = engine.listSkillsForUser(activeUser.id);
        const browserLogins = engine.listBrowserLoginsForUser(activeUser.id);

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

        return sendJson(
          res,
          200,
          {
            orgId: engine.orgId,
            orgFrozen: engine.killSwitch.isOrgFrozen(engine.orgId),
            activeUser,
            permissions: {
              isOwner,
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
            dlpStats: canReadOrgAudit
              ? engine.modelRouter.getDlpStats()
              : { totalRedactions: 0, byCategory: {}, rulesCount: 0 },
            usage,
            pushSubscribersCount: isAdmin ? pushSubscriptions.size : countUserPushSubscriptions(activeUser.id),
            userPushSubscribed: userHasPushSubscription(activeUser.id),
            activeRuns,
            bridges,
            workspaceRetention: engine.getWorkspaceRetentionPolicy(),
            workspaceArchives: engine.searchWorkspaceArchives(activeUser.id, { limit: 50 }),
            tasks,
            subagentRuns,
            decisions,
            watchtower,
            artifacts,
            takeoverRequests,
            skills,
            browserLogins,
          },
          req,
        );
      }

      // Add Teammate (Admin only via Grantbound policy + role/owner validation)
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
        engine.validateUserMutation({ actor: sessionUser, nextRoles: roles });
        const groups = Array.isArray(body.groups) ? (body.groups as string[]) : ['all-employees'];
        const user = engine.createUser({
          displayName,
          email,
          roles,
          groups,
        });
        if (password.length >= MIN_PASSWORD_LENGTH) {
          engine.store.setUserPasswordHash(user.id, await hashPasswordAsync(password));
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

      // Update User (Self may update displayName only; role/active/password/other-user requires Admin + owner validation)
      const userPatchMatch = pathname.match(new RegExp(`^${orgPrefixRe}/users/([^/]+)$`));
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
        const nextRoles = isAdmin && Array.isArray(body.roles) ? (body.roles as string[]) : undefined;
        const nextActive = isAdmin && body.active !== undefined ? Boolean(body.active) : undefined;
        if (!isSelf || touchesPrivilegedFields) {
          engine.validateUserMutation({
            actor: sessionUser,
            target: existing,
            nextRoles,
            nextActive,
          });
        }
        const updated = {
          ...existing,
          displayName: body.displayName !== undefined ? String(body.displayName).trim() || existing.displayName : existing.displayName,
          email: isAdmin && body.email !== undefined ? String(body.email).trim() || existing.email : existing.email,
          roles: nextRoles ?? existing.roles,
          groups: isAdmin && Array.isArray(body.groups) ? (body.groups as string[]) : existing.groups,
          active: nextActive ?? existing.active,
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
          engine.store.setUserPasswordHash(updated.id, await hashPasswordAsync(body.password));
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
          runtimeKind: body.runtimeKind === 'remote_agui' ? 'remote_agui' : 'native',
          remoteAguiConfig:
            body.remoteAguiConfig && typeof body.remoteAguiConfig === 'object'
              ? (body.remoteAguiConfig as import('./types.js').RemoteAguiConfig)
              : undefined,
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
      const yamlMatch = pathname.match(new RegExp(`^${orgPrefixRe}/bots/([^/]+)/yaml$`));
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
      const shareMatch = pathname.match(new RegExp(`^${orgPrefixRe}/bots/([^/]+)/share$`));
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
      const shareRevokeMatch = pathname.match(new RegExp(`^${orgPrefixRe}/bots/([^/]+)/shares/([^/]+)$`));
      if (shareRevokeMatch && method === 'DELETE') {
        const removed = engine.revokeBotShare(decodeURIComponent(shareRevokeMatch[2]!), sessionUser.id);
        return sendJson(res, 200, { removed });
      }

      // Update / Delete Bot
      const botSingleMatch = pathname.match(new RegExp(`^${orgPrefixRe}/bots/([^/]+)$`));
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
          runtimeKind:
            body.runtimeKind === 'remote_agui' || body.runtimeKind === 'native' ? body.runtimeKind : undefined,
          remoteAguiConfig:
            body.remoteAguiConfig === null
              ? null
              : body.remoteAguiConfig && typeof body.remoteAguiConfig === 'object'
                ? (body.remoteAguiConfig as import('./types.js').RemoteAguiConfig)
                : undefined,
        });
        return sendJson(res, 200, { bot });
      }
      if (botSingleMatch && method === 'DELETE') {
        const botId = decodeURIComponent(botSingleMatch[1]!);
        const removed = engine.deleteBot(botId, sessionUser.id);
        return sendJson(res, 200, { removed });
      }

      // Kill Switch & Resume (Bot & Org)
      const killMatch = pathname.match(new RegExp(`^${orgPrefixRe}/bots/([^/]+)/kill$`));
      if (killMatch && method === 'POST') {
        const result = await engine.killBot(decodeURIComponent(killMatch[1]!), sessionUser.id);
        return sendJson(res, 200, result);
      }
      const resumeMatch = pathname.match(new RegExp(`^${orgPrefixRe}/bots/([^/]+)/resume$`));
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
        const result = engine.resumeOrg(sessionUser.id);
        return sendJson(res, 200, { resumedCount: result.resumedBots, resumedBots: result.resumedBots });
      }

      // Isolated Bot Computer Controls ("Take Control", scoped to sessionUser)
      const takeCtrlMatch = pathname.match(new RegExp(`^${orgPrefixRe}/computers/([^/]+)/take-control$`));
      if (takeCtrlMatch && method === 'POST') {
        if (!canWriteWorkspace) {
          return sendJson(res, 403, { error: 'forbidden', detail: 'Read-only roles cannot take control of a coworker computer.' });
        }
        const body = await readJson(req);
        const botId = decodeURIComponent(takeCtrlMatch[1]!);
        const scopeKey = String(body.scopeKey);
        const computer = engine.takeComputerControl(botId, scopeKey, sessionUser.id);
        return sendJson(res, 200, { computer });
      }
      const relCtrlMatch = pathname.match(new RegExp(`^${orgPrefixRe}/computers/([^/]+)/release-control$`));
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
      const compActionMatch = pathname.match(
        new RegExp(`^${orgPrefixRe}/computers/([^/]+)/(action|navigate|click|type|screenshot|shell)$`),
      );
      if (compActionMatch && method === 'POST') {
        if (!canWriteWorkspace) {
          return sendJson(res, 403, { error: 'forbidden', detail: 'Read-only roles cannot operate a coworker computer.' });
        }
        const body = await readJson(req);
        const botId = decodeURIComponent(compActionMatch[1]!);
        const routeAction = compActionMatch[2]!;
        const action =
          routeAction === 'action'
            ? (String(body.action ?? 'screenshot') as 'navigate' | 'click' | 'type' | 'screenshot' | 'shell')
            : (routeAction as 'navigate' | 'click' | 'type' | 'screenshot' | 'shell');
        const scopeKey = String(body.scopeKey ?? `user_${sessionUser.id}`);
        const result = await engine.interactiveComputerAction({
          actorUserId: sessionUser.id,
          botId,
          scopeKey,
          action,
          url: body.url ? String(body.url) : undefined,
          selector: body.selector ? String(body.selector) : undefined,
          text: body.text !== undefined ? String(body.text) : undefined,
          command: body.command ? String(body.command) : undefined,
        });
        return sendJson(res, 200, result);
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

      // One-Click Checkpoint Revert (write-role required; security_admin parity)
      const revertMatch = pathname.match(new RegExp(`^${orgPrefixRe}/checkpoints/([^/]+)/revert$`));
      if (revertMatch && method === 'POST') {
        if (!canWriteWorkspace && !isSecurityAdmin) {
          return sendJson(res, 403, { error: 'forbidden', detail: 'Read-only roles cannot revert workspace checkpoints.' });
        }
        const checkpointId = decodeURIComponent(revertMatch[1]!);
        if (!isSecurityAdmin) {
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

      // Proactive Routines (Interval, Cron + IANA Timezone, Signed Webhooks)
      if (pathname === `${orgPrefix}/routines` && method === 'POST') {
        if (!canWriteWorkspace) {
          return sendJson(res, 403, { error: 'forbidden', detail: 'Read-only roles cannot create scheduled routines.' });
        }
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
        const triggerKind =
          body.triggerKind === 'cron' || body.triggerKind === 'webhook' ? body.triggerKind : 'interval';
        const routine = engine.routines.registerRoutine({
          name: String(body.name),
          botId,
          channelId,
          ownerUserId: sessionUser.id,
          triggerKind,
          intervalMs: body.intervalMs ? Number(body.intervalMs) : 3600_000,
          cronExpression: body.cronExpression ? String(body.cronExpression).trim() : undefined,
          timezone: body.timezone ? String(body.timezone).trim() : undefined,
          webhookSecret: body.webhookSecret ? String(body.webhookSecret).trim() : undefined,
          prompt: String(body.prompt),
          maxDailyUsd: body.maxDailyUsd ? Number(body.maxDailyUsd) : 2.0,
          mode: body.mode === 'notify_only' ? 'notify_only' : 'act',
          untilCriteria: body.untilCriteria ? String(body.untilCriteria).trim() : undefined,
          onlyIf:
            body.onlyIf && typeof body.onlyIf === 'object'
              ? (body.onlyIf as import('./types.js').RoutineOnlyIfRule)
              : undefined,
          threadRouting:
            body.threadRouting === 'new_per_run' || body.threadRouting === 'per_event_key'
              ? body.threadRouting
              : 'same_thread',
        });
        return sendJson(res, 201, {
          routine,
          webhookPath: routine.triggerKind === 'webhook' ? `${orgPrefix}/webhooks/routines/${routine.id}` : undefined,
        });
      }
      const routineSingleMatch = pathname.match(new RegExp(`^${orgPrefixRe}/routines/([^/]+)$`));
      if (routineSingleMatch && method === 'PATCH') {
        const rid = decodeURIComponent(routineSingleMatch[1]!);
        const routine = engine.routines.getRoutine(rid);
        if (!routine) return sendProblem(res, 404, 'NOT_FOUND', `Routine not found: ${rid}`);
        const authz = await engine.kernel.authorizeControlPlaneAction({
          actor: sessionUser,
          resourceId: 'cp.owner.routine_manage',
          isResourceOwner: routine.ownerUserId === sessionUser.id,
        });
        if (!authz.allowed) {
          return sendJson(res, 403, { error: 'forbidden', detail: 'Only the routine owner or an admin may edit this routine.' });
        }
        const body = await readJson(req);
        let nextBotId: string | undefined;
        if (body.botId !== undefined && String(body.botId).trim()) {
          nextBotId = String(body.botId).trim();
          const targetBot = engine.store.getBot(nextBotId, engine.orgId);
          if (!targetBot || (!isAdmin && !engine.store.canUserAccessBot(sessionUser, targetBot))) {
            return sendJson(res, 403, { error: 'forbidden', detail: 'You do not have access to this coworker.' });
          }
        }
        let nextChannelId: string | undefined;
        if (body.channelId !== undefined && String(body.channelId).trim()) {
          nextChannelId = String(body.channelId).trim();
          const targetCh = engine.store.getChannel(nextChannelId, engine.orgId);
          if (!targetCh || (!isAdmin && !engine.evaluateChannelAccess(sessionUser, targetCh).canReply)) {
            return sendJson(res, 403, { error: 'forbidden', detail: 'You do not have reply access to this channel.' });
          }
        }
        const updated = engine.routines.updateRoutine(rid, {
          name: body.name !== undefined ? String(body.name) : undefined,
          botId: nextBotId,
          channelId: nextChannelId,
          prompt: body.prompt !== undefined ? String(body.prompt) : undefined,
          triggerKind:
            body.triggerKind === 'interval' || body.triggerKind === 'cron' || body.triggerKind === 'webhook'
              ? body.triggerKind
              : undefined,
          intervalMs: body.intervalMs !== undefined ? Number(body.intervalMs) : undefined,
          cronExpression: body.cronExpression !== undefined ? String(body.cronExpression) : undefined,
          timezone: body.timezone !== undefined ? String(body.timezone) : undefined,
          maxDailyUsd: body.maxDailyUsd !== undefined ? Number(body.maxDailyUsd) : undefined,
          enabled: body.enabled !== undefined ? Boolean(body.enabled) : undefined,
          mode: body.mode === 'notify_only' || body.mode === 'act' ? body.mode : undefined,
          untilCriteria:
            body.untilCriteria === null
              ? null
              : body.untilCriteria !== undefined
                ? String(body.untilCriteria)
                : undefined,
          onlyIf:
            body.onlyIf === null
              ? null
              : body.onlyIf && typeof body.onlyIf === 'object'
                ? (body.onlyIf as import('./types.js').RoutineOnlyIfRule)
                : undefined,
          threadRouting:
            body.threadRouting === 'same_thread' ||
            body.threadRouting === 'new_per_run' ||
            body.threadRouting === 'per_event_key'
              ? body.threadRouting
              : undefined,
        });
        const { webhookSecret: _redactedSecret, ...safeUpdated } = updated;
        return sendJson(res, 200, { routine: safeUpdated });
      }
      if (routineSingleMatch && method === 'DELETE') {
        const rid = decodeURIComponent(routineSingleMatch[1]!);
        const routine = engine.routines.getRoutine(rid);
        if (!routine) return sendProblem(res, 404, 'NOT_FOUND', `Routine not found: ${rid}`);
        const authz = await engine.kernel.authorizeControlPlaneAction({
          actor: sessionUser,
          resourceId: 'cp.owner.routine_manage',
          isResourceOwner: routine.ownerUserId === sessionUser.id,
        });
        if (!authz.allowed) {
          return sendJson(res, 403, { error: 'forbidden', detail: 'Only the routine owner or an admin may delete this routine.' });
        }
        const removed = engine.routines.deleteRoutine(rid);
        return sendJson(res, 200, { removed, id: rid });
      }
      const runRoutineMatch = pathname.match(new RegExp(`^${orgPrefixRe}/routines/([^/]+)/run$`));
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
      const toggleRoutineMatch = pathname.match(new RegExp(`^${orgPrefixRe}/routines/([^/]+)/toggle$`));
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
        if (!canWriteWorkspace) {
          return sendJson(res, 403, { error: 'forbidden', detail: 'Read-only roles cannot submit connector access requests.' });
        }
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
      const approveAccMatch = pathname.match(new RegExp(`^${orgPrefixRe}/connectors/access-requests/([^/]+)/approve$`));
      if (approveAccMatch && method === 'POST') {
        if (!(await requireAdmin(res, sessionUser, 'cp.admin.connectors_approve'))) return;
        const request = engine.connectors.approveAccessRequest(decodeURIComponent(approveAccMatch[1]!));
        engine.persistConnectorsState();
        return sendJson(res, 200, { request });
      }
      const denyAccMatch = pathname.match(new RegExp(`^${orgPrefixRe}/connectors/access-requests/([^/]+)/deny$`));
      if (denyAccMatch && method === 'POST') {
        if (!(await requireAdmin(res, sessionUser, 'cp.admin.connectors_approve'))) return;
        const request = engine.connectors.denyAccessRequest(decodeURIComponent(denyAccMatch[1]!));
        engine.persistConnectorsState();
        return sendJson(res, 200, { request });
      }
      const oauthStartMatch = pathname.match(new RegExp(`^${orgPrefixRe}/connectors/([^/]+)/oauth/start$`));
      if (oauthStartMatch && method === 'POST') {
        if (!canWriteWorkspace) {
          return sendJson(res, 403, { error: 'forbidden', detail: 'Read-only roles cannot connect apps.' });
        }
        const connectorId = decodeURIComponent(oauthStartMatch[1]!);
        const body = await readJson(req);
        const expectedCallbackUrl = `${publicOrigin}${orgPrefix}/connectors/oauth/callback`;
        const redirectUri = body.redirectUri ? String(body.redirectUri).trim() : expectedCallbackUrl;
        // H-11: Enforce redirectUri stays strictly on Workforce's own OAuth callback path
        let parsedRedirect: URL;
        try {
          parsedRedirect = new URL(redirectUri);
        } catch {
          return sendJson(res, 400, { error: 'oauth_invalid_redirect_uri', detail: 'Invalid redirectUri URL.' });
        }
        if (parsedRedirect.pathname !== `${orgPrefix}/connectors/oauth/callback`) {
          return sendJson(res, 400, {
            error: 'oauth_invalid_redirect_uri',
            detail: `redirectUri path must match ${orgPrefix}/connectors/oauth/callback.`,
          });
        }
        const started = engine.startConnectorOAuth({
          userId: sessionUser.id,
          connectorId,
          redirectUri,
          clientId: String(body.clientId ?? ''),
          authorizationEndpoint: String(body.authorizationEndpoint ?? ''),
          tokenEndpoint: String(body.tokenEndpoint ?? ''),
          scope: body.scope ? String(body.scope) : undefined,
          expectedRedirectOrigin: publicOrigin,
        });
        return sendJson(res, 200, started);
      }
      if (pathname === `${orgPrefix}/connectors/connect` && method === 'POST') {
        if (!canWriteWorkspace) {
          return sendJson(res, 403, { error: 'forbidden', detail: 'Read-only roles cannot connect apps.' });
        }
        const body = await readJson(req);
        const cid = String(body.connectorId);
        if (typeof body.accessToken === 'string' && body.accessToken.trim()) {
          const tokenEndpoint = typeof body.tokenEndpoint === 'string' ? body.tokenEndpoint.trim() : undefined;
          const instanceUrl = typeof body.instanceUrl === 'string' ? body.instanceUrl.trim() : undefined;
          if (tokenEndpoint) {
            assertSafeMcpUrl(tokenEndpoint, { allowHttpLoopback: false });
          }
          if (instanceUrl) {
            assertSafeMcpUrl(instanceUrl, { allowHttpLoopback: false });
          }
          const expiresAtNum =
            typeof body.expiresAt === 'number'
              ? body.expiresAt
              : typeof body.expiresAt === 'string' && body.expiresAt.trim()
                ? Number.isFinite(Number(body.expiresAt))
                  ? Number(body.expiresAt)
                  : Date.parse(body.expiresAt)
                : Date.now() + 3600_000;
          engine.connectors.storeUserOAuthToken(sessionUser.id, cid, {
            accessToken: body.accessToken.trim(),
            refreshToken: typeof body.refreshToken === 'string' ? body.refreshToken.trim() : undefined,
            tokenEndpoint,
            clientId: typeof body.clientId === 'string' ? body.clientId.trim() : undefined,
            clientSecret: typeof body.clientSecret === 'string' ? body.clientSecret.trim() : undefined,
            instanceUrl,
            scopes: Array.isArray(body.scopes) ? (body.scopes as string[]).map(String) : [],
            expiresAt: Number.isFinite(expiresAtNum) ? expiresAtNum : Date.now() + 3600_000,
          });
        } else {
          engine.connectors.connectUserOAuth(sessionUser.id, cid);
        }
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
        if (!canWriteWorkspace) {
          return sendJson(res, 403, { error: 'forbidden', detail: 'Read-only roles cannot disconnect apps.' });
        }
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
        const allowedTools = Array.isArray(body.allowedTools) ? (body.allowedTools as string[]) : undefined;
        if (granted) {
          engine.connectors.grantConnectorToBot(botId, connectorId, { enableIfDisabled: isAdmin, allowedTools });
        } else {
          engine.connectors.revokeConnectorFromBot(botId, connectorId);
        }
        engine.persistConnectorsState();
        return sendJson(res, 200, { botId, connectorId, granted, allowedTools });
      }
      if (pathname === `${orgPrefix}/connectors/mcp/discover` && method === 'POST') {
        if (!(await requireAdmin(res, sessionUser, 'cp.admin.connectors_mcp'))) return;
        const body = await readJson(req);
        const urlStr = String(body.url ?? '').trim();
        const apiKey = body.apiKey ? String(body.apiKey).trim() : undefined;
        const tools = await discoverCustomMcpTools(urlStr, apiKey);
        return sendJson(res, 200, { tools });
      }
      if (pathname === `${orgPrefix}/connectors/mcp` && method === 'POST') {
        if (!(await requireAdmin(res, sessionUser, 'cp.admin.connectors_mcp'))) return;
        const body = await readJson(req);
        const id = String(body.id ?? '').trim().toLowerCase().replace(/[^a-z0-9_-]/g, '-');
        const name = String(body.name ?? '').trim();
        const urlStr = String(body.url ?? '').trim();
        let tools = Array.isArray(body.tools)
          ? (body.tools as Array<{ name: string; description: string; effect: 'read' | 'write' }>)
          : [];
        if (tools.length === 0 && body.autoDiscover === true) {
          try {
            tools = await discoverCustomMcpTools(urlStr, body.apiKey ? String(body.apiKey).trim() : undefined);
          } catch {
            // Allow registration even if offline discovery fails
          }
        }
        const connector = engine.connectors.registerCustomMcpServer({
          id,
          name,
          url: urlStr,
          tools,
        });
        if (body.apiKey && String(body.apiKey).trim()) {
          const secName = `MCP_KEY_${id.toUpperCase().replace(/[^A-Z0-9_]/g, '_')}`;
          await engine.setVaultSecretAsync({
            name: secName,
            plaintext: String(body.apiKey).trim(),
            allowTargets: [connector.id],
          });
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
      const bridgeManifestMatch = pathname.match(new RegExp(`^${orgPrefixRe}/bridges/manifests/(slack|teams)$`));
      if (bridgeManifestMatch && method === 'GET') {
        if (!(await requireAdmin(res, sessionUser, 'cp.admin.bridges'))) return;
        const provider = bridgeManifestMatch[1]!;
        const bridgeId = url.searchParams.get('bridgeId') || undefined;
        const botId = url.searchParams.get('botId') || undefined;
        const snap = bridgeId ? engine.bridges.listSnapshots().find((b) => b.id === bridgeId) : undefined;
        const targetBot = botId ? engine.store.getBot(botId, engine.orgId) : snap ? engine.store.getBot(snap.botId, engine.orgId) : undefined;
        const appName = url.searchParams.get('name') || snap?.name || targetBot?.name || 'Grantbound Coworker';
        const publicUrl = process.env.GRANTBOUND_PUBLIC_URL || url.origin;
        if (provider === 'slack') {
          const yaml = generateSlackManifestYaml({
            appName,
            publicUrl,
            webhookPath: snap?.webhookPath,
            interactivePath: snap?.interactivePath,
            mode: snap?.mode ?? (url.searchParams.get('mode') === 'events_api' ? 'events_api' : 'socket_mode'),
          });
          return sendJson(res, 200, { provider: 'slack', format: 'yaml', manifest: yaml });
        }
        const manifest = generateTeamsManifestJson({
          appName,
          appId: snap?.appId || url.searchParams.get('appId') || undefined,
          publicUrl,
          webhookPath: snap?.webhookPath,
        });
        return sendJson(res, 200, { provider: 'teams', format: 'json', manifest });
      }
      if (pathname === `${orgPrefix}/bridges` && method === 'POST') {
        if (!(await requireAdmin(res, sessionUser, 'cp.admin.bridges'))) return;
        const body = await readJson(req);
        const rawProv = String(body.provider ?? 'slack');
        const provider =
          rawProv === 'teams' || rawProv === 'email' || rawProv === 'telegram' || rawProv === 'whatsapp'
            ? rawProv
            : 'slack';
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
          mode: body.mode
            ? (String(body.mode) as 'socket_mode' | 'events_api' | 'bot_framework' | 'webhook' | 'smtp_imap')
            : undefined,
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
      const bridgeTestMatch = pathname.match(new RegExp(`^${orgPrefixRe}/bridges/([^/]+)/test$`));
      if (bridgeTestMatch && method === 'POST') {
        if (!(await requireAdmin(res, sessionUser, 'cp.admin.bridges'))) return;
        const result = await engine.bridges.testBridge(decodeURIComponent(bridgeTestMatch[1]!));
        return sendJson(res, 200, result);
      }
      const bridgeChannelsMatch = pathname.match(new RegExp(`^${orgPrefixRe}/bridges/([^/]+)/channels$`));
      if (bridgeChannelsMatch && method === 'GET') {
        if (!(await requireAdmin(res, sessionUser, 'cp.admin.bridges'))) return;
        const channels = await engine.bridges.listSlackChannels(decodeURIComponent(bridgeChannelsMatch[1]!));
        return sendJson(res, 200, { channels });
      }
      const bridgePatchMatch = pathname.match(new RegExp(`^${orgPrefixRe}/bridges/([^/]+)$`));
      if (bridgePatchMatch && method === 'PATCH') {
        if (!(await requireAdmin(res, sessionUser, 'cp.admin.bridges'))) return;
        const bid = decodeURIComponent(bridgePatchMatch[1]!);
        const body = await readJson(req);
        const allowlist = Array.isArray(body.externalChannelAllowlist)
          ? (body.externalChannelAllowlist as string[])
          : typeof body.externalChannelAllowlist === 'string'
            ? body.externalChannelAllowlist.split(',').map((s) => s.trim()).filter(Boolean)
            : undefined;
        const rawMode = typeof body.mode === 'string' ? body.mode.trim() : undefined;
        const mode =
          rawMode === 'socket_mode' ||
          rawMode === 'events_api' ||
          rawMode === 'bot_framework' ||
          rawMode === 'webhook' ||
          rawMode === 'smtp_imap'
            ? rawMode
            : undefined;
        const bridge = engine.bridges.updateBridge(bid, {
          enabled: body.enabled !== undefined ? Boolean(body.enabled) : undefined,
          botId: body.botId ? String(body.botId) : undefined,
          name: body.name ? String(body.name) : undefined,
          mode,
          targetChannelId: body.targetChannelId !== undefined ? String(body.targetChannelId) : undefined,
          externalSenderPolicy:
            body.externalSenderPolicy === 'guardrail_p50' || body.externalSenderPolicy === 'deny'
              ? body.externalSenderPolicy
              : undefined,
          externalChannelAllowlist: allowlist,
          appId: body.appId !== undefined ? String(body.appId) : undefined,
          tenantId: body.tenantId !== undefined ? String(body.tenantId) : undefined,
          botToken: typeof body.botToken === 'string' && body.botToken.trim() ? body.botToken.trim() : undefined,
          signingSecret: typeof body.signingSecret === 'string' && body.signingSecret.trim() ? body.signingSecret.trim() : undefined,
          appToken: typeof body.appToken === 'string' && body.appToken.trim() ? body.appToken.trim() : undefined,
        });
        return sendJson(res, 200, { bridge });
      }
      if (bridgePatchMatch && method === 'DELETE') {
        if (!(await requireAdmin(res, sessionUser, 'cp.admin.bridges'))) return;
        const removed = engine.bridges.deleteBridge(decodeURIComponent(bridgePatchMatch[1]!));
        return sendJson(res, 200, { removed });
      }

      // Typed Multi-Bot Handoff (write-role enforced, actorUserId strictly from sessionUser, guardrail inherited server-side)
      if (pathname === `${orgPrefix}/handoff` && method === 'POST') {
        if (!canWriteWorkspace) {
          return sendJson(res, 403, { error: 'forbidden', detail: 'Read-only roles cannot initiate coworker handoffs.' });
        }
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
        const endpoint = await engine.configureModelEndpointAsync({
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
      const modelDefaultMatch = pathname.match(new RegExp(`^${orgPrefixRe}/models/([^/]+)/default$`));
      if (modelDefaultMatch && method === 'POST') {
        if (!(await requireAdmin(res, sessionUser, 'cp.admin.models'))) return;
        const eid = decodeURIComponent(modelDefaultMatch[1]!);
        engine.setDefaultModelEndpoint(eid);
        return sendJson(res, 200, { defaultEndpointId: eid });
      }
      const modelDeleteMatch = pathname.match(new RegExp(`^${orgPrefixRe}/models/([^/]+)$`));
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

      // Mobile PWA Web Push VAPID Public Key & Persistent Subscriptions
      if (pathname === `${orgPrefix}/push/vapid-public-key` && method === 'GET') {
        return sendJson(res, 200, { publicKey: engine.pushService.getPublicKey() });
      }
      if (pathname === `${orgPrefix}/push/subscribe` && method === 'POST') {
        const body = await readJson(req);
        const keys = (body.keys && typeof body.keys === 'object' ? body.keys : {}) as Record<string, unknown>;
        const endpoint = typeof body.endpoint === 'string' ? body.endpoint.trim() : '';
        if (endpoint) {
          assertSafeMcpUrl(endpoint, { allowHttpLoopback: false });
        }
        const subKey = `${sessionUser.id}:${endpoint || 'ephemeral'}`;
        if (!pushSubscriptions.has(subKey) && pushSubscriptions.size >= MAX_PUSH_SUBSCRIPTIONS) {
          const oldest = pushSubscriptions.keys().next().value;
          if (oldest !== undefined) pushSubscriptions.delete(oldest);
        }
        pushSubscriptions.set(subKey, { ...body, userId: sessionUser.id });
        const p256dh = typeof keys.p256dh === 'string' ? keys.p256dh.trim() : '';
        const auth = typeof keys.auth === 'string' ? keys.auth.trim() : '';
        if (endpoint && p256dh && auth) {
          engine.savePushSubscription({
            userId: sessionUser.id,
            endpoint,
            p256dh,
            auth,
            userAgent: typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'] : undefined,
          });
        }
        return sendJson(res, 201, {
          subscribed: true,
          persistent: Boolean(endpoint && p256dh && auth),
          userId: sessionUser.id,
          vapidPublicKey: engine.pushService.getPublicKey(),
        });
      }
      if (pathname === `${orgPrefix}/push/subscribe` && method === 'DELETE') {
        const body = await readJson(req);
        const endpoint = typeof body.endpoint === 'string' ? body.endpoint.trim() : '';
        const removed = endpoint ? engine.deletePushSubscription(endpoint, isAdmin ? undefined : sessionUser.id) : false;
        if (endpoint) {
          if (isAdmin) {
            for (const key of [...pushSubscriptions.keys()]) {
              if (key.endsWith(`:${endpoint}`)) pushSubscriptions.delete(key);
            }
          } else {
            pushSubscriptions.delete(`${sessionUser.id}:${endpoint}`);
          }
        } else {
          for (const key of [...pushSubscriptions.keys()]) {
            if (key.startsWith(`${sessionUser.id}:`)) pushSubscriptions.delete(key);
          }
        }
        return sendJson(res, 200, { unsubscribed: true, removed });
      }

      // Enterprise SSO Identity Providers (Admin only via Grantbound policy)
      const idpAuthorizeHook = () => {
        const dec = engine.kernel.authorizeControlPlaneActionSync({ actor: sessionUser, resourceId: 'cp.admin.idp' });
        return { allowed: dec.allowed, reason: dec.allowed ? undefined : 'IDP_ADMIN_ONLY' };
      };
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
          idpCertificatePem: body.idpCertificatePem ? String(body.idpCertificatePem).trim() : undefined,
          samlSsoUrl: body.samlSsoUrl ? String(body.samlSsoUrl).trim() : undefined,
          samlAudience: body.samlAudience ? String(body.samlAudience).trim() : undefined,
          samlAcsUrl: body.samlAcsUrl ? String(body.samlAcsUrl).trim() : undefined,
          authorize: idpAuthorizeHook,
        });
        engine.persistIdentityState();
        const { encryptedSecret: _redactedSecret, ...safeProvider } = provider;
        return sendJson(res, 201, { provider: safeProvider });
      }
      const idpSingleMatch = pathname.match(new RegExp(`^${orgPrefixRe}/idp/([^/]+)$`));
      if (idpSingleMatch && method === 'PATCH') {
        if (!(await requireAdmin(res, sessionUser, 'cp.admin.idp'))) return;
        const providerId = decodeURIComponent(idpSingleMatch[1]!);
        const body = await readJson(req);
        const domains =
          body.emailDomains !== undefined
            ? Array.isArray(body.emailDomains)
              ? (body.emailDomains as string[])
              : String(body.emailDomains)
                  .split(',')
                  .map((s) => s.trim())
                  .filter(Boolean)
            : undefined;
        const provider = engine.identity.updateProvider(providerId, {
          orgId: engine.orgId,
          name: body.name !== undefined ? String(body.name).trim() : undefined,
          emailDomains: domains,
          issuerUrl: body.issuerUrl !== undefined ? String(body.issuerUrl).trim() : undefined,
          clientId: body.clientId !== undefined ? String(body.clientId).trim() : undefined,
          clientSecretOrCert: body.clientSecretOrCert !== undefined ? String(body.clientSecretOrCert).trim() : undefined,
          idpCertificatePem: body.idpCertificatePem !== undefined ? String(body.idpCertificatePem).trim() : undefined,
          samlSsoUrl: body.samlSsoUrl !== undefined ? String(body.samlSsoUrl).trim() : undefined,
          samlAudience: body.samlAudience !== undefined ? String(body.samlAudience).trim() : undefined,
          samlAcsUrl: body.samlAcsUrl !== undefined ? String(body.samlAcsUrl).trim() : undefined,
          authorize: idpAuthorizeHook,
        });
        engine.persistIdentityState();
        const { encryptedSecret: _redactedSecret, ...safeProvider } = provider;
        return sendJson(res, 200, { provider: safeProvider });
      }
      if (idpSingleMatch && method === 'DELETE') {
        if (!(await requireAdmin(res, sessionUser, 'cp.admin.idp'))) return;
        const providerId = decodeURIComponent(idpSingleMatch[1]!);
        const deleted = engine.identity.deleteProvider(providerId, {
          orgId: engine.orgId,
          authorize: idpAuthorizeHook,
        });
        engine.persistIdentityState();
        if (!deleted) return sendJson(res, 404, { error: 'idp_not_found' });
        return sendJson(res, 200, { deleted: true, providerId });
      }

      // Encrypted AES-256-GCM Workspace Backup Export & Restore (Admin only via Grantbound policy, non-blocking scrypt)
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
        const backup = await engine.createEncryptedBackupAsync(passphrase);
        engine.store.appendAuditEvent({
          orgId: engine.orgId,
          actorId: sessionUser.id,
          initiatorKind: 'person',
          credentialKind: 'local_session',
          guardrailTriggered: false,
          capability: 'backup.export',
          decision: 'allowed',
          summary: `${sessionUser.displayName} exported an encrypted workspace backup`,
        });
        return sendJson(res, 200, { backup }, req);
      }
      if (pathname === `${orgPrefix}/backup/restore` && method === 'POST') {
        if (!(await requireAdmin(res, sessionUser, 'cp.admin.backup'))) return;
        const body = await readJson(req);
        const passphrase = String(body.passphrase ?? '').trim();
        const envelope = body.backup as Parameters<WorkforceEngine['restoreEncryptedBackupAsync']>[0] | undefined;
        if (!envelope || !passphrase) {
          return sendJson(res, 400, { error: 'validation_error', detail: 'backup envelope and passphrase are required.' });
        }
        const restored = await engine.restoreEncryptedBackupAsync(envelope, passphrase);
        engine.store.appendAuditEvent({
          orgId: engine.orgId,
          actorId: sessionUser.id,
          initiatorKind: 'person',
          credentialKind: 'local_session',
          guardrailTriggered: false,
          capability: 'backup.restore',
          decision: 'allowed',
          summary: `${sessionUser.displayName} restored encrypted backup (${restored.restoredBots} coworkers, ${restored.restoredChannels} channels)`,
        });
        return sendJson(res, 200, { restored: true, ...restored });
      }

      // Workspace Lifecycle Cleanup, Retention Settings (default 30 days), Searchable Archives & File Upload
      if (pathname === `${orgPrefix}/workspaces/retention` && method === 'GET') {
        return sendJson(res, 200, { policy: engine.getWorkspaceRetentionPolicy() });
      }
      if (pathname === `${orgPrefix}/workspaces/retention` && method === 'PATCH') {
        if (!isSecurityAdmin && !isAdmin) {
          return sendJson(res, 403, { error: 'forbidden', detail: 'Updating workspace retention requires Admin or Security Admin role.' });
        }
        const body = await readJson(req);
        const policy = engine.updateWorkspaceRetentionPolicy(sessionUser.id, {
          enabled: body.enabled !== undefined ? Boolean(body.enabled) : undefined,
          inactiveDaysBeforeArchive:
            body.inactiveDaysBeforeArchive !== undefined ? Number(body.inactiveDaysBeforeArchive) : undefined,
          cleanupIntervalHours:
            body.cleanupIntervalHours !== undefined ? Number(body.cleanupIntervalHours) : undefined,
        });
        return sendJson(res, 200, { policy });
      }
      if (pathname === `${orgPrefix}/workspaces/cleanup` && method === 'POST') {
        if (!isSecurityAdmin && !isAdmin) {
          return sendJson(res, 403, { error: 'forbidden', detail: 'Running workspace cleanup requires Admin or Security Admin role.' });
        }
        const body = await readJson(req);
        const result = engine.runWorkspaceCleanup({
          actorUserId: sessionUser.id,
          force: Boolean(body.force),
        });
        return sendJson(res, 200, result);
      }
      if (pathname === `${orgPrefix}/workspaces/active` && method === 'GET') {
        return sendJson(res, 200, { workspaces: engine.listActiveWorkspaces(sessionUser.id) });
      }
      if (pathname === `${orgPrefix}/workspaces/files` && method === 'POST') {
        if (!canWriteWorkspace) {
          return sendJson(res, 403, { error: 'forbidden', detail: 'Read-only roles cannot upload workspace files.' });
        }
        const body = await readJson(req);
        const botId = String(body.botId ?? '').trim();
        const relPath = String(body.path ?? '').trim();
        const content = String(body.content ?? '');
        let scopeKey = typeof body.scopeKey === 'string' && body.scopeKey.trim() ? body.scopeKey.trim() : '';
        if (!scopeKey && typeof body.channelId === 'string' && body.channelId.trim()) {
          const ch = engine.store.getChannel(body.channelId.trim(), engine.orgId);
          if (!ch) return sendProblem(res, 404, 'NOT_FOUND', `Channel not found: ${body.channelId}`);
          scopeKey = ch.kind === 'direct' ? `user_${sessionUser.id}` : `channel_${ch.id}`;
        }
        if (!scopeKey) scopeKey = `user_${sessionUser.id}`;
        const result = engine.uploadWorkspaceFile({
          botId,
          scopeKey,
          path: relPath,
          content,
          actorUserId: sessionUser.id,
        });
        return sendJson(res, 201, result);
      }
      if (pathname === `${orgPrefix}/workspaces/archive` && method === 'POST') {
        if (!canWriteWorkspace) {
          return sendJson(res, 403, { error: 'forbidden', detail: 'Read-only roles cannot archive workspaces.' });
        }
        const body = await readJson(req);
        const botId = String(body.botId ?? '').trim();
        let scopeKey = typeof body.scopeKey === 'string' && body.scopeKey.trim() ? body.scopeKey.trim() : '';
        if (!scopeKey && typeof body.channelId === 'string' && body.channelId.trim()) {
          const ch = engine.store.getChannel(body.channelId.trim(), engine.orgId);
          if (!ch) return sendProblem(res, 404, 'NOT_FOUND', `Channel not found: ${body.channelId}`);
          scopeKey = ch.kind === 'direct' ? `user_${sessionUser.id}` : `channel_${ch.id}`;
        }
        if (!scopeKey) scopeKey = `user_${sessionUser.id}`;
        const archive = engine.archiveWorkspace(botId, scopeKey, sessionUser.id, 'manual');
        return sendJson(res, 201, { archive });
      }
      if (pathname === `${orgPrefix}/workspaces/archives` && method === 'GET') {
        const q = url.searchParams.get('q') || undefined;
        const botId = url.searchParams.get('botId') || undefined;
        const scopeKey = url.searchParams.get('scopeKey') || undefined;
        const limit = url.searchParams.get('limit') ? Number(url.searchParams.get('limit')) : 50;
        const archives = engine.searchWorkspaceArchives(sessionUser.id, {
          q,
          botId,
          scopeKey,
          limit: Number.isFinite(limit) ? limit : 50,
        });
        return sendJson(res, 200, { archives }, req);
      }
      const archFileMatch = pathname.match(new RegExp(`^${orgPrefixRe}/workspaces/archives/([^/]+)/file$`));
      if (archFileMatch && method === 'GET') {
        const archiveId = decodeURIComponent(archFileMatch[1]!);
        const relPath = url.searchParams.get('path') ?? '';
        const file = engine.readArchivedWorkspaceFile(archiveId, relPath, sessionUser.id);
        return sendJson(res, 200, file, req);
      }
      const archRestoreMatch = pathname.match(new RegExp(`^${orgPrefixRe}/workspaces/archives/([^/]+)/restore$`));
      if (archRestoreMatch && method === 'POST') {
        if (!canWriteWorkspace) {
          return sendJson(res, 403, { error: 'forbidden', detail: 'Read-only roles cannot restore workspace archives.' });
        }
        const archiveId = decodeURIComponent(archRestoreMatch[1]!);
        const body = await readJson(req);
        const restored = engine.restoreWorkspaceArchive(archiveId, sessionUser.id, {
          overwrite: body.overwrite !== false,
        });
        return sendJson(res, 200, restored);
      }
      const archDeleteMatch = pathname.match(new RegExp(`^${orgPrefixRe}/workspaces/archives/([^/]+)$`));
      if (archDeleteMatch && method === 'DELETE') {
        if (!isSecurityAdmin && !isAdmin) {
          return sendJson(res, 403, { error: 'forbidden', detail: 'Deleting workspace archives requires Admin or Security Admin role.' });
        }
        const archiveId = decodeURIComponent(archDeleteMatch[1]!);
        const deleted = engine.deleteWorkspaceArchive(archiveId, sessionUser.id);
        if (!deleted) return sendJson(res, 404, { error: 'archive_not_found' });
        return sendJson(res, 200, { deleted: true, archiveId });
      }

      // =========================================================================
      // Wave 5: Watchtower, Visibility, Tasks, Subagents, Decisions & Single-Run Stop
      // =========================================================================

      if (pathname === `${orgPrefix}/watchtower` && method === 'GET') {
        const watchtower = engine.getWatchtowerSnapshot(sessionUser.id);
        return sendJson(res, 200, { watchtower }, req);
      }

      if (pathname === `${orgPrefix}/visibility` && method === 'GET') {
        const report = engine.getGlobalVisibilityReport(sessionUser.id);
        return sendJson(res, 200, { report });
      }
      if (pathname === `${orgPrefix}/visibility` && method === 'PATCH') {
        const body = await readJson(req);
        const report = engine.updateGlobalVisibility(sessionUser.id, String(body.level ?? body.visibility ?? 'none') as WatchtowerVisibility);
        return sendJson(res, 200, { report });
      }

      const chVisMatch = pathname.match(new RegExp(`^${orgPrefixRe}/channels/([^/]+)/visibility$`));
      if (chVisMatch && method === 'GET') {
        const chId = decodeURIComponent(chVisMatch[1]!);
        const report = engine.getChannelVisibilityReport(chId, sessionUser.id);
        return sendJson(res, 200, { report });
      }
      if (chVisMatch && method === 'PATCH') {
        const chId = decodeURIComponent(chVisMatch[1]!);
        const body = await readJson(req);
        const raw = body.level !== undefined ? body.level : body.visibility;
        const level = raw === null || raw === 'inherit' ? null : (String(raw) as WatchtowerVisibility);
        const report = engine.updateChannelVisibility(chId, sessionUser.id, level);
        return sendJson(res, 200, { report });
      }

      const botVisMatch = pathname.match(new RegExp(`^${orgPrefixRe}/bots/([^/]+)/visibility$`));
      if (botVisMatch && method === 'PATCH') {
        const botId = decodeURIComponent(botVisMatch[1]!);
        const body = await readJson(req);
        const raw = body.level !== undefined ? body.level : body.visibility;
        const level = raw === null || raw === 'inherit' ? null : (String(raw) as WatchtowerVisibility);
        const bot = engine.updateBotVisibility(botId, sessionUser.id, level);
        return sendJson(res, 200, { bot });
      }

      const botSubLimitsMatch = pathname.match(new RegExp(`^${orgPrefixRe}/bots/([^/]+)/subagent-limits$`));
      if (botSubLimitsMatch && method === 'PATCH') {
        const botId = decodeURIComponent(botSubLimitsMatch[1]!);
        const body = await readJson(req);
        const bot = engine.updateBotSubagentLimits(botId, sessionUser.id, body as Partial<SubagentLimitsConfig>);
        return sendJson(res, 200, { bot });
      }

      if (pathname === `${orgPrefix}/tasks` && method === 'GET') {
        const channelCanRead = new Map<string, boolean>();
        const tasks = engine.store.listTasks(engine.orgId, 200).filter((t) => {
          if (t.createdByUserId === sessionUser.id) return true;
          const cached = channelCanRead.get(t.channelId);
          if (cached !== undefined) return cached;
          const ch = engine.store.getChannel(t.channelId, engine.orgId);
          const allowed = Boolean(ch && engine.evaluateChannelAccess(sessionUser, ch).canRead);
          channelCanRead.set(t.channelId, allowed);
          return allowed;
        });
        return sendJson(res, 200, { tasks }, req);
      }
      if (pathname === `${orgPrefix}/tasks` && method === 'POST') {
        if (!canWriteWorkspace) {
          return sendJson(res, 403, { error: 'forbidden', detail: 'Read-only roles cannot create tasks.' });
        }
        const body = await readJson(req);
        const title = String(body.title ?? '').trim();
        const leadBotId = String(body.leadBotId ?? body.botId ?? '').trim();
        if (!title || !leadBotId) {
          return sendJson(res, 400, { error: 'validation_error', detail: 'title and leadBotId are required.' });
        }
        const created = engine.createTask({
          title,
          objective: String(body.objective ?? title),
          leadBotId,
          createdByUserId: sessionUser.id,
          channelId: body.channelId ? String(body.channelId) : undefined,
          createDedicatedThread: body.createDedicatedThread !== false && !body.channelId,
          planSummary: body.planSummary ? String(body.planSummary) : undefined,
          requirePlanApproval: body.requirePlanApproval !== false,
          steps: Array.isArray(body.steps)
            ? (body.steps as Array<{
                title: string;
                description?: string;
                assigneeType?: 'lead' | 'subagent';
                assigneeLabel?: string;
              }>)
            : undefined,
        });
        return sendJson(res, 201, created);
      }

      const taskApproveMatch = pathname.match(new RegExp(`^${orgPrefixRe}/tasks/([^/]+)/approve-plan$`));
      if (taskApproveMatch && method === 'POST') {
        const taskId = decodeURIComponent(taskApproveMatch[1]!);
        const body = await readJson(req);
        const result = await engine.approveTaskPlan(taskId, sessionUser.id, {
          runNow: body.runNow !== false,
          includeReviewer: body.includeReviewer !== undefined ? Boolean(body.includeReviewer) : undefined,
        });
        return sendJson(res, 200, result);
      }

      const taskStopMatch = pathname.match(new RegExp(`^${orgPrefixRe}/tasks/([^/]+)/stop$`));
      if (taskStopMatch && method === 'POST') {
        const taskId = decodeURIComponent(taskStopMatch[1]!);
        const result = await engine.stopTask(taskId, sessionUser.id);
        return sendJson(res, 200, result);
      }

      const subagentStopMatch = pathname.match(new RegExp(`^${orgPrefixRe}/subagents/([^/]+)/stop$`));
      if (subagentStopMatch && method === 'POST') {
        const subagentRunId = decodeURIComponent(subagentStopMatch[1]!);
        const result = await engine.stopSubagent(subagentRunId, sessionUser.id);
        return sendJson(res, 200, result);
      }

      const runStopMatch = pathname.match(new RegExp(`^${orgPrefixRe}/runs/([^/]+)/stop$`));
      if (runStopMatch && method === 'POST') {
        const runId = decodeURIComponent(runStopMatch[1]!);
        const result = await engine.stopRun(runId, sessionUser.id);
        return sendJson(res, 200, result);
      }

      const decisionResolveMatch = pathname.match(new RegExp(`^${orgPrefixRe}/decisions/([^/]+)/resolve$`));
      if (decisionResolveMatch && method === 'POST') {
        const decisionId = decodeURIComponent(decisionResolveMatch[1]!);
        const body = await readJson(req);
        const result = await engine.resolveHumanDecision(decisionId, sessionUser.id, {
          selectedOptionId: body.selectedOptionId ? String(body.selectedOptionId) : undefined,
          freeformText: body.freeformText ? String(body.freeformText) : undefined,
          resumeTurn: body.resumeTurn !== undefined ? Boolean(body.resumeTurn) : true,
        });
        return sendJson(res, 200, result);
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
      const channelSingleMatch = pathname.match(new RegExp(`^${orgPrefixRe}/channels/([^/]+)$`));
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

      // Channel File Attachments (membership, write-role, anti-IDOR, magic-byte safe inline)
      const attSingleMatch = pathname.match(new RegExp(`^${orgPrefixRe}/channels/([^/]+)/attachments/([^/]+)$`));
      if (attSingleMatch && method === 'GET') {
        const chId = decodeURIComponent(attSingleMatch[1]!);
        const attId = decodeURIComponent(attSingleMatch[2]!);
        const forceDownload = url.searchParams.get('download') === '1' || url.searchParams.get('download') === 'true';
        try {
          const { attachment, data, isSafeInlineImage } = engine.getChannelAttachmentFile(chId, attId, sessionUser.id);
          const safeFilename = attachment.name.replace(/["\\\r\n]/g, '_');
          const disposition = isSafeInlineImage && !forceDownload ? 'inline' : 'attachment';
          res.writeHead(200, {
            'Content-Type': attachment.mimeType,
            'Content-Length': String(data.length),
            'Content-Disposition': `${disposition}; filename="${safeFilename}"`,
            'X-Content-Type-Options': 'nosniff',
            'Content-Security-Policy': "default-src 'none'; sandbox",
            'Cache-Control': 'private, no-store',
          });
          res.end(data);
          return;
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          if (msg.startsWith('CHANNEL_ACCESS_DENIED') || msg.startsWith('USER_UNAUTHORIZED')) {
            return sendJson(res, 403, { error: 'forbidden', detail: msg });
          }
          return sendProblem(res, 404, 'NOT_FOUND', msg);
        }
      }

      const attListMatch = pathname.match(new RegExp(`^${orgPrefixRe}/channels/([^/]+)/attachments$`));
      if (attListMatch && method === 'POST') {
        if (!canWriteWorkspace) {
          return sendJson(res, 403, { error: 'forbidden', detail: 'Read-only roles cannot upload attachments.' });
        }
        const chId = decodeURIComponent(attListMatch[1]!);
        const ch = engine.store.getChannel(chId, engine.orgId);
        if (!ch) return sendProblem(res, 404, 'NOT_FOUND', `Channel not found: ${chId}`);
        const visAccess = engine.evaluateChannelAccess(sessionUser, ch);
        if (!visAccess.canRead) {
          return sendJson(res, 403, { error: 'forbidden', detail: 'You do not have access to this channel.' });
        }
        if (!visAccess.canReply) {
          return sendJson(res, 403, {
            error: 'read_only_visibility',
            detail: 'This conversation is shared as Read Only (cannot upload attachments).',
          });
        }
        const body = await readJson(req, MAX_ATTACHMENT_BODY_BYTES);
        try {
          const attachment = engine.uploadChannelAttachment({
            channelId: chId,
            actorUserId: sessionUser.id,
            name: String(body.name ?? 'attachment'),
            mimeType: typeof body.mimeType === 'string' ? body.mimeType : undefined,
            dataBase64: String(body.dataBase64 ?? ''),
          });
          return sendJson(res, 201, { attachment });
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          const status = msg.startsWith('ATTACHMENT_TOO_LARGE') ? 413 : 400;
          return sendJson(res, status, { error: 'attachment_upload_failed', detail: msg });
        }
      }

      // Channel Messages (strictly membership & 4-level visibility gated + cursor pagination)
      const msgMatch = pathname.match(new RegExp(`^${orgPrefixRe}/channels/([^/]+)/messages$`));
      if (msgMatch && method === 'GET') {
        const chId = decodeURIComponent(msgMatch[1]!);
        const ch = engine.store.getChannel(chId, engine.orgId);
        if (!ch) return sendProblem(res, 404, 'NOT_FOUND', `Channel not found: ${chId}`);
        const visAccess = engine.evaluateChannelAccess(sessionUser, ch);
        if (!visAccess.canRead) {
          return sendJson(res, 403, { error: 'forbidden', detail: 'You are not a member of this channel.' });
        }
        const limit = Number(url.searchParams.get('limit') ?? 200);
        const before = url.searchParams.get('before') || undefined;
        const messages = engine.store.listMessages(chId, Number.isFinite(limit) ? limit : 200, before);
        return sendJson(
          res,
          200,
          { messages, canReply: visAccess.canReply, visibilityAccess: visAccess.access },
          req,
        );
      }
      if (msgMatch && method === 'POST') {
        if (!canWriteWorkspace) {
          return sendJson(res, 403, { error: 'forbidden', detail: 'Read-only roles cannot send messages to coworkers.' });
        }
        const chId = decodeURIComponent(msgMatch[1]!);
        const ch = engine.store.getChannel(chId, engine.orgId);
        if (!ch) return sendProblem(res, 404, 'NOT_FOUND', `Channel not found: ${chId}`);
        const visAccess = engine.evaluateChannelAccess(sessionUser, ch);
        if (!visAccess.canRead) {
          return sendJson(res, 403, { error: 'forbidden', detail: 'You do not have access to post in this channel.' });
        }
        if (!visAccess.canReply) {
          return sendJson(res, 403, {
            error: 'read_only_visibility',
            detail: 'This conversation is shared as Read Only (cannot reply).',
          });
        }
        const body = await readJson(req);
        const attachmentIds = Array.isArray(body.attachmentIds)
          ? body.attachmentIds.filter((id): id is string => typeof id === 'string' && id.trim().length > 0)
          : undefined;
        const result = await engine.sendMessage({
          channelId: chId,
          actorUserId: sessionUser.id,
          content: typeof body.content === 'string' ? body.content : '',
          attachmentIds,
          initiatorKind: 'person',
        });
        return sendJson(res, 201, {
          ...result,
          pendingApprovals: result.pendingApprovals.map((ap) => engine.presentApprovalForUser(sessionUser, ap)),
        });
      }

      // Persisted AG-UI Run Events Replay (membership & visibility gated)
      const chEventsMatch = pathname.match(new RegExp(`^${orgPrefixRe}/channels/([^/]+)/events$`));
      if (chEventsMatch && method === 'GET') {
        const chId = decodeURIComponent(chEventsMatch[1]!);
        const ch = engine.store.getChannel(chId, engine.orgId);
        if (!ch) return sendProblem(res, 404, 'NOT_FOUND', `Channel not found: ${chId}`);
        const visAccess = engine.evaluateChannelAccess(sessionUser, ch);
        if (!visAccess.canRead && !isAdmin) {
          return sendJson(res, 403, { error: 'forbidden', detail: 'You are not a member of this channel.' });
        }
        const runId = url.searchParams.get('runId') || undefined;
        const afterSeq = url.searchParams.get('afterSeq') ? Number(url.searchParams.get('afterSeq')) : undefined;
        const limit = url.searchParams.get('limit') ? Number(url.searchParams.get('limit')) : 500;
        const events = engine.store.listRunEvents(engine.orgId, {
          channelId: chId,
          runId,
          afterSeq: Number.isFinite(afterSeq) ? afterSeq : undefined,
          limit: Number.isFinite(limit) ? limit : 500,
        });
        return sendJson(res, 200, { events }, req);
      }

      // AG-UI Protocol SSE Streaming Endpoint (membership + visibility reply + write-role gated)
      const aguiMatch = pathname.match(new RegExp(`^${orgPrefixRe}/channels/([^/]+)/agui$`));
      if (aguiMatch && method === 'POST') {
        if (!canWriteWorkspace) {
          return sendJson(res, 403, { error: 'forbidden', detail: 'Read-only roles cannot invoke coworkers.' });
        }
        const channelId = decodeURIComponent(aguiMatch[1]!);
        const ch = engine.store.getChannel(channelId, engine.orgId);
        if (!ch) return sendProblem(res, 404, 'NOT_FOUND', `Channel not found: ${channelId}`);
        const visAccess = engine.evaluateChannelAccess(sessionUser, ch);
        if (!visAccess.canRead) {
          return sendJson(res, 403, { error: 'forbidden', detail: 'You are not a member of this channel.' });
        }
        if (!visAccess.canReply) {
          return sendJson(res, 403, {
            error: 'read_only_visibility',
            detail: 'This conversation is shared as Read Only (cannot reply).',
          });
        }
        const body = await readJson(req);
        const messagesArr = Array.isArray(body.messages)
          ? (body.messages as Array<{ role?: string; content?: string }>)
          : [];
        const lastUserMsg = [...messagesArr].reverse().find((m) => m.role === 'user')?.content;
        const content = String(body.content ?? lastUserMsg ?? '').trim();
        const attachmentIds = Array.isArray(body.attachmentIds)
          ? body.attachmentIds.filter((id): id is string => typeof id === 'string' && id.trim().length > 0)
          : [];
        if (!content && attachmentIds.length === 0) {
          return sendJson(res, 400, { error: 'validation_error', detail: 'content or attachmentIds is required.' });
        }

        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache',
          Connection: 'keep-alive',
          'X-Accel-Buffering': 'no',
        });
        let clientDisconnected = false;
        const closeAguiStream = () => {
          clientDisconnected = true;
          activeSseCleanups.delete(closeAguiStream);
          if (!res.writableEnded) res.end();
        };
        activeSseCleanups.add(closeAguiStream);
        req.on('close', () => {
          clientDisconnected = true;
          activeSseCleanups.delete(closeAguiStream);
        });
        // Track runIds initiated during this HTTP request so concurrent runs in the same room don't interleave
        const ownedRunIds = new Set<string>();
        const preExistingRunIds = new Set(engine.listActiveRuns().map((r) => r.runId));
        const unsubscribe = engine.realtime.subscribe(channelId, (ev) => {
          if (clientDisconnected || res.writableEnded) return;
          if (ev.type === 'agui_event' && ev.payload.event && typeof ev.payload.event === 'object') {
            const ag = ev.payload.event as Record<string, unknown>;
            const rid = typeof ag.runId === 'string' ? ag.runId : undefined;
            if (rid) {
              if (preExistingRunIds.has(rid)) return;
              if (ag.type === 'RUN_STARTED') ownedRunIds.add(rid);
              else if (ownedRunIds.size > 0 && !ownedRunIds.has(rid)) return;
            }
            if (res.writableLength <= 512 * 1024) {
              res.write(`data: ${JSON.stringify(ag)}\n\n`);
            }
          }
        });
        try {
          await engine.sendMessage({
            channelId,
            actorUserId: sessionUser.id,
            content,
            ...(attachmentIds.length > 0 ? { attachmentIds } : {}),
            initiatorKind: 'person',
          });
        } catch (err) {
          if (!clientDisconnected && !res.writableEnded) {
            const errEv = {
              type: 'RUN_ERROR',
              threadId: channelId,
              runId: `run_err_${Date.now()}`,
              message: err instanceof Error ? err.message : String(err),
              timestamp: Date.now(),
            };
            res.write(`data: ${JSON.stringify(errEv)}\n\n`);
          }
        } finally {
          unsubscribe();
          activeSseCleanups.delete(closeAguiStream);
          if (!res.writableEnded) res.end();
        }
        return;
      }

      // Resolve Approval (approverUserId strictly from sessionUser.id)
      const apMatch = pathname.match(new RegExp(`^${orgPrefixRe}/approvals/([^/]+)$`));
      if (apMatch && method === 'POST') {
        const body = await readJson(req);
        const result = await engine.resolveApproval({
          requestId: decodeURIComponent(apMatch[1]!),
          approverUserId: sessionUser.id,
          decision: body.decision as 'approve' | 'deny',
          actionToken: String(body.actionToken ?? ''),
          inputHash: String(body.inputHash ?? ''),
          resumeRun: body.resumeRun !== undefined ? Boolean(body.resumeRun) : undefined,
        });
        return sendJson(res, 200, result);
      }

      // Memory Review & Deletion (routed through Grantbound policy with sessionUser.id)
      const memReviewMatch = pathname.match(new RegExp(`^${orgPrefixRe}/memories/([^/]+)/review$`));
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
      const memDeleteMatch = pathname.match(new RegExp(`^${orgPrefixRe}/memories/([^/]+)$`));
      if (memDeleteMatch && method === 'DELETE') {
        const memId = decodeURIComponent(memDeleteMatch[1]!);
        const deleted = engine.deleteMemory(memId, sessionUser.id);
        if (!deleted) return sendJson(res, 404, { error: 'memory_not_found' });
        return sendJson(res, 200, { deleted: true, memoryId: memId });
      }

      // Native Grantbound Receipt Reversal (`gb.reverse()`)
      const receiptReverseMatch = pathname.match(new RegExp(`^${orgPrefixRe}/receipts/([^/]+)/reverse$`));
      if (receiptReverseMatch && method === 'POST') {
        if (!canWriteWorkspace) {
          return sendJson(res, 403, { error: 'forbidden', detail: 'Read-only roles cannot reverse receipts.' });
        }
        const receiptId = decodeURIComponent(receiptReverseMatch[1]!);
        const result = await engine.reverseReceipt(receiptId, sessionUser.id);
        return sendJson(res, 200, { reversed: true, receiptId, result });
      }

      // S3 / MinIO WORM Object Lock Audit Archival (Admin / Audit export permission required)
      if (pathname === `${orgPrefix}/audit/archive-s3` && method === 'POST') {
        if (!(await requireAdmin(res, sessionUser, 'cp.audit.export'))) return;
        const body = await readJson(req);
        const limit = body.limit ? Number(body.limit) : 5000;
        const archived = await engine.archiveAuditToS3(sessionUser.id, Number.isFinite(limit) ? limit : 5000);
        return sendJson(res, 200, { archived });
      }

      // SIEM & Compliance Audit Exports (Streaming, Zero Truncation, Filter-Aware, Backpressure-Safe, Self-Audited)
      const auditExportMatch = pathname.match(new RegExp(`^${orgPrefixRe}/audit/export\\.(csv|ocsf|cef|json)$`));
      if (auditExportMatch && method === 'GET') {
        if (!(await requireAdmin(res, sessionUser, 'cp.audit.export'))) return;
        const format = auditExportMatch[1] as 'csv' | 'ocsf' | 'cef' | 'json';
        const exportFilters = {
          actorId: url.searchParams.get('actorId') || undefined,
          botId: url.searchParams.get('botId') || undefined,
          channelId: url.searchParams.get('channelId') || undefined,
          capability: url.searchParams.get('capability') || undefined,
          decision: url.searchParams.get('decision') || undefined,
          initiatorKind: url.searchParams.get('initiatorKind') || undefined,
          guardrailOnly: url.searchParams.get('guardrailOnly') === '1',
          q: url.searchParams.get('q') || undefined,
          from: url.searchParams.get('from') || undefined,
          to: url.searchParams.get('to') || undefined,
          afterSeq: url.searchParams.get('afterSeq') ? Number(url.searchParams.get('afterSeq')) : undefined,
          beforeSeq: url.searchParams.get('beforeSeq') ? Number(url.searchParams.get('beforeSeq')) : undefined,
          limit: url.searchParams.get('limit') ? Number(url.searchParams.get('limit')) : undefined,
          order: 'asc' as const,
        };

        const dateStamp = new Date().toISOString().slice(0, 10);
        const mimeByFormat: Record<typeof format, string> = {
          csv: 'text/csv; charset=utf-8',
          ocsf: 'application/x-ndjson; charset=utf-8',
          cef: 'text/plain; charset=utf-8',
          json: 'application/json; charset=utf-8',
        };
        const extByFormat: Record<typeof format, string> = {
          csv: 'csv',
          ocsf: 'ocsf.ndjson',
          cef: 'cef.log',
          json: 'json',
        };

        res.writeHead(200, {
          'Content-Type': mimeByFormat[format],
          'Content-Disposition': `attachment; filename="grantbound-audit-${dateStamp}.${extByFormat[format]}"`,
          'Cache-Control': 'no-store',
        });

        const writeChunkWithBackpressure = async (chunk: string): Promise<boolean> => {
          if (res.destroyed || res.writableEnded) return false;
          if (!res.write(chunk)) {
            await new Promise<void>((resolveDrain) => {
              const onDone = () => {
                res.off('drain', onDone);
                res.off('close', onDone);
                resolveDrain();
              };
              res.once('drain', onDone);
              res.once('close', onDone);
            });
          }
          return !res.destroyed && !res.writableEnded;
        };

        let exportedCount = 0;
        if (format === 'csv') {
          await writeChunkWithBackpressure(`${AUDIT_CSV_HEADER}\n`);
          exportedCount = await engine.store.streamAuditEventsAsync(engine.orgId, exportFilters, async (batch) =>
            writeChunkWithBackpressure(`${batch.map((ev) => formatAuditCsvRow(ev)).join('\n')}\n`),
          );
        } else if (format === 'ocsf') {
          exportedCount = await engine.store.streamAuditEventsAsync(engine.orgId, exportFilters, async (batch) =>
            writeChunkWithBackpressure(`${batch.map((ev) => JSON.stringify(toOcsfEvent(ev))).join('\n')}\n`),
          );
        } else if (format === 'cef') {
          exportedCount = await engine.store.streamAuditEventsAsync(engine.orgId, exportFilters, async (batch) =>
            writeChunkWithBackpressure(`${batch.map((ev) => toCefLine(ev)).join('\n')}\n`),
          );
        } else {
          const chainSummary = engine.store.getAuditChainSummary(engine.orgId);
          await writeChunkWithBackpressure(
            `{"orgId":${JSON.stringify(engine.orgId)},"exportedAt":${JSON.stringify(new Date().toISOString())},"auditChain":${JSON.stringify(chainSummary)},"events":[`,
          );
          let first = true;
          exportedCount = await engine.store.streamAuditEventsAsync(engine.orgId, exportFilters, async (batch) => {
            const pieces: string[] = [];
            for (const ev of batch) {
              pieces.push(`${first ? '' : ','}${JSON.stringify(ev)}`);
              first = false;
            }
            return writeChunkWithBackpressure(pieces.join(''));
          });
          await writeChunkWithBackpressure(']}');
        }
        if (!res.writableEnded) res.end();

        // Record immutable compliance audit trail entry for the export itself
        engine.store.appendAuditEvent({
          orgId: engine.orgId,
          actorId: sessionUser.id,
          initiatorKind: 'person',
          credentialKind: 'local_session',
          guardrailTriggered: false,
          capability: 'audit.export',
          decision: 'allowed',
          summary: `Exported ${exportedCount} audit event(s) as ${format.toUpperCase()}`,
        });
        return;
      }

      // =========================================================================
      // Wave 6: First-Class Artifacts, Computer 2.0 Interactive Input & Files, Takeovers
      // =========================================================================

      // List / Create Artifacts
      if (pathname === `${orgPrefix}/artifacts` && method === 'GET') {
        const channelId = url.searchParams.get('channelId') || undefined;
        const kind = url.searchParams.get('kind') || undefined;
        const limit = url.searchParams.get('limit') ? Number(url.searchParams.get('limit')) : 200;
        const artifacts = engine.listArtifactsForUser(sessionUser.id, {
          channelId,
          kind,
          limit: Number.isFinite(limit) ? limit : 200,
        });
        return sendJson(res, 200, { artifacts }, req);
      }

      if (pathname === `${orgPrefix}/artifacts` && method === 'POST') {
        if (!canWriteWorkspace) {
          return sendJson(res, 403, { error: 'forbidden', detail: 'Read-only roles cannot publish artifacts.' });
        }
        const body = await readJson(req);
        const channelId = String(body.channelId ?? '').trim();
        const title = String(body.title ?? '').trim();
        const content = String(body.content ?? '');
        if (!channelId || !title) {
          return sendJson(res, 400, { error: 'validation_error', detail: 'channelId and title are required.' });
        }
        const artifact = engine.createArtifact({
          channelId,
          taskId: body.taskId ? String(body.taskId) : undefined,
          botId: body.botId ? String(body.botId) : undefined,
          createdByUserId: sessionUser.id,
          title,
          kind: normalizeArtifactKind(body.kind),
          content,
          summary: body.summary ? String(body.summary) : undefined,
        });
        return sendJson(res, 201, { artifact }, req);
      }

      // Render Artifact as zero-exfil sandboxed HTML (for same-origin <iframe sandbox="allow-scripts">)
      const artRenderMatch = pathname.match(new RegExp(`^${orgPrefixRe}/artifacts/([^/]+)/render$`));
      if (artRenderMatch && method === 'GET') {
        const artId = decodeURIComponent(artRenderMatch[1]!);
        const detail = engine.getArtifactForUser(artId, sessionUser.id);
        const requestedVersion = url.searchParams.get('version') ? Number(url.searchParams.get('version')) : undefined;
        let toRender = detail.artifact;
        if (requestedVersion && Number.isFinite(requestedVersion)) {
          const matchedVer = detail.versions.find((v) => v.version === requestedVersion);
          if (matchedVer) {
            toRender = { ...detail.artifact, content: matchedVer.content, currentVersion: matchedVer.version };
          }
        }
        const html = renderArtifactHtml(toRender);
        res.setHeader('X-Frame-Options', 'SAMEORIGIN');
        res.setHeader('Content-Security-Policy', ARTIFACT_SANDBOX_CSP);
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Cache-Control': 'no-store',
        });
        res.end(html);
        return;
      }

      // Export Artifact in air-gapped downloadable format
      const artExportMatch = pathname.match(new RegExp(`^${orgPrefixRe}/artifacts/([^/]+)/export$`));
      if (artExportMatch && method === 'GET') {
        const artId = decodeURIComponent(artExportMatch[1]!);
        const rawFmt = (url.searchParams.get('format') ?? 'md').toLowerCase();
        const format: ArtifactExportFormat =
          rawFmt === 'html' || rawFmt === 'csv' || rawFmt === 'xls' || rawFmt === 'doc' || rawFmt === 'json'
            ? rawFmt
            : 'md';
        const exported = engine.exportArtifactForUser(artId, sessionUser.id, format);
        res.writeHead(200, {
          'Content-Type': exported.contentType,
          'Content-Disposition': `attachment; filename="${exported.filename}"`,
          'Cache-Control': 'no-store',
        });
        res.end(exported.body);
        return;
      }

      // Artifact Versions
      const artVersionsMatch = pathname.match(new RegExp(`^${orgPrefixRe}/artifacts/([^/]+)/versions$`));
      if (artVersionsMatch && method === 'GET') {
        const artId = decodeURIComponent(artVersionsMatch[1]!);
        const detail = engine.getArtifactForUser(artId, sessionUser.id);
        return sendJson(res, 200, { versions: detail.versions }, req);
      }

      // Artifact Comments
      const artCommentsMatch = pathname.match(new RegExp(`^${orgPrefixRe}/artifacts/([^/]+)/comments$`));
      if (artCommentsMatch && method === 'POST') {
        const artId = decodeURIComponent(artCommentsMatch[1]!);
        const body = await readJson(req);
        const comment = engine.addArtifactComment(artId, sessionUser.id, String(body.content ?? ''));
        return sendJson(res, 201, { comment }, req);
      }

      // Artifact Get / Patch
      const artSingleMatch = pathname.match(new RegExp(`^${orgPrefixRe}/artifacts/([^/]+)$`));
      if (artSingleMatch && method === 'GET') {
        const artId = decodeURIComponent(artSingleMatch[1]!);
        const detail = engine.getArtifactForUser(artId, sessionUser.id);
        return sendJson(res, 200, detail, req);
      }

      if (artSingleMatch && method === 'PATCH') {
        const artId = decodeURIComponent(artSingleMatch[1]!);
        const body = await readJson(req);
        const updated = engine.updateArtifact({
          artifactId: artId,
          actorId: sessionUser.id,
          content: String(body.content ?? ''),
          changeNote: body.changeNote ? String(body.changeNote) : undefined,
          title: body.title ? String(body.title) : undefined,
          summary: body.summary !== undefined ? String(body.summary) : undefined,
        });
        return sendJson(res, 200, { artifact: updated }, req);
      }

      // Computer 2.0 Interactive Input (strictly gated by single-holder Takeover Lock)
      const compInputMatch = pathname.match(new RegExp(`^${orgPrefixRe}/bots/([^/]+)/computer/input$`));
      if (compInputMatch && method === 'POST') {
        const botId = decodeURIComponent(compInputMatch[1]!);
        const body = await readJson(req);
        const scopeKey = String(body.scopeKey ?? `user_${sessionUser.id}`);
        const inputKind = String(body.inputKind ?? 'pointer_click') as
          | 'pointer_click'
          | 'key_press'
          | 'type_text'
          | 'scroll';
        const result = await engine.interactiveComputerInput({
          actorUserId: sessionUser.id,
          botId,
          scopeKey,
          inputKind,
          x: body.x !== undefined ? Number(body.x) : undefined,
          y: body.y !== undefined ? Number(body.y) : undefined,
          key: body.key !== undefined ? String(body.key) : undefined,
          text: body.text !== undefined ? String(body.text) : undefined,
          deltaY: body.deltaY !== undefined ? Number(body.deltaY) : undefined,
        });
        return sendJson(res, 200, result, req);
      }

      // Computer 2.0 Live Sandbox Files List & Read
      const compFilesMatch = pathname.match(new RegExp(`^${orgPrefixRe}/bots/([^/]+)/computer/files$`));
      if (compFilesMatch && method === 'GET') {
        const botId = decodeURIComponent(compFilesMatch[1]!);
        const scopeKey = url.searchParams.get('scopeKey') || `user_${sessionUser.id}`;
        const dir = url.searchParams.get('dir') || '';
        const files = engine.listComputerFiles(botId, scopeKey, sessionUser.id, dir);
        return sendJson(res, 200, { botId, scopeKey, dir, files }, req);
      }

      const compFileMatch = pathname.match(new RegExp(`^${orgPrefixRe}/bots/([^/]+)/computer/file$`));
      if (compFileMatch && method === 'GET') {
        const botId = decodeURIComponent(compFileMatch[1]!);
        const scopeKey = url.searchParams.get('scopeKey') || `user_${sessionUser.id}`;
        const relPath = url.searchParams.get('path') || '';
        if (!relPath) {
          return sendJson(res, 400, { error: 'validation_error', detail: 'path query parameter is required.' });
        }
        const file = engine.readComputerFile(botId, scopeKey, relPath, sessionUser.id);
        return sendJson(res, 200, file, req);
      }

      // Resolve Proactive Computer Takeover Request
      const takeoverResolveMatch = pathname.match(new RegExp(`^${orgPrefixRe}/takeovers/([^/]+)/resolve$`));
      if (takeoverResolveMatch && method === 'POST') {
        const takeoverId = decodeURIComponent(takeoverResolveMatch[1]!);
        const body = await readJson(req);
        const takeover = engine.resolveComputerTakeoverRequest(takeoverId, sessionUser.id, {
          releaseControl: body.releaseControl !== false,
        });
        return sendJson(res, 200, { takeover }, req);
      }

      // =========================================================================
      // Wave 7: Skills Registry, Zero-Exposure Browser Login Vault & Remote AG-UI
      // =========================================================================

      // Skills Registry
      if (pathname === `${orgPrefix}/skills` && method === 'GET') {
        const botId = url.searchParams.get('botId') || undefined;
        const skills = engine.listSkillsForUser(sessionUser.id, botId);
        return sendJson(res, 200, { skills }, req);
      }

      if (pathname === `${orgPrefix}/skills` && method === 'POST') {
        const body = await readJson(req);
        const skill = engine.createSkill({
          slug: String(body.slug ?? body.name ?? ''),
          name: String(body.name ?? ''),
          description: body.description ? String(body.description) : '',
          instructions: String(body.instructions ?? ''),
          scope: body.scope === 'org' || body.scope === 'bot' ? body.scope : 'personal',
          botId: body.botId ? String(body.botId) : undefined,
          ownerUserId: sessionUser.id,
          proposedByBot: Boolean(body.proposedByBot),
        });
        return sendJson(res, 201, { skill }, req);
      }

      const skillApproveMatch = pathname.match(new RegExp(`^${orgPrefixRe}/skills/([^/]+)/approve$`));
      if (skillApproveMatch && method === 'POST') {
        const skill = engine.approveSkill(decodeURIComponent(skillApproveMatch[1]!), sessionUser.id);
        return sendJson(res, 200, { skill }, req);
      }

      const skillSingleMatch = pathname.match(new RegExp(`^${orgPrefixRe}/skills/([^/]+)$`));
      if (skillSingleMatch && method === 'PATCH') {
        const body = await readJson(req);
        const skill = engine.updateSkill(decodeURIComponent(skillSingleMatch[1]!), sessionUser.id, {
          name: body.name !== undefined ? String(body.name) : undefined,
          description: body.description !== undefined ? String(body.description) : undefined,
          instructions: body.instructions !== undefined ? String(body.instructions) : undefined,
          status:
            body.status === 'active' || body.status === 'pending_review' || body.status === 'disabled'
              ? body.status
              : undefined,
        });
        return sendJson(res, 200, { skill }, req);
      }

      if (skillSingleMatch && method === 'DELETE') {
        const removed = engine.deleteSkill(decodeURIComponent(skillSingleMatch[1]!), sessionUser.id);
        return sendJson(res, 200, { removed }, req);
      }

      // Zero-Exposure Browser Login Vault (metadata only on GET; KMS-encrypted password on POST)
      if (pathname === `${orgPrefix}/browser-logins` && method === 'GET') {
        const browserLogins = engine.listBrowserLoginsForUser(sessionUser.id);
        return sendJson(res, 200, { browserLogins }, req);
      }

      if (pathname === `${orgPrefix}/browser-logins` && method === 'POST') {
        const body = await readJson(req);
        const login = await engine.createBrowserLogin({
          actorUserId: sessionUser.id,
          label: String(body.label ?? ''),
          hostname: String(body.hostname ?? ''),
          username: String(body.username ?? ''),
          password: String(body.password ?? ''),
          botId: body.botId ? String(body.botId) : undefined,
          usernameSelector: body.usernameSelector ? String(body.usernameSelector) : undefined,
          passwordSelector: body.passwordSelector ? String(body.passwordSelector) : undefined,
          submitSelector: body.submitSelector ? String(body.submitSelector) : undefined,
        });
        return sendJson(res, 201, { login }, req);
      }

      const loginFillMatch = pathname.match(new RegExp(`^${orgPrefixRe}/browser-logins/([^/]+)/fill$`));
      if (loginFillMatch && method === 'POST') {
        const body = await readJson(req);
        const botId = String(body.botId ?? '').trim();
        const scopeKey = String(body.scopeKey ?? `user_${sessionUser.id}`).trim();
        if (!botId) {
          return sendJson(res, 400, { error: 'validation_error', detail: 'botId is required.' });
        }
        const result = await engine.fillBrowserLogin({
          loginId: decodeURIComponent(loginFillMatch[1]!),
          botId,
          scopeKey,
          actorUserId: sessionUser.id,
        });
        return sendJson(res, 200, result, req);
      }

      const loginSingleMatch = pathname.match(new RegExp(`^${orgPrefixRe}/browser-logins/([^/]+)$`));
      if (loginSingleMatch && method === 'DELETE') {
        const removed = engine.deleteBrowserLogin(decodeURIComponent(loginSingleMatch[1]!), sessionUser.id);
        return sendJson(res, 200, { removed }, req);
      }

      // External AG-UI SSRF Preflight Check
      if (pathname === `${orgPrefix}/remote-agui/test` && method === 'POST') {
        const body = await readJson(req);
        const result = engine.testRemoteAguiEndpoint({
          endpointUrl: String(body.endpointUrl ?? ''),
          allowPrivateLoopback: body.allowPrivateLoopback === true,
        });
        return sendJson(res, result.allowed ? 200 : 403, result, req);
      }

      sendProblem(res, 404, 'NOT_FOUND', `Route not found: ${method} ${pathname}`);
    } catch (err) {
      if (err instanceof PayloadTooLargeError) {
        sendProblem(res, 413, 'PAYLOAD_TOO_LARGE', err.message);
        return;
      }
      const msg = err instanceof Error ? err.message : String(err);
      const isForbidden =
        msg.includes('DENIED') ||
        msg.includes('UNAUTHORIZED') ||
        msg.includes('NOT_AUTHORIZED') ||
        msg.includes('FORBIDDEN') ||
        msg.includes('DISABLED') ||
        msg.includes('MISMATCH') ||
        msg.includes('INVALID') ||
        msg.includes('PROTECTED') ||
        msg.includes('OWNER_ROLE_REQUIRED') ||
        msg.includes('TAKEOVER_REQUIRED') ||
        msg.includes('SANDBOX_PATH_ESCAPE') ||
        msg.includes('BOT_NOT_ACCESSIBLE') ||
        msg.includes('BOT_NOT_IN_CHANNEL') ||
        msg.includes('SSRF_') ||
        msg.includes('ADMIN_ONLY') ||
        msg.includes('ADMIN_REQUIRED') ||
        msg.includes('BOT_OWNER_REQUIRED') ||
        msg.includes('HTTPS_REQUIRED') ||
        msg.includes('SSO_ONLY_ACCOUNT');
      if (isForbidden) {
        sendProblem(res, 403, 'REQUEST_ERROR', msg);
        return;
      }
      const isSystemError =
        err instanceof TypeError ||
        err instanceof RangeError ||
        err instanceof ReferenceError ||
        /^(?:SQLITE_|ERR_|ENOENT|EACCES|EPERM|ECONN|ETIMEDOUT|ENOTFOUND|EBUSY|EPIPE)/.test(msg);
      const isClientDomainError =
        !isSystemError &&
        (err instanceof SyntaxError || /^[A-Z][A-Z0-9_]{2,}(?::|$)/.test(msg));
      if (isClientDomainError) {
        sendProblem(res, 400, 'REQUEST_ERROR', msg);
        return;
      }
      sendProblem(res, 500, 'INTERNAL_ERROR', 'An unexpected internal error occurred.');
    }
  });

  server.on('close', closeSseClients);
  (server as Server & { closeSseClients?: () => void }).closeSseClients = closeSseClients;
  return server;
}

function appendVaryHeader(res: ServerResponse, token: string): void {
  const existing = res.getHeader('Vary');
  const existingList = Array.isArray(existing)
    ? existing.join(',').split(',')
    : typeof existing === 'string'
      ? existing.split(',')
      : [];
  const normalized = existingList.map((s) => s.trim()).filter(Boolean);
  if (!normalized.some((v) => v.toLowerCase() === token.toLowerCase())) {
    normalized.push(token);
  }
  res.setHeader('Vary', normalized.join(', '));
}

function extractBearer(req: IncomingMessage): string {
  const auth = req.headers.authorization ?? '';
  return auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
}

function safeEqualUtf8(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  return bufA.length === bufB.length && timingSafeEqual(bufA, bufB);
}

function sendJson(res: ServerResponse, status: number, body: unknown, req?: IncomingMessage): void {
  const raw = JSON.stringify(body);
  const acceptEncoding = String(req?.headers['accept-encoding'] ?? '');
  if (raw.length >= 4096 && /\bgzip\b/i.test(acceptEncoding)) {
    gzip(Buffer.from(raw, 'utf8'), { level: 5 }, (err, gz) => {
      if (res.writableEnded) return;
      if (err || !gz) {
        res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(raw);
        return;
      }
      appendVaryHeader(res, 'Accept-Encoding');
      res.writeHead(status, {
        'Content-Type': 'application/json; charset=utf-8',
        'Content-Encoding': 'gzip',
      });
      res.end(gz);
    });
    return;
  }
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(raw);
}

function sendProblem(res: ServerResponse, status: number, title: string, detail: string): void {
  res.writeHead(status, { 'Content-Type': 'application/problem+json; charset=utf-8' });
  res.end(JSON.stringify({ status, title, detail }));
}

async function readRawBody(req: IncomingMessage, maxBytes = MAX_BODY_BYTES): Promise<string> {
  const chunks: Buffer[] = [];
  let totalBytes = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    totalBytes += buf.length;
    if (totalBytes > maxBytes) {
      throw new PayloadTooLargeError(maxBytes);
    }
    chunks.push(buf);
  }
  return Buffer.concat(chunks).toString('utf8');
}

async function readJson(req: IncomingMessage, maxBytes = MAX_BODY_BYTES): Promise<Record<string, unknown>> {
  const raw = (await readRawBody(req, maxBytes)).trim();
  return raw ? (JSON.parse(raw) as Record<string, unknown>) : {};
}

