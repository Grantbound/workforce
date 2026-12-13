import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { existsSync, readFileSync, statSync } from 'node:fs';
import { extname, join, resolve } from 'node:path';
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
} from './auth.js';
import { executeTypedBotHandoff } from './handoff.js';
import { handleMcpJsonRpc, type JsonRpcRequest } from './mcp.js';
import type { WorkforceEngine } from './runtime.js';
import { exportAuditCsv, toCefLine, toOcsfEvent } from './siem.js';
import type { ChannelPermissions, InitiatorKind } from './types.js';

export interface WorkforceServerOptions {
  engine: WorkforceEngine;
  host?: string;
  port?: number;
  staticDir?: string;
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

export function createWorkforceServer(options: WorkforceServerOptions): Server {
  const { engine } = options;
  const staticRoot = options.staticDir ? resolve(options.staticDir) : undefined;
  const pushSubscriptions = new Map<string, Record<string, unknown>>();

  return createServer(async (req, res) => {
    try {
      const url = new URL(req.url ?? '/', `http://${req.headers.host ?? '127.0.0.1'}`);
      const pathname = url.pathname;
      const method = req.method ?? 'GET';

      // Localhost / private CORS for dev Vite UI
      res.setHeader('Access-Control-Allow-Origin', req.headers.origin ?? '*');
      if (req.headers.origin) {
        res.setHeader('Access-Control-Allow-Credentials', 'true');
      }
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PATCH, DELETE, OPTIONS');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-Actor-User-Id, X-Require-Session, Idempotency-Key');
      if (method === 'OPTIONS') {
        res.writeHead(204);
        res.end();
        return;
      }

      if (pathname === '/api/v1/health' && method === 'GET') {
        return sendJson(res, 200, {
          ok: true,
          orgId: engine.orgId,
          profile: process.env.DATABASE_URL ? 'postgres-enterprise' : 'single-node-sqlite',
          telemetry: 'disabled',
          auditChain: engine.store.verifyAuditChain(engine.orgId),
        });
      }

      // SCIM 2.0 Directory Provisioning & Instant Offboarding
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
        const result = await engine.deactivateUserScim(bearer, scimUserMatch[1]!);
        return sendJson(res, 200, result);
      }

      const orgPrefix = `/api/v1/orgs/${engine.orgId}`;

      // SSE realtime stream with Last-Event-ID replay
      if (pathname === `${orgPrefix}/events` && method === 'GET') {
        const channelId = url.searchParams.get('channelId') ?? '*';
        const lastSeq = Number(req.headers['last-event-id'] ?? url.searchParams.get('afterSeq') ?? 0);
        res.writeHead(200, {
          'Content-Type': 'text/event-stream',
          'Cache-Control': 'no-cache',
          Connection: 'keep-alive',
        });
        for (const ev of engine.realtime.replay(channelId, lastSeq)) {
          res.write(`id: ${ev.seq}\nevent: ${ev.type}\ndata: ${JSON.stringify(ev)}\n\n`);
        }
        const unsubscribe = engine.realtime.subscribe(channelId, (ev) => {
          res.write(`id: ${ev.seq}\nevent: ${ev.type}\ndata: ${JSON.stringify(ev)}\n\n`);
        });
        req.on('close', () => unsubscribe());
        return;
      }

      // Native MCP Server over HTTP (JSON-RPC 2.0 exposing full Workforce functionality behind Grantbound)
      if (pathname === '/mcp' && method === 'POST') {
        const body = (await readJson(req)) as unknown as JsonRpcRequest;
        const rpcResponse = await handleMcpJsonRpc(engine, body);
        if (!rpcResponse) {
          res.writeHead(204);
          res.end();
          return;
        }
        return sendJson(res, 200, rpcResponse);
      }

      // --- Session Auth Helpers (HttpOnly Cookie + Scrypt Password Hashing) ---
      const isHttpsReq = req.headers['x-forwarded-proto'] === 'https';
      const resolveSessionUser = () => {
        const cookies = parseCookies(req.headers.cookie);
        const rawTok = cookies[SESSION_COOKIE_NAME];
        if (!rawTok) return undefined;
        const sess = engine.store.getSessionByTokenHash(hashSessionToken(rawTok));
        if (!sess) return undefined;
        if (Date.parse(sess.expiresAt) <= Date.now()) {
          engine.store.deleteSessionByTokenHash(sess.tokenHash);
          return undefined;
        }
        const u = engine.store.getUser(sess.userId);
        if (!u || !u.active) {
          engine.store.deleteSessionByTokenHash(sess.tokenHash);
          return undefined;
        }
        return u;
      };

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

      // Session Auth Endpoints
      if (pathname === `${orgPrefix}/auth/me` && method === 'GET') {
        const users = engine.store.listUsers(engine.orgId);
        const sessionUser = resolveSessionUser();
        return sendJson(res, 200, {
          authenticated: Boolean(sessionUser),
          hasUsers: users.length > 0,
          user: sessionUser,
          idpProviders: engine.identity.listProviders(engine.orgId),
        });
      }

      if (pathname === `${orgPrefix}/auth/login` && method === 'POST') {
        const body = await readJson(req);
        const email = String(body.email ?? '').trim();
        const password = String(body.password ?? '');
        if (!email || !password) {
          return sendJson(res, 400, { error: 'validation_error', detail: 'Email and password are required.' });
        }
        const user = engine.store.getUserByEmail(engine.orgId, email);
        if (!user) {
          return sendJson(res, 401, { error: 'invalid_credentials', detail: 'Invalid email or password.' });
        }
        if (!user.active) {
          return sendJson(res, 403, {
            error: 'account_deactivated',
            detail: 'This account has been deactivated. Contact a workspace admin.',
          });
        }
        const storedHash = engine.store.getUserPasswordHash(user.id);
        if (storedHash) {
          if (!verifyPassword(password, storedHash)) {
            return sendJson(res, 401, { error: 'invalid_credentials', detail: 'Invalid email or password.' });
          }
        } else {
          // Legacy upgraded user without a password yet: allow first-time password enrollment (6+ chars)
          if (password.length < 6) {
            return sendJson(res, 400, {
              error: 'password_too_short',
              detail: 'Please choose a password of at least 6 characters to secure your account.',
            });
          }
          engine.store.setUserPasswordHash(user.id, hashPassword(password));
        }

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
          'Set-Cookie': buildClearSessionCookie(),
        });
        res.end(JSON.stringify({ ok: true }));
        return;
      }

      if (pathname === `${orgPrefix}/auth/password` && method === 'POST') {
        const sessionUser = resolveSessionUser();
        const body = await readJson(req);
        const targetUserId = String(body.targetUserId ?? sessionUser?.id ?? '').trim();
        const newPassword = String(body.newPassword ?? '');
        if (!sessionUser) {
          return sendJson(res, 401, { error: 'unauthenticated', detail: 'Sign in to change password.' });
        }
        if (newPassword.length < 6) {
          return sendJson(res, 400, { error: 'password_too_short', detail: 'New password must be at least 6 characters.' });
        }
        const isSelf = targetUserId === sessionUser.id;
        const isAdmin = sessionUser.roles.includes('admin');
        if (!isSelf && !isAdmin) {
          return sendJson(res, 403, { error: 'forbidden', detail: 'Only workspace admins can reset another user password.' });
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
        const target = engine.store.getUser(targetUserId);
        if (!target) return sendJson(res, 404, { error: 'user_not_found' });
        engine.store.setUserPasswordHash(target.id, hashPassword(newPassword));
        return sendJson(res, 200, { ok: true });
      }

      // Aggregated workspace & governance state for UI bootstrap
      if (pathname === `${orgPrefix}/state` && method === 'GET') {
        const users = engine.store.listUsers(engine.orgId);
        const sessionUser = resolveSessionUser();
        const requireSession = req.headers['x-require-session'] === '1';
        if (requireSession && users.length > 0 && !sessionUser) {
          return sendJson(res, 401, { error: 'unauthenticated', detail: 'Please sign in to access this workspace.' });
        }
        const actorUserId = sessionUser
          ? sessionUser.id
          : String(req.headers['x-actor-user-id'] ?? url.searchParams.get('userId') ?? '');
        const activeUser = sessionUser ?? users.find((u) => u.id === actorUserId) ?? users[0];
        const bots = engine.store.listBots(engine.orgId);
        const channels = activeUser ? engine.store.listChannelsForUser(engine.orgId, activeUser.id) : [];
        const approvals = engine.store.listPendingApprovals(engine.orgId);
        const auditEvents = engine.store.listAuditEvents(engine.orgId, 100);
        const memories = engine.store.listMemories(engine.orgId);
        const shares = engine.store.listBotShares(engine.orgId);
        const computers = engine.supervisor.listSnapshots(engine.orgId);
        const routines = engine.routines.listRoutines();
        const checkpoints = engine.store.listCheckpoints(engine.orgId, 50);
        const channelGuardrails = engine.store.listChannelGuardrails(engine.orgId);
        const policyMatrix = engine.kernel.getPolicyMatrix(bots);
        const connectors = engine.connectors.listConnectors().map((c) => ({
          ...c,
          userConnected: activeUser ? engine.connectors.isUserConnected(activeUser.id, c.id) : false,
          accessByBot: Object.fromEntries(
            bots.map((b) => [b.id, activeUser ? engine.connectors.resolveAccessState(activeUser.id, b.id, c.id) : 'not_granted']),
          ),
        }));
        return sendJson(res, 200, {
          orgId: engine.orgId,
          activeUser,
          users,
          bots,
          shares,
          channels,
          approvals,
          memories,
          auditEvents,
          auditChain: engine.store.verifyAuditChain(engine.orgId),
          computers,
          routines,
          checkpoints,
          channelGuardrails,
          policyMatrix,
          connectors,
          accessRequests: engine.connectors.listAccessRequests(engine.orgId),
          secrets: engine.vault.listMetadata(engine.orgId),
          idpProviders: engine.identity.listProviders(engine.orgId),
          modelEndpoints: engine.modelRouter.listEndpoints(),
          dlpStats: engine.modelRouter.getDlpStats(),
          usage: engine.modelRouter.circuitBreaker.snapshot(),
          pushSubscribersCount: pushSubscriptions.size,
          activeRuns: engine.listActiveRuns(),
          bridges: engine.bridges.listSnapshots(),
        });
      }

      // Create User (First-Run Admin Setup or Add Teammate)
      if (pathname === `${orgPrefix}/users` && method === 'POST') {
        const body = await readJson(req);
        const displayName = String(body.displayName ?? '').trim();
        const email = String(body.email ?? '').trim();
        const password = typeof body.password === 'string' ? body.password : '';
        if (!displayName || !email) {
          return sendJson(res, 400, { error: 'validation_error', detail: 'displayName and email are required.' });
        }
        const existingEmail = engine.store.getUserByEmail(engine.orgId, email);
        if (existingEmail) {
          return sendJson(res, 409, { error: 'email_exists', detail: `A user with email "${email}" already exists.` });
        }
        const isFirstUser = engine.store.listUsers(engine.orgId).length === 0;
        const roles = Array.isArray(body.roles)
          ? (body.roles as string[])
          : isFirstUser
            ? ['admin', 'member']
            : ['member'];
        const user = engine.createUser({
          displayName,
          email,
          roles,
          groups: Array.isArray(body.groups) ? (body.groups as string[]) : ['all-employees'],
        });
        if (password.length >= 6) {
          engine.store.setUserPasswordHash(user.id, hashPassword(password));
        }
        if (isFirstUser) {
          const setCookie = issueSessionCookie(user.id);
          res.writeHead(201, {
            'Content-Type': 'application/json; charset=utf-8',
            'Set-Cookie': setCookie,
          });
          res.end(JSON.stringify({ user }));
          return;
        }
        return sendJson(res, 201, { user });
      }

      // Update User (Profile Preferences, Role Access Control, Activate/Deactivate)
      const userPatchMatch = pathname.match(new RegExp(`^${orgPrefix}/users/([^/]+)$`));
      if (userPatchMatch && method === 'PATCH') {
        const uid = decodeURIComponent(userPatchMatch[1]!);
        const existing = engine.store.getUser(uid);
        if (!existing) return sendJson(res, 404, { error: 'user_not_found' });
        const body = await readJson(req);
        const updated = {
          ...existing,
          displayName: body.displayName !== undefined ? String(body.displayName).trim() || existing.displayName : existing.displayName,
          email: body.email !== undefined ? String(body.email).trim() || existing.email : existing.email,
          roles: Array.isArray(body.roles) ? (body.roles as string[]) : existing.roles,
          groups: Array.isArray(body.groups) ? (body.groups as string[]) : existing.groups,
          active: body.active !== undefined ? Boolean(body.active) : existing.active,
        };
        engine.store.upsertUser(updated);
        if (typeof body.password === 'string' && body.password.length >= 6) {
          engine.store.setUserPasswordHash(updated.id, hashPassword(body.password));
        }
        if (!updated.active) {
          engine.connectors.revokeAllUserConnections(updated.id);
          engine.store.deleteSessionsForUser(updated.id);
        }
        return sendJson(res, 200, { user: updated });
      }

      // Create Bot
      if (pathname === `${orgPrefix}/bots` && method === 'POST') {
        const body = await readJson(req);
        const ownerUserId = String(body.ownerUserId);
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

      // Portable .gb-bot.yaml Export & Import
      const yamlMatch = pathname.match(new RegExp(`^${orgPrefix}/bots/([^/]+)/yaml$`));
      if (yamlMatch && method === 'GET') {
        const yaml = engine.exportBotYaml(yamlMatch[1]!);
        res.writeHead(200, { 'Content-Type': 'application/x-yaml; charset=utf-8' });
        res.end(yaml);
        return;
      }
      if (pathname === `${orgPrefix}/bots/import-yaml` && method === 'POST') {
        const body = await readJson(req);
        const bot = engine.importBotYaml(String(body.yaml), String(body.ownerUserId));
        return sendJson(res, 201, { bot });
      }

      // Share Bot & Revoke Share
      const shareMatch = pathname.match(new RegExp(`^${orgPrefix}/bots/([^/]+)/share$`));
      if (shareMatch && method === 'POST') {
        const body = await readJson(req);
        const share = engine.shareBot({
          botId: shareMatch[1]!,
          grantedByUserId: String(body.grantedByUserId),
          targetType: body.targetType as 'user' | 'group' | 'org',
          targetId: String(body.targetId),
        });
        return sendJson(res, 201, { share });
      }
      const shareRevokeMatch = pathname.match(new RegExp(`^${orgPrefix}/bots/([^/]+)/shares/([^/]+)$`));
      if (shareRevokeMatch && method === 'DELETE') {
        const actorUserId = String(url.searchParams.get('actorUserId') ?? engine.store.listUsers(engine.orgId)[0]?.id ?? '');
        const removed = engine.revokeBotShare(decodeURIComponent(shareRevokeMatch[2]!), actorUserId);
        return sendJson(res, 200, { removed });
      }

      // Update / Delete Bot (Coworker Settings & Permissions)
      const botSingleMatch = pathname.match(new RegExp(`^${orgPrefix}/bots/([^/]+)$`));
      if (botSingleMatch && method === 'PATCH') {
        const botId = decodeURIComponent(botSingleMatch[1]!);
        const body = await readJson(req);
        const actorUserId = String(body.actorUserId ?? engine.store.listUsers(engine.orgId)[0]?.id ?? '');
        const bot = engine.updateBot(botId, actorUserId, {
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
        const actorUserId = String(url.searchParams.get('actorUserId') ?? engine.store.listUsers(engine.orgId)[0]?.id ?? '');
        const removed = engine.deleteBot(botId, actorUserId);
        return sendJson(res, 200, { removed });
      }

      // Kill Switch & Resume (Bot & Org)
      const killMatch = pathname.match(new RegExp(`^${orgPrefix}/bots/([^/]+)/kill$`));
      if (killMatch && method === 'POST') {
        const body = await readJson(req);
        const result = await engine.killBot(killMatch[1]!, String(body.actorUserId ?? 'admin'));
        return sendJson(res, 200, result);
      }
      const resumeMatch = pathname.match(new RegExp(`^${orgPrefix}/bots/([^/]+)/resume$`));
      if (resumeMatch && method === 'POST') {
        const body = await readJson(req);
        engine.unfreezeBot(resumeMatch[1]!, String(body.actorUserId ?? 'admin'));
        return sendJson(res, 200, { resumed: true, botId: resumeMatch[1] });
      }
      if (pathname === `${orgPrefix}/kill-org` && method === 'POST') {
        const body = await readJson(req);
        const result = await engine.killOrg(String(body.actorUserId ?? 'admin'));
        return sendJson(res, 200, result);
      }

      // Isolated Bot Computer Controls ("Take Control", Navigate, Shell)
      const takeCtrlMatch = pathname.match(new RegExp(`^${orgPrefix}/computers/([^/]+)/take-control$`));
      if (takeCtrlMatch && method === 'POST') {
        const body = await readJson(req);
        const computer = engine.takeComputerControl(
          takeCtrlMatch[1]!,
          String(body.scopeKey),
          String(body.userId),
        );
        return sendJson(res, 200, { computer });
      }
      const relCtrlMatch = pathname.match(new RegExp(`^${orgPrefix}/computers/([^/]+)/release-control$`));
      if (relCtrlMatch && method === 'POST') {
        const body = await readJson(req);
        const computer = engine.releaseComputerControl(
          relCtrlMatch[1]!,
          String(body.scopeKey),
          String(body.userId),
        );
        return sendJson(res, 200, { computer });
      }

      // Dry-Run Policy Simulator
      if (pathname === `${orgPrefix}/policies/simulate` && method === 'POST') {
        const body = await readJson(req);
        const bot = engine.store.getBot(String(body.botId));
        const user = engine.store.getUser(String(body.actorUserId ?? 'usr_alice'));
        if (!bot || !user) return sendProblem(res, 404, 'NOT_FOUND', 'Bot or user not found');
        const simulation = await engine.kernel.simulatePolicy({
          bot,
          actorUser: user,
          capability: String(body.capability),
          initiatorKind: (body.initiatorKind as InitiatorKind) ?? 'person',
          externalInputGuardrail: Boolean(body.externalInputGuardrail),
        });
        return sendJson(res, 200, { simulation });
      }

      // One-Click Checkpoint Revert
      const revertMatch = pathname.match(new RegExp(`^${orgPrefix}/checkpoints/([^/]+)/revert$`));
      if (revertMatch && method === 'POST') {
        const body = await readJson(req);
        const result = engine.revertCheckpoint(revertMatch[1]!, String(body.actorUserId ?? 'usr_alice'));
        return sendJson(res, 200, result);
      }

      // Proactive Routines
      if (pathname === `${orgPrefix}/routines` && method === 'POST') {
        const body = await readJson(req);
        const routine = engine.routines.registerRoutine({
          name: String(body.name),
          botId: String(body.botId),
          channelId: String(body.channelId),
          ownerUserId: String(body.ownerUserId),
          triggerKind: (body.triggerKind as 'interval' | 'webhook') ?? 'interval',
          intervalMs: body.intervalMs ? Number(body.intervalMs) : 3600_000,
          prompt: String(body.prompt),
          maxDailyUsd: body.maxDailyUsd ? Number(body.maxDailyUsd) : 2.0,
        });
        return sendJson(res, 201, { routine });
      }
      const runRoutineMatch = pathname.match(new RegExp(`^${orgPrefix}/routines/([^/]+)/run$`));
      if (runRoutineMatch && method === 'POST') {
        const body = await readJson(req);
        const result = await engine.routines.fireRoutine(
          runRoutineMatch[1]!,
          body.webhookPayload ? String(body.webhookPayload) : undefined,
        );
        return sendJson(res, 200, result);
      }
      const toggleRoutineMatch = pathname.match(new RegExp(`^${orgPrefix}/routines/([^/]+)/toggle$`));
      if (toggleRoutineMatch && method === 'POST') {
        const body = await readJson(req);
        engine.routines.setEnabled(toggleRoutineMatch[1]!, Boolean(body.enabled));
        return sendJson(res, 200, { id: toggleRoutineMatch[1], enabled: Boolean(body.enabled) });
      }

      // Enterprise Connectors, MCP Gateway & Access Requests
      if (pathname === `${orgPrefix}/connectors/access-requests` && method === 'POST') {
        const body = await readJson(req);
        const request = engine.connectors.fileAccessRequest(
          engine.orgId,
          String(body.userId),
          String(body.botId),
          String(body.connectorId),
          String(body.reason ?? 'Workspace operational need'),
        );
        return sendJson(res, 201, { request });
      }
      const approveAccMatch = pathname.match(new RegExp(`^${orgPrefix}/connectors/access-requests/([^/]+)/approve$`));
      if (approveAccMatch && method === 'POST') {
        const request = engine.connectors.approveAccessRequest(approveAccMatch[1]!);
        return sendJson(res, 200, { request });
      }
      if (pathname === `${orgPrefix}/connectors/connect` && method === 'POST') {
        const body = await readJson(req);
        const uid = String(body.userId);
        const cid = String(body.connectorId);
        engine.connectors.connectUserOAuth(uid, cid);
        if (body.grantAllBots) {
          for (const b of engine.store.listBots(engine.orgId)) {
            engine.connectors.grantConnectorToBot(b.id, cid);
          }
        }
        return sendJson(res, 200, { connected: true });
      }
      if (pathname === `${orgPrefix}/connectors/disconnect` && method === 'POST') {
        const body = await readJson(req);
        engine.connectors.disconnectUserOAuth(String(body.userId), String(body.connectorId));
        return sendJson(res, 200, { disconnected: true });
      }
      if (pathname === `${orgPrefix}/connectors/grant` && method === 'POST') {
        const body = await readJson(req);
        const botId = String(body.botId);
        const connectorId = String(body.connectorId);
        const granted = body.granted !== false;
        if (granted) {
          engine.connectors.grantConnectorToBot(botId, connectorId);
        } else {
          engine.connectors.revokeConnectorFromBot(botId, connectorId);
        }
        return sendJson(res, 200, { botId, connectorId, granted });
      }
      if (pathname === `${orgPrefix}/connectors/mcp` && method === 'POST') {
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
            engine.connectors.grantConnectorToBot(b.id, connector.id);
          }
        }
        return sendJson(res, 201, { connector });
      }
      if (pathname === `${orgPrefix}/resume-all` && method === 'POST') {
        const body = await readJson(req);
        const actorUserId = String(body.actorUserId ?? 'admin');
        const bots = engine.store.listBots(engine.orgId);
        for (const b of bots) {
          if (b.frozen) engine.unfreezeBot(b.id, actorUserId);
        }
        return sendJson(res, 200, { resumedCount: bots.length });
      }

      // Enterprise Messaging Bridges (Slack Socket Mode + Events API & Microsoft Teams Bot Framework)
      if (pathname === `${orgPrefix}/bridges` && method === 'GET') {
        return sendJson(res, 200, { bridges: engine.bridges.listSnapshots() });
      }
      if (pathname === `${orgPrefix}/bridges` && method === 'POST') {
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
        const removed = engine.bridges.deleteBridge(decodeURIComponent(bridgePatchMatch[1]!));
        return sendJson(res, 200, { removed });
      }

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

      // Typed Multi-Bot Handoff
      if (pathname === `${orgPrefix}/handoff` && method === 'POST') {
        const body = await readJson(req);
        const result = await executeTypedBotHandoff(engine, {
          channelId: String(body.channelId),
          fromBotId: String(body.fromBotId),
          targetBotId: String(body.targetBotId),
          actorUserId: String(body.actorUserId),
          objective: String(body.objective),
          constraints: Array.isArray(body.constraints) ? (body.constraints as string[]) : [],
          expectedOutput: String(body.expectedOutput ?? 'Summary'),
          currentDepth: body.currentDepth ? Number(body.currentDepth) : 0,
          externalInputGuardrail: Boolean(body.externalInputGuardrail),
        });
        return sendJson(res, 200, result);
      }

      // BYOM Model Provider Management & Local Ollama/MLX Auto-Detection
      if (pathname === `${orgPrefix}/models/detect-local` && method === 'GET') {
        const detected = await detectLocalProviders();
        return sendJson(res, 200, detected);
      }
      if (pathname === `${orgPrefix}/models/test` && method === 'POST') {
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
        engine.setDefaultModelEndpoint(decodeURIComponent(modelDefaultMatch[1]!));
        return sendJson(res, 200, { defaultEndpointId: decodeURIComponent(modelDefaultMatch[1]!) });
      }
      const modelDeleteMatch = pathname.match(new RegExp(`^${orgPrefix}/models/([^/]+)$`));
      if (modelDeleteMatch && method === 'DELETE') {
        const removed = engine.removeModelEndpoint(decodeURIComponent(modelDeleteMatch[1]!));
        return sendJson(res, 200, { removed });
      }

      // Setup Architect Bot Provisioning (Grantbound HMAC-gated onboarding assistant)
      if (pathname === `${orgPrefix}/setup/architect` && method === 'POST') {
        const body = await readJson(req);
        const ownerUserId = String(body.ownerUserId ?? engine.store.listUsers(engine.orgId)[0]?.id ?? '');
        if (!ownerUserId) {
          return sendJson(res, 400, { error: 'no_admin_user', detail: 'Create an admin user before provisioning Setup Architect.' });
        }
        const provisioned = engine.provisionSetupArchitect(ownerUserId);
        return sendJson(res, 201, provisioned);
      }

      // Mobile PWA Web Push Subscription
      if (pathname === `${orgPrefix}/push/subscribe` && method === 'POST') {
        const body = await readJson(req);
        const uid = String(body.userId ?? 'default');
        pushSubscriptions.set(uid, body);
        return sendJson(res, 201, { subscribed: true, userId: uid });
      }

      // Enterprise SSO Identity Providers (OIDC / SAML)
      if (pathname === `${orgPrefix}/idp` && method === 'POST') {
        const body = await readJson(req);
        const actorUserId = String(body.actorUserId ?? engine.store.listUsers(engine.orgId)[0]?.id ?? '');
        const actor = engine.store.getUser(actorUserId);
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
          actorIsAdmin: Boolean(actor?.roles.includes('admin')),
        });
        return sendJson(res, 201, { provider });
      }

      // Encrypted AES-256-GCM Workspace Backup Export
      if (pathname === `${orgPrefix}/backup/export` && method === 'POST') {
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
        const body = await readJson(req);
        const channel = engine.createChannel({
          name: String(body.name),
          description: body.description ? String(body.description) : undefined,
          kind: (body.kind as 'direct' | 'shared_bot' | 'group_multi_bot') ?? 'direct',
          createdByUserId: String(body.createdByUserId),
          memberUserIds: Array.isArray(body.memberUserIds) ? (body.memberUserIds as string[]) : [],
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
        const actorUserId = String(body.actorUserId ?? engine.store.listUsers(engine.orgId)[0]?.id ?? '');
        const channel = engine.updateChannel(chId, actorUserId, {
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
        const actorUserId = String(url.searchParams.get('actorUserId') ?? engine.store.listUsers(engine.orgId)[0]?.id ?? '');
        const removed = engine.deleteChannel(chId, actorUserId);
        return sendJson(res, 200, { removed });
      }

      // Channel Messages
      const msgMatch = pathname.match(new RegExp(`^${orgPrefix}/channels/([^/]+)/messages$`));
      if (msgMatch && method === 'GET') {
        const messages = engine.store.listMessages(msgMatch[1]!, 200);
        return sendJson(res, 200, { messages });
      }
      if (msgMatch && method === 'POST') {
        const body = await readJson(req);
        const result = await engine.sendMessage({
          channelId: msgMatch[1]!,
          actorUserId: String(body.actorUserId),
          content: String(body.content),
          initiatorKind: (body.initiatorKind as 'person' | 'routine') ?? 'person',
        });
        return sendJson(res, 201, result);
      }

      // AG-UI Protocol SSE Streaming Endpoint (100% governed behind @grantbound/core)
      const aguiMatch = pathname.match(new RegExp(`^${orgPrefix}/channels/([^/]+)/agui$`));
      if (aguiMatch && method === 'POST') {
        const channelId = aguiMatch[1]!;
        const body = await readJson(req);
        const messagesArr = Array.isArray(body.messages)
          ? (body.messages as Array<{ role?: string; content?: string }>)
          : [];
        const lastUserMsg = [...messagesArr].reverse().find((m) => m.role === 'user')?.content;
        const content = String(body.content ?? lastUserMsg ?? '').trim();
        const actorUserId = String(
          body.actorUserId ??
            req.headers['x-actor-user-id'] ??
            engine.store.listUsers(engine.orgId)[0]?.id ??
            '',
        );
        if (!content || !actorUserId) {
          return sendJson(res, 400, { error: 'validation_error', detail: 'actorUserId and content are required.' });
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
            actorUserId,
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

      // Resolve Approval
      const apMatch = pathname.match(new RegExp(`^${orgPrefix}/approvals/([^/]+)$`));
      if (apMatch && method === 'POST') {
        const body = await readJson(req);
        const result = await engine.resolveApproval({
          requestId: apMatch[1]!,
          approverUserId: String(body.approverUserId),
          decision: body.decision as 'approve' | 'deny',
          actionToken: String(body.actionToken),
          inputHash: String(body.inputHash),
        });
        return sendJson(res, 200, result);
      }

      // Memory Review
      const memReviewMatch = pathname.match(new RegExp(`^${orgPrefix}/memories/([^/]+)/review$`));
      if (memReviewMatch && method === 'POST') {
        const body = await readJson(req);
        const memory = engine.reviewMemory(memReviewMatch[1]!, body.status as 'approved' | 'paused' | 'expired');
        return sendJson(res, 200, { memory });
      }

      // SIEM & Audit Export (Formula-safe CSV, OCSF JSONL, CEF)
      if (pathname === `${orgPrefix}/audit/export.csv` && method === 'GET') {
        const events = engine.store.listAuditEvents(engine.orgId, 5000);
        res.writeHead(200, {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': 'attachment; filename="grantbound-audit.csv"',
        });
        res.end(exportAuditCsv(events));
        return;
      }
      if (pathname === `${orgPrefix}/audit/export.ocsf` && method === 'GET') {
        const events = engine.store.listAuditEvents(engine.orgId, 5000);
        const ndjson = events.map((e) => JSON.stringify(toOcsfEvent(e))).join('\n') + '\n';
        res.writeHead(200, { 'Content-Type': 'application/x-ndjson; charset=utf-8' });
        res.end(ndjson);
        return;
      }
      if (pathname === `${orgPrefix}/audit/export.cef` && method === 'GET') {
        const events = engine.store.listAuditEvents(engine.orgId, 5000);
        const cef = events.map((e) => toCefLine(e)).join('\n') + '\n';
        res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end(cef);
        return;
      }

      // Static Web UI & PWA fallback
      if (staticRoot && existsSync(staticRoot) && method === 'GET') {
        const rel = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
        const candidate = resolve(staticRoot, rel);
        if (candidate.startsWith(staticRoot) && existsSync(candidate) && statSync(candidate).isFile()) {
          const mime = MIME_TYPES[extname(candidate)] ?? 'application/octet-stream';
          const headers: Record<string, string> = { 'Content-Type': mime };
          if (rel === 'sw.js') {
            headers['Cache-Control'] = 'no-cache, no-store, must-revalidate';
            headers['Service-Worker-Allowed'] = '/';
          } else if (rel === 'manifest.webmanifest' || rel === 'index.html') {
            headers['Cache-Control'] = 'no-cache, no-store, must-revalidate';
          } else if (rel.startsWith('assets/')) {
            headers['Cache-Control'] = 'public, max-age=31536000, immutable';
          }
          res.writeHead(200, headers);
          res.end(readFileSync(candidate));
          return;
        }
        const indexHtml = join(staticRoot, 'index.html');
        if (existsSync(indexHtml)) {
          res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache, no-store, must-revalidate' });
          res.end(readFileSync(indexHtml));
          return;
        }
      }

      sendProblem(res, 404, 'NOT_FOUND', `Route not found: ${method} ${pathname}`);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      const status = msg.includes('DENIED') || msg.includes('UNAUTHORIZED') || msg.includes('MISMATCH') || msg.includes('INVALID') ? 403 : 400;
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
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  return Buffer.concat(chunks).toString('utf8');
}

async function readJson(req: IncomingMessage): Promise<Record<string, unknown>> {
  const raw = (await readRawBody(req)).trim();
  return raw ? (JSON.parse(raw) as Record<string, unknown>) : {};
}
