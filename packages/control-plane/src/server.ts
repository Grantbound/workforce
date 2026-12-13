import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { existsSync, readFileSync, statSync } from 'node:fs';
import { extname, join, resolve } from 'node:path';
import type { WorkforceEngine } from './runtime.js';
import { exportAuditCsv, toOcsfEvent } from './siem.js';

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
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
};

export function createWorkforceServer(options: WorkforceServerOptions): Server {
  const { engine } = options;
  const staticRoot = options.staticDir ? resolve(options.staticDir) : undefined;

  return createServer(async (req, res) => {
    try {
      const url = new URL(req.url ?? '/', `http://${req.headers.host ?? '127.0.0.1'}`);
      const pathname = url.pathname;
      const method = req.method ?? 'GET';

      // Localhost / private CORS for dev Vite UI
      res.setHeader('Access-Control-Allow-Origin', req.headers.origin ?? '*');
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, DELETE, OPTIONS');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-Actor-User-Id, Idempotency-Key');
      if (method === 'OPTIONS') {
        res.writeHead(204);
        res.end();
        return;
      }

      if (pathname === '/api/v1/health' && method === 'GET') {
        return sendJson(res, 200, {
          ok: true,
          orgId: engine.orgId,
          profile: 'single-node-sqlite',
          telemetry: 'disabled',
          auditChain: engine.store.verifyAuditChain(engine.orgId),
        });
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

      // Aggregated workspace state for UI bootstrap
      if (pathname === `${orgPrefix}/state` && method === 'GET') {
        const actorUserId = String(req.headers['x-actor-user-id'] ?? url.searchParams.get('userId') ?? '');
        const users = engine.store.listUsers(engine.orgId);
        const activeUser = users.find((u) => u.id === actorUserId) ?? users[0];
        const bots = engine.store.listBots(engine.orgId);
        const channels = activeUser ? engine.store.listChannelsForUser(engine.orgId, activeUser.id) : [];
        const approvals = engine.store.listPendingApprovals(engine.orgId);
        const auditEvents = engine.store.listAuditEvents(engine.orgId, 60);
        const memories = engine.store.listMemories(engine.orgId);
        const shares = engine.store.listBotShares(engine.orgId);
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
          modelEndpoints: engine.modelRouter.listEndpoints(),
          usage: engine.modelRouter.circuitBreaker.snapshot(),
        });
      }

      // Create Bot
      if (pathname === `${orgPrefix}/bots` && method === 'POST') {
        const body = await readJson(req);
        const bot = engine.createBot({
          name: String(body.name),
          kind: (body.kind as 'personal' | 'specialist') ?? 'personal',
          ownerUserId: String(body.ownerUserId),
          rolePrompt: String(body.rolePrompt ?? 'You are a helpful enterprise AI coworker.'),
          egressPolicy: (body.egressPolicy as 'deny_all' | 'allowlist_only' | 'internal_only') ?? 'allowlist_only',
          allowedCapabilities: Array.isArray(body.allowedCapabilities) ? (body.allowedCapabilities as string[]) : undefined,
          dailyBudgetUsd: body.dailyBudgetUsd ? Number(body.dailyBudgetUsd) : undefined,
        });
        return sendJson(res, 201, { bot });
      }

      // Share Bot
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

      // Kill Switch & Resume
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

      // Channels
      if (pathname === `${orgPrefix}/channels` && method === 'POST') {
        const body = await readJson(req);
        const channel = engine.createChannel({
          name: String(body.name),
          kind: (body.kind as 'direct' | 'shared_bot' | 'group_multi_bot') ?? 'direct',
          createdByUserId: String(body.createdByUserId),
          memberUserIds: Array.isArray(body.memberUserIds) ? (body.memberUserIds as string[]) : [],
          botIds: Array.isArray(body.botIds) ? (body.botIds as string[]) : [],
        });
        return sendJson(res, 201, { channel });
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

      // SIEM & Audit Export (Formula-safe CSV & OCSF JSONL)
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

      // Static Web UI fallback
      if (staticRoot && existsSync(staticRoot) && method === 'GET') {
        const rel = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
        const candidate = resolve(staticRoot, rel);
        if (candidate.startsWith(staticRoot) && existsSync(candidate) && statSync(candidate).isFile()) {
          const mime = MIME_TYPES[extname(candidate)] ?? 'application/octet-stream';
          res.writeHead(200, { 'Content-Type': mime });
          res.end(readFileSync(candidate));
          return;
        }
        const indexHtml = join(staticRoot, 'index.html');
        if (existsSync(indexHtml)) {
          res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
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

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(body));
}

function sendProblem(res: ServerResponse, status: number, title: string, detail: string): void {
  res.writeHead(status, { 'Content-Type': 'application/problem+json; charset=utf-8' });
  res.end(JSON.stringify({ status, title, detail }));
}

async function readJson(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  const raw = Buffer.concat(chunks).toString('utf8').trim();
  return raw ? (JSON.parse(raw) as Record<string, unknown>) : {};
}
