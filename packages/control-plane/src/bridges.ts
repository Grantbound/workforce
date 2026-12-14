import { createHmac, randomUUID, timingSafeEqual } from 'node:crypto';
import type { WorkforceEngine } from './runtime.js';
import type {
  ExternalSenderPolicy,
  MessagingBridgeConfig,
  MessagingBridgeMode,
  MessagingBridgeProvider,
  MessagingBridgeSnapshot,
  PendingApproval,
  WorkforceUser,
} from './types.js';

export interface CreateBridgeInput {
  id?: string;
  provider: MessagingBridgeProvider;
  name?: string;
  botId: string;
  targetChannelId?: string;
  mode?: MessagingBridgeMode;
  enabled?: boolean;
  externalSenderPolicy?: ExternalSenderPolicy;
  externalChannelAllowlist?: string[];
  appId?: string;
  tenantId?: string;
  /** Slack Bot Token (xoxb-...) or Microsoft Teams Azure App Client Secret */
  botToken?: string;
  /** Slack Signing Secret or Teams Webhook Shared Secret */
  signingSecret?: string;
  /** Slack App-Level Token (xapp-...) for firewall-friendly Socket Mode */
  appToken?: string;
}

export interface BridgeRuntimeStats {
  connected: boolean;
  eventsProcessed: number;
  lastEventAt?: string;
  lastError?: string;
  socket?: WebSocket;
}

export interface BridgeActionResult {
  status: number;
  body: Record<string, unknown>;
}

/**
 * Verifies Slack Events API / Interactivity HMAC-SHA256 request signature with 5-minute replay protection.
 */
export function verifySlackSignature(params: {
  signingSecret: string;
  rawBody: string;
  timestampHeader?: string;
  signatureHeader?: string;
  nowSec?: number;
}): boolean {
  const { signingSecret, rawBody, timestampHeader, signatureHeader } = params;
  if (!timestampHeader || !signatureHeader) return false;
  const ts = Number(timestampHeader);
  if (!Number.isFinite(ts)) return false;
  const nowSec = params.nowSec ?? Math.floor(Date.now() / 1000);
  if (Math.abs(nowSec - ts) > 300) return false;

  const baseString = `v0:${timestampHeader}:${rawBody}`;
  const expected = `v0=${createHmac('sha256', signingSecret).update(baseString).digest('hex')}`;
  const a = Buffer.from(expected, 'utf8');
  const b = Buffer.from(signatureHeader, 'utf8');
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

/**
 * Formats a coworker reply and any Grantbound approval cards into Slack Block Kit blocks.
 */
export function buildSlackBlocks(replyText: string, approvals: PendingApproval[], botName: string): unknown[] {
  const blocks: unknown[] = [
    {
      type: 'section',
      text: { type: 'mrkdwn', text: replyText || `${botName} finished processing your request.` },
    },
  ];
  for (const ap of approvals) {
    const detailLines = Object.entries(ap.input)
      .slice(0, 6)
      .map(([k, v]) => `• *${k}*: \`${typeof v === 'object' ? JSON.stringify(v) : String(v)}\``)
      .join('\n');
    const actionPayload = JSON.stringify({
      requestId: ap.requestId,
      inputHash: ap.inputHash,
      actionToken: ap.actionToken,
    });
    blocks.push(
      { type: 'divider' },
      {
        type: 'section',
        text: {
          type: 'mrkdwn',
          text: `*Approval Required (${ap.capability})*\n${ap.reason}${detailLines ? `\n${detailLines}` : ''}`,
        },
      },
      {
        type: 'actions',
        elements: [
          {
            type: 'button',
            style: 'primary',
            text: { type: 'plain_text', text: 'Approve' },
            action_id: 'grantbound_approve',
            value: actionPayload,
          },
          {
            type: 'button',
            style: 'danger',
            text: { type: 'plain_text', text: 'Deny' },
            action_id: 'grantbound_deny',
            value: actionPayload,
          },
        ],
      },
    );
  }
  return blocks;
}

/**
 * Formats a coworker reply and any Grantbound approval cards into Microsoft Teams Adaptive Card v1.4.
 */
export function buildTeamsAdaptiveCard(replyText: string, approvals: PendingApproval[], botName: string): Record<string, unknown> {
  const body: unknown[] = [
    {
      type: 'TextBlock',
      text: botName,
      weight: 'Bolder',
      size: 'Medium',
    },
    {
      type: 'TextBlock',
      text: replyText || `${botName} finished processing your request.`,
      wrap: true,
    },
  ];

  const actions: unknown[] = [];
  for (const ap of approvals) {
    const facts = Object.entries(ap.input)
      .slice(0, 6)
      .map(([title, v]) => ({
        title,
        value: typeof v === 'object' ? JSON.stringify(v) : String(v),
      }));
    body.push({
      type: 'Container',
      style: 'attention',
      items: [
        { type: 'TextBlock', text: `Approval Required: ${ap.capability}`, weight: 'Bolder', wrap: true },
        { type: 'TextBlock', text: ap.reason, isSubtle: true, wrap: true },
        ...(facts.length > 0 ? [{ type: 'FactSet', facts }] : []),
      ],
    });
    actions.push(
      {
        type: 'Action.Submit',
        title: `Approve (${ap.capability})`,
        style: 'positive',
        data: {
          grantboundAction: 'approve',
          requestId: ap.requestId,
          inputHash: ap.inputHash,
          actionToken: ap.actionToken,
        },
      },
      {
        type: 'Action.Submit',
        title: `Deny (${ap.capability})`,
        style: 'destructive',
        data: {
          grantboundAction: 'deny',
          requestId: ap.requestId,
          inputHash: ap.inputHash,
          actionToken: ap.actionToken,
        },
      },
    );
  }

  return {
    type: 'AdaptiveCard',
    $schema: 'http://adaptivecards.io/schemas/adaptive-card.json',
    version: '1.4',
    body,
    ...(actions.length > 0 ? { actions } : {}),
  };
}

function stripMentions(text: string): string {
  return text
    .replace(/<@[A-Z0-9]+>/gi, '') // Slack user/bot mentions
    .replace(/<at>.*?<\/at>/gi, '') // Microsoft Teams mentions
    .trim();
}

const TEAMS_ALLOWED_HOST_SUFFIXES = [
  '.botframework.com',
  '.trafficmanager.net',
  '.botframework.us',
  '.botframework.azure.us',
];

const TEAMS_ALLOWED_EXACT_HOSTS = new Set([
  'botframework.com',
  'smba.trafficmanager.net',
  'botframework.us',
  'botframework.azure.us',
]);

/**
 * Strict allowlist validator for Microsoft Teams Bot Framework `serviceUrl` to prevent
 * SSRF and OAuth2 Bearer token exfiltration to attacker-controlled hosts.
 */
export function isAllowedTeamsServiceUrl(rawUrl: string): boolean {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return false;
  }
  if (parsed.protocol !== 'https:') return false;
  if (parsed.username || parsed.password) return false;
  if (parsed.port && parsed.port !== '443') return false;
  const host = parsed.hostname.toLowerCase().replace(/\.$/, '');
  if (!host || /^[0-9.]+$/.test(host) || host.includes(':')) return false;
  if (TEAMS_ALLOWED_EXACT_HOSTS.has(host)) return true;
  return TEAMS_ALLOWED_HOST_SUFFIXES.some((suffix) => host.endsWith(suffix) && host.length > suffix.length);
}

/**
 * Manages bidirectional Slack (Socket Mode + Events API) and Microsoft Teams (Bot Framework)
 * messaging bridges while enforcing Grantbound identity, RBAC, Priority-50 guardrails, and encrypted vault storage.
 */
export class MessagingBridgeManager {
  private readonly engine: WorkforceEngine;
  private readonly stats = new Map<string, BridgeRuntimeStats>();

  constructor(engine: WorkforceEngine) {
    this.engine = engine;
  }

  private getStats(id: string): BridgeRuntimeStats {
    let cur = this.stats.get(id);
    if (!cur) {
      cur = { connected: false, eventsProcessed: 0 };
      this.stats.set(id, cur);
    }
    return cur;
  }

  private resolveSecret(bridgeId: string, secretName?: string): string | undefined {
    if (!secretName) return undefined;
    try {
      return this.engine.vault.resolveSecretForTarget(this.engine.orgId, secretName, `bridge:${bridgeId}`);
    } catch {
      return undefined;
    }
  }

  listSnapshots(): MessagingBridgeSnapshot[] {
    const botsById = new Map(this.engine.store.listBots(this.engine.orgId).map((b) => [b.id, b]));
    return this.engine.store.listMessagingBridges(this.engine.orgId).map((cfg) => {
      const st = this.getStats(cfg.id);
      const bot = botsById.get(cfg.botId);
      const base = `/api/v1/orgs/${this.engine.orgId}/bridges`;
      return {
        id: cfg.id,
        orgId: cfg.orgId,
        provider: cfg.provider,
        name: cfg.name,
        botId: cfg.botId,
        botName: bot?.name,
        botSlug: bot?.slug,
        targetChannelId: cfg.targetChannelId,
        mode: cfg.mode,
        enabled: cfg.enabled,
        externalSenderPolicy: cfg.externalSenderPolicy,
        externalChannelAllowlist: cfg.externalChannelAllowlist ?? [],
        appId: cfg.appId,
        tenantId: cfg.tenantId,
        hasBotToken: Boolean(cfg.botTokenSecretName),
        hasSigningSecret: Boolean(cfg.signingSecretName),
        hasAppToken: Boolean(cfg.appTokenSecretName),
        connected: cfg.enabled && (cfg.mode === 'socket_mode' ? st.connected : true),
        eventsProcessed: st.eventsProcessed,
        lastEventAt: st.lastEventAt,
        lastError: st.lastError,
        webhookPath: cfg.provider === 'slack' ? `${base}/slack/${cfg.id}/events` : `${base}/teams/${cfg.id}/messages`,
        interactivePath: cfg.provider === 'slack' ? `${base}/slack/${cfg.id}/interactions` : undefined,
        createdAt: cfg.createdAt,
        updatedAt: cfg.updatedAt,
      };
    });
  }

  configureBridge(input: CreateBridgeInput): MessagingBridgeSnapshot {
    const bot = this.engine.store.getBot(input.botId, this.engine.orgId);
    if (!bot) throw new Error(`BOT_NOT_FOUND: ${input.botId}`);

    const id = (input.id?.trim() || `br_${input.provider}_${randomUUID()}`)
      .toLowerCase()
      .replace(/[^a-z0-9_-]/g, '-');
    const existing = this.engine.store.getMessagingBridge(id, this.engine.orgId);
    const now = new Date().toISOString();
    const target = `bridge:${id}`;

    let botTokenSecretName = existing?.botTokenSecretName;
    if (input.botToken && input.botToken.trim()) {
      botTokenSecretName = `BRIDGE_${input.provider.toUpperCase()}_TOKEN_${id.toUpperCase().replace(/[^A-Z0-9_]/g, '_')}`;
      this.engine.setVaultSecret(botTokenSecretName, input.botToken.trim(), [target]);
    }

    let signingSecretName = existing?.signingSecretName;
    if (input.signingSecret && input.signingSecret.trim()) {
      signingSecretName = `BRIDGE_${input.provider.toUpperCase()}_SIGNING_${id.toUpperCase().replace(/[^A-Z0-9_]/g, '_')}`;
      this.engine.setVaultSecret(signingSecretName, input.signingSecret.trim(), [target]);
    }

    let appTokenSecretName = existing?.appTokenSecretName;
    if (input.appToken && input.appToken.trim()) {
      appTokenSecretName = `BRIDGE_${input.provider.toUpperCase()}_APP_${id.toUpperCase().replace(/[^A-Z0-9_]/g, '_')}`;
      this.engine.setVaultSecret(appTokenSecretName, input.appToken.trim(), [target]);
    }

    const mode: MessagingBridgeMode =
      input.mode ?? (input.provider === 'teams' ? 'bot_framework' : appTokenSecretName ? 'socket_mode' : 'events_api');

    const cfg: MessagingBridgeConfig = {
      id,
      orgId: this.engine.orgId,
      provider: input.provider,
      name: input.name?.trim() || `${bot.name} (${input.provider === 'slack' ? 'Slack' : 'Microsoft Teams'})`,
      botId: bot.id,
      targetChannelId: input.targetChannelId ?? existing?.targetChannelId,
      mode,
      enabled: input.enabled ?? existing?.enabled ?? true,
      externalSenderPolicy: input.externalSenderPolicy ?? existing?.externalSenderPolicy ?? 'deny',
      externalChannelAllowlist: input.externalChannelAllowlist ?? existing?.externalChannelAllowlist ?? [],
      appId: input.appId?.trim() || existing?.appId,
      tenantId: input.tenantId?.trim() || existing?.tenantId,
      botTokenSecretName,
      signingSecretName,
      appTokenSecretName,
      createdAt: existing?.createdAt ?? now,
      updatedAt: now,
    };

    this.engine.store.saveMessagingBridge(cfg);
    return this.listSnapshots().find((s) => s.id === id)!;
  }

  updateBridge(
    id: string,
    patch: {
      enabled?: boolean;
      botId?: string;
      name?: string;
      externalSenderPolicy?: ExternalSenderPolicy;
      externalChannelAllowlist?: string[];
    },
  ): MessagingBridgeSnapshot {
    const existing = this.engine.store.getMessagingBridge(id);
    if (!existing) throw new Error(`BRIDGE_NOT_FOUND: ${id}`);
    const updated: MessagingBridgeConfig = {
      ...existing,
      enabled: patch.enabled !== undefined ? patch.enabled : existing.enabled,
      botId: patch.botId ?? existing.botId,
      name: patch.name ?? existing.name,
      externalSenderPolicy: patch.externalSenderPolicy ?? existing.externalSenderPolicy,
      externalChannelAllowlist: patch.externalChannelAllowlist ?? existing.externalChannelAllowlist,
      updatedAt: new Date().toISOString(),
    };
    this.engine.store.saveMessagingBridge(updated);
    if (!updated.enabled) this.stopSocketMode(id);
    return this.listSnapshots().find((s) => s.id === id)!;
  }

  deleteBridge(id: string): boolean {
    const existing = this.engine.store.getMessagingBridge(id);
    if (!existing) return false;
    this.stopSocketMode(id);
    this.engine.store.deleteMessagingBridge(this.engine.orgId, id);
    this.stats.delete(id);
    return true;
  }

  /**
   * Starts Slack Socket Mode WebSocket listeners for any enabled `socket_mode` bridges.
   * Uses Node 22 built-in `WebSocket` (zero external dependencies, works behind enterprise firewalls).
   */
  startAllSocketBridges(): void {
    for (const cfg of this.engine.store.listMessagingBridges(this.engine.orgId)) {
      if (cfg.provider === 'slack' && cfg.mode === 'socket_mode' && cfg.enabled && cfg.appTokenSecretName) {
        void this.startSocketMode(cfg.id);
      }
    }
  }

  stopAll(): void {
    for (const id of [...this.stats.keys()]) {
      this.stopSocketMode(id);
    }
  }

  stopSocketMode(bridgeId: string): void {
    const st = this.stats.get(bridgeId);
    if (st?.socket) {
      try {
        st.socket.close();
      } catch {
        // ignore close errors
      }
      st.socket = undefined;
      st.connected = false;
    }
  }

  async startSocketMode(bridgeId: string): Promise<void> {
    if (process.env.GRANTBOUND_DISABLE_BRIDGE_OUTBOUND) return;
    const cfg = this.engine.store.getMessagingBridge(bridgeId);
    if (!cfg || !cfg.enabled || cfg.provider !== 'slack' || cfg.mode !== 'socket_mode') return;
    const appToken = this.resolveSecret(bridgeId, cfg.appTokenSecretName);
    if (!appToken) return;
    const st = this.getStats(bridgeId);
    try {
      const openRes = await fetch('https://slack.com/api/apps.connections.open', {
        method: 'POST',
        headers: { Authorization: `Bearer ${appToken}`, 'Content-Type': 'application/x-www-form-urlencoded' },
      });
      const data = (await openRes.json()) as { ok?: boolean; url?: string; error?: string };
      if (!data.ok || !data.url) {
        st.lastError = `Slack Socket Mode error: ${data.error ?? 'failed to open connection'}`;
        st.connected = false;
        return;
      }
      const ws = new WebSocket(data.url);
      st.socket = ws;
      ws.addEventListener('open', () => {
        st.connected = true;
        st.lastError = undefined;
      });
      ws.addEventListener('close', () => {
        st.connected = false;
      });
      ws.addEventListener('message', (msg) => {
        void this.handleSocketModeFrame(bridgeId, ws, String(msg.data));
      });
    } catch (err) {
      st.lastError = err instanceof Error ? err.message : String(err);
      st.connected = false;
    }
  }

  private async handleSocketModeFrame(bridgeId: string, ws: WebSocket, raw: string): Promise<void> {
    try {
      const frame = JSON.parse(raw) as { envelope_id?: string; type?: string; payload?: Record<string, unknown> };
      if (frame.envelope_id) {
        ws.send(JSON.stringify({ envelope_id: frame.envelope_id }));
      }
      if (frame.type === 'events_api' && frame.payload) {
        await this.processSlackEventPayload(bridgeId, frame.payload);
      } else if (frame.type === 'interactive' && frame.payload) {
        await this.processSlackInteractionPayload(bridgeId, frame.payload);
      }
    } catch (err) {
      this.getStats(bridgeId).lastError = err instanceof Error ? err.message : String(err);
    }
  }

  private resolveSenderIdentity(
    cfg: MessagingBridgeConfig,
    senderEmail?: string,
    senderName?: string,
  ): { user: WorkforceUser; isExternal: boolean } | { deniedReason: string } {
    const users = this.engine.store.listUsers(this.engine.orgId);
    const normalized = senderEmail?.trim().toLowerCase();

    if (normalized) {
      const matched = users.find((u) => u.email.toLowerCase() === normalized);
      if (matched) {
        if (!matched.active) {
          return { deniedReason: `Account "${matched.email}" is deactivated in Grantbound Workforce.` };
        }
        return { user: matched, isExternal: false };
      }
    }

    if (cfg.externalSenderPolicy === 'deny') {
      return {
        deniedReason: `Access restricted: "${senderEmail || senderName || 'Unknown sender'}" is not a registered workspace member.`,
      };
    }

    // External sender allowed ONLY with Priority-50 External-Input Guardrail armed
    const bot = this.engine.store.getBot(cfg.botId);
    const owner = (bot ? this.engine.store.getUser(bot.ownerUserId) : undefined) ?? users.find((u) => u.active);
    if (!owner || !owner.active) {
      return { deniedReason: 'No active workspace owner available to supervise external intake.' };
    }
    return { user: owner, isExternal: true };
  }

  private resolveTargetChannel(cfg: MessagingBridgeConfig, actor: WorkforceUser, externalChannelId: string): string {
    if (cfg.targetChannelId && this.engine.store.getChannel(cfg.targetChannelId)) {
      return cfg.targetChannelId;
    }
    const existingChannels = this.engine.store.listChannelsForUser(this.engine.orgId, actor.id);
    const direct = existingChannels.find((c) => c.kind === 'direct' && c.botIds.includes(cfg.botId));
    if (direct) return direct.id;

    const bot = this.engine.store.getBot(cfg.botId);
    const created = this.engine.createChannel({
      name: `${bot?.name ?? 'Coworker'} (${cfg.provider === 'slack' ? 'Slack' : 'Teams'} ${externalChannelId.slice(0, 12)})`,
      kind: 'direct',
      createdByUserId: actor.id,
      memberUserIds: [actor.id],
      botIds: [cfg.botId],
    });
    return created.id;
  }

  // --- Slack Events API Webhook Handler ---
  async handleSlackEventsWebhook(
    bridgeId: string,
    rawBody: string,
    headers: Record<string, string | string[] | undefined>,
  ): Promise<BridgeActionResult> {
    const cfg = this.engine.store.getMessagingBridge(bridgeId, this.engine.orgId);
    if (!cfg || cfg.provider !== 'slack') return { status: 404, body: { error: 'bridge_not_found' } };
    if (!cfg.enabled) return { status: 403, body: { error: 'bridge_disabled' } };

    // Fail-closed: Slack Events API webhooks MUST have a configured signing secret
    const signingSecret = this.resolveSecret(bridgeId, cfg.signingSecretName);
    if (!signingSecret) {
      return {
        status: 401,
        body: { error: 'bridge_signing_secret_required', detail: 'Slack bridge signing secret is not configured.' },
      };
    }
    const ok = verifySlackSignature({
      signingSecret,
      rawBody,
      timestampHeader: typeof headers['x-slack-request-timestamp'] === 'string' ? headers['x-slack-request-timestamp'] : undefined,
      signatureHeader: typeof headers['x-slack-signature'] === 'string' ? headers['x-slack-signature'] : undefined,
    });
    if (!ok) {
      return { status: 401, body: { error: 'invalid_slack_signature' } };
    }

    const payload = JSON.parse(rawBody) as Record<string, unknown>;
    if (payload.type === 'url_verification' && typeof payload.challenge === 'string') {
      return { status: 200, body: { challenge: payload.challenge } };
    }

    return this.processSlackEventPayload(bridgeId, payload);
  }

  private async processSlackEventPayload(bridgeId: string, payload: Record<string, unknown>): Promise<BridgeActionResult> {
    const cfg = this.engine.store.getMessagingBridge(bridgeId, this.engine.orgId);
    if (!cfg || !cfg.enabled) return { status: 403, body: { error: 'bridge_disabled' } };
    const st = this.getStats(bridgeId);

    const event = (payload.event ?? payload) as Record<string, unknown>;
    if (event.bot_id || event.subtype === 'bot_message') {
      return { status: 200, body: { ok: true, ignored: 'bot_message' } };
    }

    const externalChannelId = String(event.channel ?? 'dm');
    if (
      cfg.externalChannelAllowlist &&
      cfg.externalChannelAllowlist.length > 0 &&
      !cfg.externalChannelAllowlist.includes(externalChannelId)
    ) {
      return { status: 200, body: { ok: true, ignored: 'channel_not_allowlisted' } };
    }

    const text = stripMentions(String(event.text ?? ''));
    if (!text) return { status: 200, body: { ok: true, ignored: 'empty_message' } };

    // Resolve Slack sender email: prefer authoritative Slack users.info API when live token is configured,
    // falling back to signature-verified payload email only in offline/test mode.
    let senderEmail: string | undefined;
    const botToken = this.resolveSecret(bridgeId, cfg.botTokenSecretName);
    if (
      typeof event.user === 'string' &&
      botToken &&
      botToken.startsWith('xoxb-') &&
      !process.env.GRANTBOUND_DISABLE_BRIDGE_OUTBOUND
    ) {
      try {
        const uRes = await fetch(`https://slack.com/api/users.info?user=${encodeURIComponent(event.user)}`, {
          headers: { Authorization: `Bearer ${botToken}` },
          redirect: 'error',
        });
        const uData = (await uRes.json()) as { ok?: boolean; user?: { profile?: { email?: string } } };
        if (uData.ok && uData.user?.profile?.email) senderEmail = uData.user.profile.email;
      } catch {
        // Offline or unreachable — proceed strictly with sender policy
      }
    }
    if (!senderEmail && typeof event.user_email === 'string') {
      senderEmail = event.user_email;
    }

    const resolved = this.resolveSenderIdentity(cfg, senderEmail, String(event.user ?? 'slack-user'));
    if ('deniedReason' in resolved) {
      return { status: 403, body: { ok: false, error: 'sender_denied', detail: resolved.deniedReason } };
    }

    const targetChannelId = this.resolveTargetChannel(cfg, resolved.user, externalChannelId);
    if (resolved.isExternal) {
      this.engine.armChannelGuardrail(targetChannelId, `slack://${externalChannelId}/${String(event.user ?? 'external')}`);
    }

    const bot = this.engine.store.getBot(cfg.botId, this.engine.orgId);
    const result = await this.engine.sendMessage({
      channelId: targetChannelId,
      actorUserId: resolved.user.id,
      content: text,
      initiatorKind: resolved.isExternal ? 'webhook' : 'person',
    });

    st.eventsProcessed += 1;
    st.lastEventAt = new Date().toISOString();
    st.lastError = undefined;

    const replyText = result.botReplies.map((r) => r.content).join('\n\n') || 'Done.';
    const blocks = buildSlackBlocks(replyText, result.pendingApprovals, bot?.name ?? 'Coworker');

    // Post back to Slack channel/thread when running with a live Slack Bot Token
    if (botToken && botToken.startsWith('xoxb-') && !process.env.GRANTBOUND_DISABLE_BRIDGE_OUTBOUND) {
      try {
        await fetch('https://slack.com/api/chat.postMessage', {
          method: 'POST',
          headers: { Authorization: `Bearer ${botToken}`, 'Content-Type': 'application/json' },
          body: JSON.stringify({
            channel: externalChannelId,
            thread_ts: event.thread_ts ?? event.ts,
            text: replyText,
            blocks,
          }),
          redirect: 'error',
        });
      } catch (err) {
        st.lastError = err instanceof Error ? err.message : String(err);
      }
    }

    return {
      status: 200,
      body: {
        ok: true,
        channelId: targetChannelId,
        replyText,
        blocks,
        pendingApprovals: result.pendingApprovals,
      },
    };
  }

  // --- Slack Interactivity Webhook (Approve / Deny Block Kit buttons) ---
  async handleSlackInteractionWebhook(
    bridgeId: string,
    rawBody: string,
    headers: Record<string, string | string[] | undefined>,
  ): Promise<BridgeActionResult> {
    const cfg = this.engine.store.getMessagingBridge(bridgeId, this.engine.orgId);
    if (!cfg || cfg.provider !== 'slack') return { status: 404, body: { error: 'bridge_not_found' } };
    if (!cfg.enabled) return { status: 403, body: { error: 'bridge_disabled' } };

    // Fail-closed: Slack interactivity webhooks MUST have a configured signing secret
    const signingSecret = this.resolveSecret(bridgeId, cfg.signingSecretName);
    if (!signingSecret) {
      return {
        status: 401,
        body: { error: 'bridge_signing_secret_required', detail: 'Slack bridge signing secret is not configured.' },
      };
    }
    const ok = verifySlackSignature({
      signingSecret,
      rawBody,
      timestampHeader: typeof headers['x-slack-request-timestamp'] === 'string' ? headers['x-slack-request-timestamp'] : undefined,
      signatureHeader: typeof headers['x-slack-signature'] === 'string' ? headers['x-slack-signature'] : undefined,
    });
    if (!ok) return { status: 401, body: { error: 'invalid_slack_signature' } };

    let payload: Record<string, unknown>;
    if (rawBody.trim().startsWith('{')) {
      payload = JSON.parse(rawBody) as Record<string, unknown>;
    } else {
      const params = new URLSearchParams(rawBody);
      payload = JSON.parse(params.get('payload') ?? '{}') as Record<string, unknown>;
    }
    return this.processSlackInteractionPayload(bridgeId, payload);
  }

  private async processSlackInteractionPayload(bridgeId: string, payload: Record<string, unknown>): Promise<BridgeActionResult> {
    const cfg = this.engine.store.getMessagingBridge(bridgeId, this.engine.orgId);
    if (!cfg || !cfg.enabled) return { status: 403, body: { error: 'bridge_disabled' } };

    const actions = Array.isArray(payload.actions) ? (payload.actions as Array<{ action_id?: string; value?: string }>) : [];
    const first = actions[0];
    if (!first || !first.value) return { status: 400, body: { error: 'missing_action_payload' } };

    const decision: 'approve' | 'deny' = first.action_id === 'grantbound_deny' ? 'deny' : 'approve';
    const parsedVal = JSON.parse(first.value) as { requestId: string; inputHash: string; actionToken: string };
    const userObj = (payload.user ?? {}) as { id?: string; email?: string; name?: string };

    let approverEmail: string | undefined;
    const botToken = this.resolveSecret(bridgeId, cfg.botTokenSecretName);
    if (
      typeof userObj.id === 'string' &&
      botToken &&
      botToken.startsWith('xoxb-') &&
      !process.env.GRANTBOUND_DISABLE_BRIDGE_OUTBOUND
    ) {
      try {
        const uRes = await fetch(`https://slack.com/api/users.info?user=${encodeURIComponent(userObj.id)}`, {
          headers: { Authorization: `Bearer ${botToken}` },
          redirect: 'error',
        });
        const uData = (await uRes.json()) as { ok?: boolean; user?: { profile?: { email?: string } } };
        if (uData.ok && uData.user?.profile?.email) approverEmail = uData.user.profile.email;
      } catch {
        // Offline or unreachable
      }
    }
    if (!approverEmail && typeof userObj.email === 'string') {
      approverEmail = userObj.email;
    }

    const resolved = this.resolveSenderIdentity(cfg, approverEmail, userObj.name);
    if ('deniedReason' in resolved || resolved.isExternal) {
      return { status: 403, body: { error: 'approver_unauthorized', detail: 'Only registered workspace members can approve actions.' } };
    }

    // Verify card actionToken against approval's original token before binding to authenticated bridge approver
    const pending = this.engine.store.getPendingApproval(parsedVal.requestId, this.engine.orgId);
    let effectiveToken = parsedVal.actionToken;
    if (
      pending &&
      this.engine.kernel.verifyActionToken(parsedVal.actionToken, pending.actorUserId, pending.requestId, parsedVal.inputHash)
    ) {
      effectiveToken = this.engine.kernel.mintActionToken(resolved.user.id, pending.requestId, parsedVal.inputHash);
    }

    const res = await this.engine.resolveApproval({
      requestId: parsedVal.requestId,
      approverUserId: resolved.user.id,
      decision,
      actionToken: effectiveToken,
      inputHash: parsedVal.inputHash,
    });

    this.getStats(bridgeId).eventsProcessed += 1;
    this.getStats(bridgeId).lastEventAt = new Date().toISOString();

    return {
      status: 200,
      body: {
        ok: true,
        replace_original: true,
        status: res.status,
        text:
          res.status === 'approved'
            ? `✓ Approved by ${resolved.user.displayName}`
            : `✕ Denied by ${resolved.user.displayName}`,
      },
    };
  }

  // --- Microsoft Teams Bot Framework Activity Endpoint ---
  async handleTeamsActivityWebhook(
    bridgeId: string,
    rawBody: string,
    headers: Record<string, string | string[] | undefined>,
  ): Promise<BridgeActionResult> {
    const cfg = this.engine.store.getMessagingBridge(bridgeId, this.engine.orgId);
    if (!cfg || cfg.provider !== 'teams') return { status: 404, body: { error: 'bridge_not_found' } };
    if (!cfg.enabled) return { status: 403, body: { error: 'bridge_disabled' } };

    // Fail-closed: Microsoft Teams webhook MUST have a configured signing secret
    const signingSecret = this.resolveSecret(bridgeId, cfg.signingSecretName);
    if (!signingSecret) {
      return {
        status: 401,
        body: { error: 'bridge_signing_secret_required', detail: 'Teams bridge signing secret is not configured.' },
      };
    }
    const provided =
      (typeof headers['x-teams-bridge-secret'] === 'string' ? headers['x-teams-bridge-secret'] : undefined) ??
      (typeof headers.authorization === 'string' && headers.authorization.startsWith('Bearer ')
        ? headers.authorization.slice(7).trim()
        : undefined);
    if (!provided) return { status: 401, body: { error: 'missing_teams_auth' } };
    const a = Buffer.from(signingSecret, 'utf8');
    const b = Buffer.from(provided, 'utf8');
    if (a.length !== b.length || !timingSafeEqual(a, b)) {
      return { status: 401, body: { error: 'invalid_teams_auth' } };
    }

    const activity = JSON.parse(rawBody) as {
      type?: string;
      text?: string;
      from?: { id?: string; name?: string; email?: string; userPrincipalName?: string };
      conversation?: { id?: string };
      serviceUrl?: string;
      value?: Record<string, unknown>;
    };

    // Fail-closed validation of Teams serviceUrl against official Microsoft Bot Framework allowlist
    if (activity.serviceUrl !== undefined && !isAllowedTeamsServiceUrl(activity.serviceUrl)) {
      this.getStats(bridgeId).lastError = 'TEAMS_SERVICE_URL_REJECTED';
      return {
        status: 400,
        body: {
          error: 'invalid_teams_service_url',
          detail: 'Teams serviceUrl must be an HTTPS Microsoft Bot Framework host.',
        },
      };
    }

    const st = this.getStats(bridgeId);
    const externalConvId = String(activity.conversation?.id ?? 'teams-dm');
    if (
      cfg.externalChannelAllowlist &&
      cfg.externalChannelAllowlist.length > 0 &&
      !cfg.externalChannelAllowlist.includes(externalConvId)
    ) {
      return { status: 200, body: { ok: true, ignored: 'channel_not_allowlisted' } };
    }

    const senderEmail = activity.from?.email ?? activity.from?.userPrincipalName;
    const resolved = this.resolveSenderIdentity(cfg, senderEmail, activity.from?.name);
    if ('deniedReason' in resolved) {
      return { status: 403, body: { ok: false, error: 'sender_denied', detail: resolved.deniedReason } };
    }

    // Handle Adaptive Card Approve / Deny Action.Submit
    if (activity.value && (activity.value.grantboundAction === 'approve' || activity.value.grantboundAction === 'deny')) {
      if (resolved.isExternal) {
        return { status: 403, body: { error: 'approver_unauthorized' } };
      }
      const reqId = String(activity.value.requestId ?? '');
      const inputHash = String(activity.value.inputHash ?? '');
      const rawToken = String(activity.value.actionToken ?? '');
      const pending = this.engine.store.getPendingApproval(reqId, this.engine.orgId);
      let effectiveToken = rawToken;
      if (
        pending &&
        this.engine.kernel.verifyActionToken(rawToken, pending.actorUserId, pending.requestId, inputHash)
      ) {
        effectiveToken = this.engine.kernel.mintActionToken(resolved.user.id, pending.requestId, inputHash);
      }

      const res = await this.engine.resolveApproval({
        requestId: reqId,
        approverUserId: resolved.user.id,
        decision: activity.value.grantboundAction as 'approve' | 'deny',
        actionToken: effectiveToken,
        inputHash,
      });
      st.eventsProcessed += 1;
      st.lastEventAt = new Date().toISOString();
      return {
        status: 200,
        body: {
          type: 'message',
          status: res.status,
          text:
            res.status === 'approved'
              ? `✓ Approved by ${resolved.user.displayName}`
              : `✕ Denied by ${resolved.user.displayName}`,
        },
      };
    }

    if (activity.type !== 'message') {
      return { status: 200, body: { ok: true, ignored: activity.type ?? 'non_message' } };
    }

    const text = stripMentions(String(activity.text ?? ''));
    if (!text) return { status: 200, body: { ok: true, ignored: 'empty_message' } };

    const targetChannelId = this.resolveTargetChannel(cfg, resolved.user, externalConvId);
    if (resolved.isExternal) {
      this.engine.armChannelGuardrail(targetChannelId, `teams://${externalConvId}/${String(activity.from?.id ?? 'external')}`);
    }

    const bot = this.engine.store.getBot(cfg.botId, this.engine.orgId);
    const result = await this.engine.sendMessage({
      channelId: targetChannelId,
      actorUserId: resolved.user.id,
      content: text,
      initiatorKind: resolved.isExternal ? 'webhook' : 'person',
    });

    st.eventsProcessed += 1;
    st.lastEventAt = new Date().toISOString();
    st.lastError = undefined;

    const replyText = result.botReplies.map((r) => r.content).join('\n\n') || 'Done.';
    const card = buildTeamsAdaptiveCard(replyText, result.pendingApprovals, bot?.name ?? 'Coworker');
    const replyActivity = {
      type: 'message',
      text: replyText,
      attachments: [
        {
          contentType: 'application/vnd.microsoft.card.adaptive',
          content: card,
        },
      ],
    };

    // Post back to Teams Bot Framework serviceUrl if real Azure Bot credentials are configured
    const clientSecret = this.resolveSecret(bridgeId, cfg.botTokenSecretName);
    if (
      activity.serviceUrl &&
      isAllowedTeamsServiceUrl(activity.serviceUrl) &&
      cfg.appId &&
      clientSecret &&
      !process.env.GRANTBOUND_DISABLE_BRIDGE_OUTBOUND
    ) {
      try {
        const tenant = cfg.tenantId && /^[a-zA-Z0-9._-]+$/.test(cfg.tenantId) ? cfg.tenantId : 'botframework.com';
        const tokenRes = await fetch(`https://login.microsoftonline.com/${encodeURIComponent(tenant)}/oauth2/v2.0/token`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({
            grant_type: 'client_credentials',
            client_id: cfg.appId,
            client_secret: clientSecret,
            scope: 'https://api.botframework.com/.default',
          }).toString(),
          redirect: 'error',
        });
        const tokData = (await tokenRes.json()) as { access_token?: string };
        if (tokData.access_token) {
          const baseSvc = activity.serviceUrl.replace(/\/$/, '');
          await fetch(`${baseSvc}/v3/conversations/${encodeURIComponent(externalConvId)}/activities`, {
            method: 'POST',
            headers: { Authorization: `Bearer ${tokData.access_token}`, 'Content-Type': 'application/json' },
            body: JSON.stringify(replyActivity),
            redirect: 'error',
          });
        }
      } catch (err) {
        st.lastError = err instanceof Error ? err.message : String(err);
      }
    }

    return {
      status: 200,
      body: {
        ok: true,
        channelId: targetChannelId,
        replyText,
        activity: replyActivity,
        pendingApprovals: result.pendingApprovals,
      },
    };
  }
}
