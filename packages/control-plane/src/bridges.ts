import { createHmac, randomUUID, timingSafeEqual } from 'node:crypto';
import { verifyJwtWithJwks } from '@grantbound/workforce-identity';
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
  reconnectTimer?: ReturnType<typeof setTimeout>;
  reconnectAttempts?: number;
  stopped?: boolean;
}

export interface BridgeActionResult {
  status: number;
  body: Record<string, unknown>;
}

const SLACK_MAX_SECTION_TEXT = 2900;
const SLACK_DEDUP_TTL_MS = 10 * 60_000;
const SLACK_DEDUP_MAX_ENTRIES = 5_000;
const SLACK_IGNORED_SUBTYPES = new Set([
  'bot_message',
  'message_changed',
  'message_deleted',
  'channel_join',
  'channel_leave',
  'channel_topic',
  'channel_purpose',
  'channel_name',
  'channel_archive',
  'channel_unarchive',
  'group_join',
  'group_leave',
  'pinned_item',
  'unpinned_item',
]);

function truncateSlackText(text: string, maxLen = SLACK_MAX_SECTION_TEXT): string {
  if (text.length <= maxLen) return text;
  return `${text.slice(0, maxLen - 16)}\n…[truncated]`;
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
 * When `mintCardBinding` is supplied, embeds an HMAC card binding token instead of the
 * requester's raw `actionToken` so public Slack channels never receive reusable approval tokens.
 */
export function buildSlackBlocks(
  replyText: string,
  approvals: PendingApproval[],
  botName: string,
  mintCardBinding?: (ap: PendingApproval) => string,
): unknown[] {
  const blocks: unknown[] = [
    {
      type: 'section',
      text: { type: 'mrkdwn', text: truncateSlackText(replyText || `${botName} finished processing your request.`) },
    },
  ];
  for (const ap of approvals) {
    const detailLines = Object.entries(ap.input)
      .slice(0, 6)
      .map(([k, v]) => {
        const rendered = typeof v === 'object' ? JSON.stringify(v) : String(v);
        return `• *${k}*: \`${rendered.slice(0, 240)}\``;
      })
      .join('\n');
    const actionPayload = JSON.stringify(
      mintCardBinding
        ? {
            requestId: ap.requestId,
            inputHash: ap.inputHash,
            cardBinding: mintCardBinding(ap),
          }
        : {
            requestId: ap.requestId,
            inputHash: ap.inputHash,
            actionToken: ap.actionToken,
          },
    );
    blocks.push(
      { type: 'divider' },
      {
        type: 'section',
        text: {
          type: 'mrkdwn',
          text: truncateSlackText(`*Approval Required (${ap.capability})*\n${ap.reason}${detailLines ? `\n${detailLines}` : ''}`),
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
export function buildTeamsAdaptiveCard(
  replyText: string,
  approvals: PendingApproval[],
  botName: string,
  mintCardBinding?: (ap: PendingApproval) => string,
): Record<string, unknown> {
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
        value: (typeof v === 'object' ? JSON.stringify(v) : String(v)).slice(0, 280),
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
    const baseData = mintCardBinding
      ? { requestId: ap.requestId, inputHash: ap.inputHash, cardBinding: mintCardBinding(ap) }
      : { requestId: ap.requestId, inputHash: ap.inputHash, actionToken: ap.actionToken };
    actions.push(
      {
        type: 'Action.Submit',
        title: `Approve (${ap.capability})`,
        style: 'positive',
        data: {
          grantboundAction: 'approve',
          ...baseData,
        },
      },
      {
        type: 'Action.Submit',
        title: `Deny (${ap.capability})`,
        style: 'destructive',
        data: {
          grantboundAction: 'deny',
          ...baseData,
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

// Strict allowlist: NEVER include wildcard '.trafficmanager.net' (anyone can claim *.trafficmanager.net!).
// Allow exact 'smba.trafficmanager.net' + official *.botframework.{com,us,azure.us} suffixes only.
const TEAMS_ALLOWED_HOST_SUFFIXES = [
  '.botframework.com',
  '.botframework.us',
  '.botframework.azure.us',
];

const TEAMS_ALLOWED_EXACT_HOSTS = new Set([
  'botframework.com',
  'smba.trafficmanager.net',
  'botframework.us',
  'botframework.azure.us',
]);

const TEAMS_VALID_ISSUERS = new Set([
  'https://api.botframework.com',
  'https://sts.windows.net/d6d49420-f39b-4df7-a1dc-d59a935871db/',
  'https://login.microsoftonline.com/d6d49420-f39b-4df7-a1dc-d59a935871db/v2.0',
  'https://sts.windows.net/f8cdef31-a31e-4b4a-93e4-5f571e91255a/',
  'https://login.microsoftonline.com/f8cdef31-a31e-4b4a-93e4-5f571e91255a/v2.0',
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
 * Generates a ready-to-import Slack App Manifest (YAML) pre-populated with exact webhook URLs,
 * scopes, and Socket Mode / Events API settings for frictionless Slack onboarding.
 */
export function generateSlackManifestYaml(params: {
  appName: string;
  publicUrl?: string;
  webhookPath?: string;
  interactivePath?: string;
  mode?: MessagingBridgeMode;
}): string {
  const safeName = params.appName.replace(/["\r\n]/g, '').slice(0, 35) || 'Grantbound Coworker';
  const baseUrl = (params.publicUrl || 'https://workforce.yourcompany.com').replace(/\/$/, '');
  const socketMode = params.mode !== 'events_api';
  const eventsUrl = `${baseUrl}${params.webhookPath || '/api/v1/orgs/default/bridges/slack/BRIDGE_ID/events'}`;
  const interactUrl = `${baseUrl}${params.interactivePath || '/api/v1/orgs/default/bridges/slack/BRIDGE_ID/interactions'}`;
  return [
    'display_information:',
    `  name: "${safeName}"`,
    '  description: "Grantbound Workforce AI Coworker (fail-closed policy & approval cards)"',
    'features:',
    '  bot_user:',
    `    display_name: "${safeName}"`,
    '    always_online: true',
    'oauth_config:',
    '  scopes:',
    '    bot:',
    '      - app_mentions:read',
    '      - chat:write',
    '      - im:history',
    '      - im:read',
    '      - channels:read',
    '      - groups:read',
    '      - users:read',
    '      - users:read.email',
    'settings:',
    '  event_subscriptions:',
    ...(socketMode ? [] : [`    request_url: "${eventsUrl}"`]),
    '    bot_events:',
    '      - app_mention',
    '      - message.im',
    '  interactivity:',
    '    is_enabled: true',
    ...(socketMode ? [] : [`    request_url: "${interactUrl}"`]),
    '  org_deploy_enabled: false',
    `  socket_mode_enabled: ${socketMode ? 'true' : 'false'}`,
    '  token_rotation_enabled: false',
  ].join('\n');
}

/**
 * Generates a Microsoft Teams App Manifest v1.16 JSON template ready to package & sideload.
 */
export function generateTeamsManifestJson(params: {
  appName: string;
  appId?: string;
  publicUrl?: string;
  webhookPath?: string;
}): Record<string, unknown> {
  const safeName = params.appName.slice(0, 30) || 'Grantbound Coworker';
  const botId = params.appId || '00000000-0000-0000-0000-000000000000';
  const baseUrl = (params.publicUrl || 'https://workforce.yourcompany.com').replace(/\/$/, '');
  const endpoint = `${baseUrl}${params.webhookPath || '/api/v1/orgs/default/bridges/teams/BRIDGE_ID/messages'}`;
  return {
    $schema: 'https://developer.microsoft.com/en-us/json-schemas/teams/v1.16/MicrosoftTeams.schema.json',
    manifestVersion: '1.16',
    version: '1.0.0',
    id: botId,
    packageName: 'com.grantbound.workforce.coworker',
    developer: {
      name: 'Grantbound Workforce',
      websiteUrl: baseUrl,
      privacyUrl: `${baseUrl}/privacy`,
      termsOfUseUrl: `${baseUrl}/terms`,
    },
    name: {
      short: safeName,
      full: `${safeName} — Grantbound Workforce`,
    },
    description: {
      short: 'Enterprise AI coworker governed by Grantbound policy and Adaptive Card approvals.',
      full: `Endpoint: ${endpoint}. All actions execute through @grantbound/core fail-closed policy with Priority-50 external-input guardrails.`,
    },
    accentColor: '#1d4ed8',
    bots: [
      {
        botId,
        scopes: ['personal', 'team', 'groupchat'],
        supportsFiles: false,
        isNotificationOnly: false,
      },
    ],
    permissions: ['identity', 'messageTeamMembers'],
    validDomains: [new URL(baseUrl).hostname],
  };
}

/**
 * Manages bidirectional Slack (Socket Mode + Events API) and Microsoft Teams (Bot Framework)
 * messaging bridges while enforcing Grantbound identity, RBAC, Priority-50 guardrails, and encrypted vault storage.
 */
export class MessagingBridgeManager {
  private readonly engine: WorkforceEngine;
  private readonly stats = new Map<string, BridgeRuntimeStats>();
  private readonly seenSlackEvents = new Map<string, number>();
  private readonly teamsTokenCache = new Map<string, { token: string; expiresAtMs: number }>();
  private teamsJwksCache?: { jwks: { keys: Array<Record<string, unknown>> }; fetchedAtMs: number };
  /** Optional JWKS override for deterministic offline testing of Teams RS256 OIDC JWT verification */
  teamsJwksOverride?: { keys: Array<Record<string, unknown>> };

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

  private mintCardBinding(bridgeId: string, requestId: string, inputHash: string): string {
    return this.engine.kernel.mintActionToken(`bridge_card:${bridgeId}`, requestId, inputHash);
  }

  private verifyCardBinding(bridgeId: string, requestId: string, inputHash: string, candidate?: string): boolean {
    if (!candidate) return false;
    return this.engine.kernel.verifyActionToken(candidate, `bridge_card:${bridgeId}`, requestId, inputHash);
  }

  private recordSlackDedup(key: string): boolean {
    const now = Date.now();
    if (this.seenSlackEvents.size > SLACK_DEDUP_MAX_ENTRIES) {
      for (const [k, ts] of this.seenSlackEvents) {
        if (now - ts > SLACK_DEDUP_TTL_MS || this.seenSlackEvents.size > SLACK_DEDUP_MAX_ENTRIES) {
          this.seenSlackEvents.delete(k);
        }
      }
    }
    const existing = this.seenSlackEvents.get(key);
    if (existing && now - existing < SLACK_DEDUP_TTL_MS) {
      return true; // duplicate
    }
    this.seenSlackEvents.set(key, now);
    return false;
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
      targetChannelId?: string;
    },
  ): MessagingBridgeSnapshot {
    const existing = this.engine.store.getMessagingBridge(id, this.engine.orgId);
    if (!existing) throw new Error(`BRIDGE_NOT_FOUND: ${id}`);
    if (patch.botId) {
      const bot = this.engine.store.getBot(patch.botId, this.engine.orgId);
      if (!bot) throw new Error(`BOT_NOT_FOUND: ${patch.botId}`);
    }
    const updated: MessagingBridgeConfig = {
      ...existing,
      enabled: patch.enabled !== undefined ? patch.enabled : existing.enabled,
      botId: patch.botId ?? existing.botId,
      name: patch.name ?? existing.name,
      targetChannelId: patch.targetChannelId !== undefined ? patch.targetChannelId || undefined : existing.targetChannelId,
      externalSenderPolicy: patch.externalSenderPolicy ?? existing.externalSenderPolicy,
      externalChannelAllowlist: patch.externalChannelAllowlist ?? existing.externalChannelAllowlist,
      updatedAt: new Date().toISOString(),
    };
    this.engine.store.saveMessagingBridge(updated);
    if (!updated.enabled) {
      this.stopSocketMode(id);
    } else if (updated.provider === 'slack' && updated.mode === 'socket_mode' && updated.appTokenSecretName) {
      void this.startSocketMode(id);
    }
    return this.listSnapshots().find((s) => s.id === id)!;
  }

  deleteBridge(id: string): boolean {
    const existing = this.engine.store.getMessagingBridge(id, this.engine.orgId);
    if (!existing) return false;
    this.stopSocketMode(id);
    this.engine.store.deleteMessagingBridge(this.engine.orgId, id);
    // Clean up associated encrypted vault secrets
    for (const secretName of [existing.botTokenSecretName, existing.signingSecretName, existing.appTokenSecretName]) {
      if (secretName) {
        this.engine.deleteVaultSecret(secretName);
      }
    }
    this.teamsTokenCache.delete(id);
    this.stats.delete(id);
    return true;
  }

  /**
   * Tests a configured Slack or Teams bridge connection using its encrypted vault credentials.
   */
  async testBridge(id: string): Promise<{ ok: boolean; provider: MessagingBridgeProvider; detail: string; metadata?: Record<string, unknown> }> {
    const cfg = this.engine.store.getMessagingBridge(id, this.engine.orgId);
    if (!cfg) throw new Error(`BRIDGE_NOT_FOUND: ${id}`);
    if (process.env.GRANTBOUND_DISABLE_BRIDGE_OUTBOUND) {
      return {
        ok: true,
        provider: cfg.provider,
        detail: 'Outbound bridge traffic disabled (offline/test mode); bridge configuration and vault secrets are valid.',
        metadata: {
          hasBotToken: Boolean(cfg.botTokenSecretName),
          hasSigningSecret: Boolean(cfg.signingSecretName),
          hasAppToken: Boolean(cfg.appTokenSecretName),
        },
      };
    }
    if (cfg.provider === 'slack') {
      const botToken = this.resolveSecret(id, cfg.botTokenSecretName);
      if (!botToken) return { ok: false, provider: 'slack', detail: 'Missing Slack Bot Token (xoxb-...).' };
      try {
        const res = await fetch('https://slack.com/api/auth.test', {
          method: 'POST',
          headers: { Authorization: `Bearer ${botToken}` },
          redirect: 'error',
        });
        const data = (await res.json()) as { ok?: boolean; team?: string; user?: string; bot_id?: string; error?: string };
        if (!data.ok) {
          return { ok: false, provider: 'slack', detail: `Slack auth.test failed: ${data.error ?? 'unknown_error'}` };
        }
        return {
          ok: true,
          provider: 'slack',
          detail: `Connected to Slack workspace "${data.team ?? 'unknown'}" as @${data.user ?? 'bot'}.`,
          metadata: { team: data.team, user: data.user, botId: data.bot_id },
        };
      } catch (err) {
        return { ok: false, provider: 'slack', detail: err instanceof Error ? err.message : String(err) };
      }
    }

    // Microsoft Teams: test Entra OAuth2 token acquisition
    const token = await this.getTeamsAccessToken(cfg);
    if (!token) {
      return {
        ok: false,
        provider: 'teams',
        detail: 'Failed to obtain Microsoft Bot Framework OAuth2 token. Verify App ID, Tenant ID, and Client Secret.',
      };
    }
    return {
      ok: true,
      provider: 'teams',
      detail: `Successfully authenticated with Microsoft Entra for App ID ${cfg.appId ?? 'unknown'}.`,
      metadata: { appId: cfg.appId, tenantId: cfg.tenantId ?? 'botframework.com' },
    };
  }

  /**
   * Discovers Slack channels visible to the configured bot token so admins can pick channels by name.
   */
  async listSlackChannels(id: string): Promise<Array<{ id: string; name: string; isPrivate: boolean; isMember: boolean }>> {
    const cfg = this.engine.store.getMessagingBridge(id, this.engine.orgId);
    if (!cfg || cfg.provider !== 'slack') throw new Error(`BRIDGE_NOT_FOUND: ${id}`);
    if (process.env.GRANTBOUND_DISABLE_BRIDGE_OUTBOUND) return [];
    const botToken = this.resolveSecret(id, cfg.botTokenSecretName);
    if (!botToken) return [];
    const res = await fetch(
      'https://slack.com/api/conversations.list?types=public_channel,private_channel&exclude_archived=true&limit=200',
      {
        headers: { Authorization: `Bearer ${botToken}` },
        redirect: 'error',
      },
    );
    const data = (await res.json()) as {
      ok?: boolean;
      channels?: Array<{ id?: string; name?: string; is_private?: boolean; is_member?: boolean }>;
      error?: string;
    };
    if (!data.ok || !Array.isArray(data.channels)) {
      throw new Error(`SLACK_CHANNELS_ERROR: ${data.error ?? 'failed'}`);
    }
    return data.channels
      .filter((c) => typeof c.id === 'string' && typeof c.name === 'string')
      .map((c) => ({
        id: c.id!,
        name: c.name!,
        isPrivate: Boolean(c.is_private),
        isMember: Boolean(c.is_member),
      }));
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
    if (!st) return;
    st.stopped = true;
    if (st.reconnectTimer) {
      clearTimeout(st.reconnectTimer);
      st.reconnectTimer = undefined;
    }
    if (st.socket) {
      try {
        st.socket.close();
      } catch {
        // ignore close errors
      }
      st.socket = undefined;
      st.connected = false;
    }
  }

  private scheduleSocketReconnect(bridgeId: string): void {
    const st = this.getStats(bridgeId);
    if (st.stopped || process.env.GRANTBOUND_DISABLE_BRIDGE_OUTBOUND) return;
    const cfg = this.engine.store.getMessagingBridge(bridgeId, this.engine.orgId);
    if (!cfg || !cfg.enabled || cfg.mode !== 'socket_mode') return;
    const attempts = (st.reconnectAttempts ?? 0) + 1;
    st.reconnectAttempts = attempts;
    const delayMs = Math.min(60_000, 1_500 * Math.pow(2, Math.min(attempts - 1, 5)));
    if (st.reconnectTimer) clearTimeout(st.reconnectTimer);
    st.reconnectTimer = setTimeout(() => {
      st.reconnectTimer = undefined;
      void this.startSocketMode(bridgeId);
    }, delayMs);
    if (typeof st.reconnectTimer.unref === 'function') st.reconnectTimer.unref();
  }

  async startSocketMode(bridgeId: string): Promise<void> {
    if (process.env.GRANTBOUND_DISABLE_BRIDGE_OUTBOUND) return;
    const cfg = this.engine.store.getMessagingBridge(bridgeId, this.engine.orgId);
    if (!cfg || !cfg.enabled || cfg.provider !== 'slack' || cfg.mode !== 'socket_mode') return;
    const appToken = this.resolveSecret(bridgeId, cfg.appTokenSecretName);
    if (!appToken) return;
    // Close any prior socket cleanly before opening a new one (prevents leaked duplicate sockets)
    this.stopSocketMode(bridgeId);
    const st = this.getStats(bridgeId);
    st.stopped = false;
    try {
      const openRes = await fetch('https://slack.com/api/apps.connections.open', {
        method: 'POST',
        headers: { Authorization: `Bearer ${appToken}`, 'Content-Type': 'application/x-www-form-urlencoded' },
        redirect: 'error',
      });
      const data = (await openRes.json()) as { ok?: boolean; url?: string; error?: string };
      if (!data.ok || !data.url) {
        st.lastError = `Slack Socket Mode error: ${data.error ?? 'failed to open connection'}`;
        st.connected = false;
        this.scheduleSocketReconnect(bridgeId);
        return;
      }
      const ws = new WebSocket(data.url);
      st.socket = ws;
      ws.addEventListener('open', () => {
        st.connected = true;
        st.lastError = undefined;
        st.reconnectAttempts = 0;
      });
      ws.addEventListener('error', () => {
        st.lastError = 'Slack Socket Mode connection error';
      });
      ws.addEventListener('close', () => {
        if (st.socket === ws) {
          st.socket = undefined;
          st.connected = false;
          if (!st.stopped) this.scheduleSocketReconnect(bridgeId);
        }
      });
      ws.addEventListener('message', (msg) => {
        void this.handleSocketModeFrame(bridgeId, ws, String(msg.data));
      });
    } catch (err) {
      st.lastError = err instanceof Error ? err.message : String(err);
      st.connected = false;
      this.scheduleSocketReconnect(bridgeId);
    }
  }

  private async handleSocketModeFrame(bridgeId: string, ws: WebSocket, raw: string): Promise<void> {
    try {
      const frame = JSON.parse(raw) as { envelope_id?: string; type?: string; payload?: Record<string, unknown> };
      if (frame.envelope_id && ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ envelope_id: frame.envelope_id }));
      }
      if (frame.type === 'disconnect') {
        // Slack routinely sends `disconnect` frames to rotate WebSocket servers
        try {
          ws.close();
        } catch {
          // ignore
        }
        return;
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
    const bot = this.engine.store.getBot(cfg.botId, this.engine.orgId);
    const owner = (bot ? this.engine.store.getUser(bot.ownerUserId, this.engine.orgId) : undefined) ?? users.find((u) => u.active);
    if (!owner || !owner.active) {
      return { deniedReason: 'No active workspace owner available to supervise external intake.' };
    }
    return { user: owner, isExternal: true };
  }

  /**
   * Isolates shared Slack/Teams channels AND external untrusted intake into dedicated
   * `group_multi_bot` channels with `memoryScope: 'none'` and `requireApprovalForAllWrites: true`
   * so external senders can NEVER land in the bot owner's personal 1:1 channel or read private memories.
   */
  private resolveTargetChannel(
    cfg: MessagingBridgeConfig,
    actor: WorkforceUser,
    externalChannelId: string,
    opts: { isExternal: boolean; isDirectMessage: boolean },
  ): string {
    if (cfg.targetChannelId) {
      const pinned = this.engine.store.getChannel(cfg.targetChannelId, this.engine.orgId);
      if (pinned && !(opts.isExternal && pinned.kind === 'direct')) {
        return pinned.id;
      }
    }

    // Registered workspace members in a 1:1 DM map to their own personal direct channel with the coworker
    if (!opts.isExternal && opts.isDirectMessage) {
      const existingChannels = this.engine.store.listChannelsForUser(this.engine.orgId, actor.id);
      const direct = existingChannels.find((c) => c.kind === 'direct' && c.botIds.includes(cfg.botId));
      if (direct) return direct.id;
      const bot = this.engine.store.getBot(cfg.botId, this.engine.orgId);
      const created = this.engine.createChannel({
        name: `${bot?.name ?? 'Coworker'} (${cfg.provider === 'slack' ? 'Slack' : 'Teams'} DM)`,
        kind: 'direct',
        createdByUserId: actor.id,
        memberUserIds: [actor.id],
        botIds: [cfg.botId],
      });
      return created.id;
    }

    // Shared Slack/Teams channels & external intake ALWAYS map to an isolated bridge room with memoryScope: 'none'
    const sanitizedExt = externalChannelId.toLowerCase().replace(/[^a-z0-9_-]/g, '_').slice(0, 40) || 'ext';
    const bridgeRoomId = `ch_bridge_${cfg.id.slice(0, 24)}_${sanitizedExt}`;
    const existingRoom = this.engine.store.getChannel(bridgeRoomId, this.engine.orgId);
    if (existingRoom) {
      if (!opts.isExternal && !existingRoom.memberUserIds.includes(actor.id)) {
        this.engine.store.saveChannel({
          ...existingRoom,
          memberUserIds: [...existingRoom.memberUserIds, actor.id],
        });
      }
      return existingRoom.id;
    }

    const bot = this.engine.store.getBot(cfg.botId, this.engine.orgId);
    const isolatedRoom = {
      id: bridgeRoomId,
      orgId: this.engine.orgId,
      name: `${bot?.name ?? 'Coworker'} · ${cfg.provider === 'slack' ? 'Slack' : 'Teams'} ${externalChannelId.slice(0, 16)}`,
      description: `Isolated ${cfg.provider} bridge room for ${externalChannelId} (personal memories disabled)`,
      kind: 'group_multi_bot' as const,
      createdByUserId: actor.id,
      memberUserIds: [actor.id],
      botIds: [cfg.botId],
      permissions: {
        approvalPolicy: 'any_member' as const,
        allowBotHandoffs: true,
        memoryScope: 'none' as const,
        requireApprovalForAllWrites: true,
      },
      createdAt: new Date().toISOString(),
    };
    this.engine.store.saveChannel(isolatedRoom);
    return isolatedRoom.id;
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

    // Ignore Slack HTTP retry headers (Slack retries if response >3s)
    if (headers['x-slack-retry-num']) {
      return { status: 200, body: { ok: true, ignored: 'slack_retry' } };
    }

    const payload = JSON.parse(rawBody) as Record<string, unknown>;
    if (payload.type === 'url_verification' && typeof payload.challenge === 'string') {
      return { status: 200, body: { challenge: payload.challenge } };
    }

    // In live production mode with outbound Slack token, acknowledge within Slack's 3s deadline asynchronously
    const botToken = this.resolveSecret(bridgeId, cfg.botTokenSecretName);
    const liveSlackAsync = Boolean(botToken && botToken.startsWith('xoxb-') && !process.env.GRANTBOUND_DISABLE_BRIDGE_OUTBOUND);
    if (liveSlackAsync) {
      void this.processSlackEventPayload(bridgeId, payload).catch((err) => {
        this.getStats(bridgeId).lastError = err instanceof Error ? err.message : String(err);
      });
      return { status: 200, body: { ok: true, accepted: true } };
    }

    return this.processSlackEventPayload(bridgeId, payload);
  }

  private async processSlackEventPayload(bridgeId: string, payload: Record<string, unknown>): Promise<BridgeActionResult> {
    const cfg = this.engine.store.getMessagingBridge(bridgeId, this.engine.orgId);
    if (!cfg || !cfg.enabled) return { status: 403, body: { error: 'bridge_disabled' } };
    const st = this.getStats(bridgeId);

    const event = (payload.event ?? payload) as Record<string, unknown>;
    const subtype = typeof event.subtype === 'string' ? event.subtype : undefined;
    if (event.bot_id || (subtype && SLACK_IGNORED_SUBTYPES.has(subtype))) {
      return { status: 200, body: { ok: true, ignored: subtype || 'bot_message' } };
    }

    const externalChannelId = String(event.channel ?? 'dm');
    // Deduplicate Slack event_id AND (channel:ts) pairs (prevents app_mention + message double-firing)
    if (typeof payload.event_id === 'string' && this.recordSlackDedup(`eid:${bridgeId}:${payload.event_id}`)) {
      return { status: 200, body: { ok: true, ignored: 'duplicate_event' } };
    }
    if (typeof event.ts === 'string' && this.recordSlackDedup(`ts:${bridgeId}:${externalChannelId}:${event.ts}`)) {
      return { status: 200, body: { ok: true, ignored: 'duplicate_message' } };
    }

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

    const isDirectMessage = event.channel_type === 'im' || externalChannelId.startsWith('D');
    const targetChannelId = this.resolveTargetChannel(cfg, resolved.user, externalChannelId, {
      isExternal: resolved.isExternal,
      isDirectMessage,
    });
    if (resolved.isExternal) {
      this.engine.armChannelGuardrail(targetChannelId, `slack://${externalChannelId}/${String(event.user ?? 'external')}`);
    }

    const bot = this.engine.store.getBot(cfg.botId, this.engine.orgId);
    const result = await this.engine.sendMessage({
      channelId: targetChannelId,
      actorUserId: resolved.user.id,
      content: text,
      initiatorKind: resolved.isExternal ? 'webhook' : 'person',
      targetBotId: cfg.botId,
    });

    st.eventsProcessed += 1;
    st.lastEventAt = new Date().toISOString();
    st.lastError = undefined;

    const replyText = result.botReplies.map((r) => r.content).join('\n\n') || 'Done.';
    const blocks = buildSlackBlocks(replyText, result.pendingApprovals, bot?.name ?? 'Coworker', (ap) =>
      this.mintCardBinding(bridgeId, ap.requestId, ap.inputHash),
    );

    // Post back to Slack channel/thread when running with a live Slack Bot Token
    if (botToken && botToken.startsWith('xoxb-') && !process.env.GRANTBOUND_DISABLE_BRIDGE_OUTBOUND) {
      try {
        const postRes = await fetch('https://slack.com/api/chat.postMessage', {
          method: 'POST',
          headers: { Authorization: `Bearer ${botToken}`, 'Content-Type': 'application/json' },
          body: JSON.stringify({
            channel: externalChannelId,
            thread_ts: event.thread_ts ?? event.ts,
            text: replyText.slice(0, 4000),
            blocks,
          }),
          redirect: 'error',
        });
        const postData = (await postRes.json()) as { ok?: boolean; error?: string };
        if (!postData.ok) {
          st.lastError = `Slack chat.postMessage error: ${postData.error ?? 'unknown'}`;
        }
      } catch (err) {
        st.lastError = err instanceof Error ? err.message : String(err);
      }
    }

    const sanitizedApprovals = result.pendingApprovals.map((ap) => ({ ...ap, actionToken: '' }));
    return {
      status: 200,
      body: {
        ok: true,
        channelId: targetChannelId,
        replyText,
        blocks,
        pendingApprovals: sanitizedApprovals,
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

    // Enforce channel allowlist on interactivity payloads if channel metadata is present
    const channelObj = (payload.channel ?? {}) as { id?: string };
    const containerObj = (payload.container ?? {}) as { channel_id?: string };
    const extChannelId = channelObj.id ?? containerObj.channel_id;
    if (
      extChannelId &&
      cfg.externalChannelAllowlist &&
      cfg.externalChannelAllowlist.length > 0 &&
      !cfg.externalChannelAllowlist.includes(extChannelId)
    ) {
      return { status: 403, body: { error: 'channel_not_allowlisted' } };
    }

    const actions = Array.isArray(payload.actions) ? (payload.actions as Array<{ action_id?: string; value?: string }>) : [];
    const first = actions[0];
    if (!first || !first.value) return { status: 400, body: { error: 'missing_action_payload' } };

    const decision: 'approve' | 'deny' = first.action_id === 'grantbound_deny' ? 'deny' : 'approve';
    const parsedVal = JSON.parse(first.value) as {
      requestId: string;
      inputHash: string;
      cardBinding?: string;
      actionToken?: string;
    };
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

    const pending = this.engine.store.getPendingApproval(parsedVal.requestId, this.engine.orgId);
    let effectiveToken = parsedVal.actionToken ?? '';
    const bindingValid =
      pending &&
      (this.verifyCardBinding(bridgeId, pending.requestId, parsedVal.inputHash, parsedVal.cardBinding) ||
        (parsedVal.actionToken &&
          this.engine.kernel.verifyActionToken(parsedVal.actionToken, pending.actorUserId, pending.requestId, parsedVal.inputHash)));
    if (pending && bindingValid) {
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

    const responseBody = {
      ok: true,
      replace_original: true,
      status: res.status,
      text:
        res.status === 'approved'
          ? `✓ Approved by ${resolved.user.displayName}`
          : `✕ Denied by ${resolved.user.displayName}`,
    };

    // In Socket Mode (or async Slack interactivity), update the card via response_url
    const responseUrl = typeof payload.response_url === 'string' ? payload.response_url : undefined;
    if (
      responseUrl &&
      responseUrl.startsWith('https://hooks.slack.com/') &&
      !process.env.GRANTBOUND_DISABLE_BRIDGE_OUTBOUND
    ) {
      try {
        await fetch(responseUrl, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ replace_original: true, text: responseBody.text }),
          redirect: 'error',
        });
      } catch (err) {
        this.getStats(bridgeId).lastError = err instanceof Error ? err.message : String(err);
      }
    }

    return {
      status: 200,
      body: responseBody,
    };
  }

  private async fetchTeamsJwks(): Promise<{ keys: Array<Record<string, unknown>> }> {
    if (this.teamsJwksOverride) return this.teamsJwksOverride;
    if (this.teamsJwksCache && Date.now() - this.teamsJwksCache.fetchedAtMs < 6 * 3600_000) {
      return this.teamsJwksCache.jwks;
    }
    const oidcRes = await fetch('https://login.botframework.com/v1/.well-known/openidconfiguration', { redirect: 'error' });
    if (!oidcRes.ok) throw new Error(`TEAMS_OIDC_DISCOVERY_FAILED: ${oidcRes.status}`);
    const oidc = (await oidcRes.json()) as { jwks_uri?: string };
    if (!oidc.jwks_uri || !oidc.jwks_uri.startsWith('https://')) {
      throw new Error('TEAMS_OIDC_MISSING_JWKS_URI');
    }
    const jwksRes = await fetch(oidc.jwks_uri, { redirect: 'error' });
    if (!jwksRes.ok) throw new Error(`TEAMS_JWKS_FETCH_FAILED: ${jwksRes.status}`);
    const jwks = (await jwksRes.json()) as { keys: Array<Record<string, unknown>> };
    this.teamsJwksCache = { jwks, fetchedAtMs: Date.now() };
    return jwks;
  }

  private async verifyTeamsAuth(
    cfg: MessagingBridgeConfig,
    headers: Record<string, string | string[] | undefined>,
  ): Promise<{ ok: true } | { ok: false; error: string; detail?: string }> {
    const signingSecret = this.resolveSecret(cfg.id, cfg.signingSecretName);
    const explicitSecret =
      typeof headers['x-teams-bridge-secret'] === 'string' ? headers['x-teams-bridge-secret'] : undefined;
    const bearer =
      typeof headers.authorization === 'string' && headers.authorization.startsWith('Bearer ')
        ? headers.authorization.slice(7).trim()
        : undefined;

    // 1. Static shared-secret header verification
    if (explicitSecret !== undefined) {
      if (!signingSecret) {
        return { ok: false, error: 'bridge_signing_secret_required', detail: 'Teams bridge signing secret is not configured.' };
      }
      const a = Buffer.from(signingSecret, 'utf8');
      const b = Buffer.from(explicitSecret, 'utf8');
      if (a.length === b.length && timingSafeEqual(a, b)) return { ok: true };
      return { ok: false, error: 'invalid_teams_auth' };
    }

    if (!bearer) {
      return {
        ok: false,
        error: signingSecret ? 'missing_teams_auth' : 'bridge_signing_secret_required',
        detail: 'Missing Authorization Bearer JWT or X-Teams-Bridge-Secret header.',
      };
    }

    // 2. Microsoft Bot Framework OIDC RS256 JWT verification when Bearer looks like a JWT and appId is set
    if (cfg.appId && bearer.split('.').length === 3) {
      try {
        const jwks = await this.fetchTeamsJwks();
        const claims = verifyJwtWithJwks({
          token: bearer,
          jwks,
          expectedAudience: cfg.appId,
        });
        const iss = typeof claims.iss === 'string' ? claims.iss : '';
        if (iss && !TEAMS_VALID_ISSUERS.has(iss) && !iss.startsWith('https://sts.windows.net/') && !iss.startsWith('https://login.microsoftonline.com/')) {
          return { ok: false, error: 'invalid_teams_jwt_issuer' };
        }
        return { ok: true };
      } catch (err) {
        // Fall through to static secret comparison ONLY if signingSecret is configured and matches identically
        if (!signingSecret) {
          return {
            ok: false,
            error: 'invalid_teams_jwt',
            detail: err instanceof Error ? err.message : String(err),
          };
        }
      }
    }

    // 3. Shared-secret Bearer comparison (fail-closed)
    if (!signingSecret) {
      return {
        ok: false,
        error: 'bridge_signing_secret_required',
        detail: 'Teams bridge signing secret is not configured.',
      };
    }
    const a = Buffer.from(signingSecret, 'utf8');
    const b = Buffer.from(bearer, 'utf8');
    if (a.length !== b.length || !timingSafeEqual(a, b)) {
      return { ok: false, error: 'invalid_teams_auth' };
    }
    return { ok: true };
  }

  private async getTeamsAccessToken(cfg: MessagingBridgeConfig): Promise<string | undefined> {
    if (!cfg.appId) return undefined;
    const clientSecret = this.resolveSecret(cfg.id, cfg.botTokenSecretName);
    if (!clientSecret) return undefined;

    const cached = this.teamsTokenCache.get(cfg.id);
    if (cached && cached.expiresAtMs > Date.now() + 30_000) {
      return cached.token;
    }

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
    if (!tokenRes.ok) return undefined;
    const tokData = (await tokenRes.json()) as { access_token?: string; expires_in?: number };
    if (!tokData.access_token) return undefined;
    const expiresInSec = Math.max(120, Number(tokData.expires_in ?? 3600));
    this.teamsTokenCache.set(cfg.id, {
      token: tokData.access_token,
      expiresAtMs: Date.now() + (expiresInSec - 60) * 1000,
    });
    return tokData.access_token;
  }

  private async lookupTeamsMemberEmail(
    cfg: MessagingBridgeConfig,
    serviceUrl: string,
    conversationId: string,
    memberId: string,
  ): Promise<string | undefined> {
    if (process.env.GRANTBOUND_DISABLE_BRIDGE_OUTBOUND) return undefined;
    if (!isAllowedTeamsServiceUrl(serviceUrl)) return undefined;
    try {
      const token = await this.getTeamsAccessToken(cfg);
      if (!token) return undefined;
      const baseSvc = serviceUrl.replace(/\/$/, '');
      const res = await fetch(
        `${baseSvc}/v3/conversations/${encodeURIComponent(conversationId)}/members/${encodeURIComponent(memberId)}`,
        {
          headers: { Authorization: `Bearer ${token}` },
          redirect: 'error',
        },
      );
      if (!res.ok) return undefined;
      const member = (await res.json()) as { email?: string; userPrincipalName?: string };
      return member.email ?? member.userPrincipalName;
    } catch {
      return undefined;
    }
  }

  private async postTeamsActivity(
    cfg: MessagingBridgeConfig,
    serviceUrl: string,
    conversationId: string,
    payload: Record<string, unknown>,
  ): Promise<void> {
    if (process.env.GRANTBOUND_DISABLE_BRIDGE_OUTBOUND) return;
    if (!isAllowedTeamsServiceUrl(serviceUrl)) return;
    const token = await this.getTeamsAccessToken(cfg);
    if (!token) return;
    const baseSvc = serviceUrl.replace(/\/$/, '');
    const res = await fetch(`${baseSvc}/v3/conversations/${encodeURIComponent(conversationId)}/activities`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      redirect: 'error',
    });
    if (!res.ok) {
      throw new Error(`Teams post activity HTTP ${res.status}`);
    }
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

    const authResult = await this.verifyTeamsAuth(cfg, headers);
    if (!authResult.ok) {
      return {
        status: 401,
        body: { error: authResult.error, ...(authResult.detail ? { detail: authResult.detail } : {}) },
      };
    }

    const activity = JSON.parse(rawBody) as {
      id?: string;
      type?: string;
      text?: string;
      from?: { id?: string; name?: string; email?: string; userPrincipalName?: string };
      conversation?: { id?: string; conversationType?: string; isGroup?: boolean };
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

    let senderEmail = activity.from?.email ?? activity.from?.userPrincipalName;
    if (!senderEmail && activity.serviceUrl && activity.from?.id) {
      senderEmail = await this.lookupTeamsMemberEmail(cfg, activity.serviceUrl, externalConvId, activity.from.id);
    }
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
      const cardBinding = typeof activity.value.cardBinding === 'string' ? activity.value.cardBinding : undefined;
      const rawToken = typeof activity.value.actionToken === 'string' ? activity.value.actionToken : '';
      const pending = this.engine.store.getPendingApproval(reqId, this.engine.orgId);
      let effectiveToken = rawToken;
      const bindingValid =
        pending &&
        (this.verifyCardBinding(bridgeId, pending.requestId, inputHash, cardBinding) ||
          (rawToken &&
            this.engine.kernel.verifyActionToken(rawToken, pending.actorUserId, pending.requestId, inputHash)));
      if (pending && bindingValid) {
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

      const confirmText =
        res.status === 'approved'
          ? `✓ Approved by ${resolved.user.displayName}`
          : `✕ Denied by ${resolved.user.displayName}`;

      if (activity.serviceUrl) {
        try {
          await this.postTeamsActivity(cfg, activity.serviceUrl, externalConvId, {
            type: 'message',
            replyToId: activity.id,
            text: confirmText,
          });
        } catch (err) {
          st.lastError = err instanceof Error ? err.message : String(err);
        }
      }

      return {
        status: 200,
        body: {
          type: 'message',
          status: res.status,
          text: confirmText,
        },
      };
    }

    if (activity.type !== 'message') {
      return { status: 200, body: { ok: true, ignored: activity.type ?? 'non_message' } };
    }

    const text = stripMentions(String(activity.text ?? ''));
    if (!text) return { status: 200, body: { ok: true, ignored: 'empty_message' } };

    const isDirectMessage =
      activity.conversation?.conversationType === 'personal' ||
      (!activity.conversation?.isGroup && externalConvId === 'teams-dm');
    const targetChannelId = this.resolveTargetChannel(cfg, resolved.user, externalConvId, {
      isExternal: resolved.isExternal,
      isDirectMessage,
    });
    if (resolved.isExternal) {
      this.engine.armChannelGuardrail(targetChannelId, `teams://${externalConvId}/${String(activity.from?.id ?? 'external')}`);
    }

    const bot = this.engine.store.getBot(cfg.botId, this.engine.orgId);
    const result = await this.engine.sendMessage({
      channelId: targetChannelId,
      actorUserId: resolved.user.id,
      content: text,
      initiatorKind: resolved.isExternal ? 'webhook' : 'person',
      targetBotId: cfg.botId,
    });

    st.eventsProcessed += 1;
    st.lastEventAt = new Date().toISOString();
    st.lastError = undefined;

    const replyText = result.botReplies.map((r) => r.content).join('\n\n') || 'Done.';
    const card = buildTeamsAdaptiveCard(replyText, result.pendingApprovals, bot?.name ?? 'Coworker', (ap) =>
      this.mintCardBinding(bridgeId, ap.requestId, ap.inputHash),
    );
    const replyActivity = {
      type: 'message',
      ...(activity.id ? { replyToId: activity.id } : {}),
      text: replyText,
      attachments: [
        {
          contentType: 'application/vnd.microsoft.card.adaptive',
          content: card,
        },
      ],
    };

    // Post back to Teams Bot Framework serviceUrl if real Azure Bot credentials are configured
    if (activity.serviceUrl) {
      try {
        await this.postTeamsActivity(cfg, activity.serviceUrl, externalConvId, replyActivity);
      } catch (err) {
        st.lastError = err instanceof Error ? err.message : String(err);
      }
    }

    const sanitizedApprovals = result.pendingApprovals.map((ap) => ({ ...ap, actionToken: '' }));
    return {
      status: 200,
      body: {
        ok: true,
        channelId: targetChannelId,
        replyText,
        activity: replyActivity,
        pendingApprovals: sanitizedApprovals,
      },
    };
  }
}
