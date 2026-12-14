import { createHash, randomUUID } from 'node:crypto';
import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import type { SecretRecord } from '@grantbound/workforce-connectors';
import type { ModelProviderKind } from '@grantbound/workforce-model-router';
import type {
  AuditEvent,
  BotProfile,
  BotShare,
  Channel,
  ChannelGuardrailState,
  ChannelMessage,
  ChannelPermissions,
  ExternalSenderPolicy,
  MemoryItem,
  MemoryScope,
  MemoryStatus,
  MessagingBridgeConfig,
  MessagingBridgeMode,
  MessagingBridgeProvider,
  PendingApproval,
  PersistedCheckpoint,
  UserSessionInfo,
  WorkforceGroup,
  WorkforceUser,
} from './types.js';

export interface PersistedRoutineRecord {
  id: string;
  orgId: string;
  name: string;
  botId: string;
  channelId: string;
  ownerUserId: string;
  triggerKind: 'interval' | 'webhook';
  intervalMs?: number;
  webhookSecret?: string;
  prompt: string;
  enabled: boolean;
  maxDailyUsd: number;
  lastRunAt?: string;
  nextRunAt?: string;
  createdAt: string;
}

export interface PersistedModelEndpoint {
  id: string;
  orgId: string;
  label: string;
  provider: ModelProviderKind;
  model: string;
  baseUrl?: string;
  secretName?: string;
  sovereignVpcOnly: boolean;
  costPer1kInputUsd?: number;
  costPer1kOutputUsd?: number;
  isDefault: boolean;
  createdAt: string;
}

export interface WorkforceBackupSnapshot {
  orgId: string;
  exportedAt: string;
  users: WorkforceUser[];
  groups?: WorkforceGroup[];
  bots: BotProfile[];
  shares: BotShare[];
  channels: Channel[];
  messages: ChannelMessage[];
  memories: MemoryItem[];
  auditEvents: AuditEvent[];
}

/**
 * Embedded `node:sqlite` store for single-node deployments (e.g., 16GB Mac mini M4)
 * with zero native database dependencies. Designed behind a clean repository surface
 * so enterprise clusters can swap in PostgreSQL 16.
 */
export class WorkforceStore {
  readonly db: DatabaseSync;
  private auditChainCache = new Map<string, { valid: boolean; checked: number; lastSeq: number }>();

  constructor(dbPath: string) {
    if (dbPath !== ':memory:') {
      mkdirSync(dirname(dbPath), { recursive: true });
    }
    this.db = new DatabaseSync(dbPath);
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA foreign_keys = ON;
      PRAGMA busy_timeout = 5000;
      PRAGMA synchronous = NORMAL;
      PRAGMA temp_store = MEMORY;
      PRAGMA cache_size = -64000;
    `);
    this.migrate();
  }

  private migrate(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS ws_users (
        id TEXT PRIMARY KEY,
        org_id TEXT NOT NULL,
        email TEXT NOT NULL,
        display_name TEXT NOT NULL,
        roles_json TEXT NOT NULL,
        groups_json TEXT NOT NULL,
        active INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS ws_groups (
        id TEXT PRIMARY KEY,
        org_id TEXT NOT NULL,
        name TEXT NOT NULL,
        slug TEXT NOT NULL,
        description TEXT,
        member_user_ids_json TEXT NOT NULL DEFAULT '[]',
        admin_user_ids_json TEXT NOT NULL DEFAULT '[]',
        created_by_user_id TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS ws_bots (
        id TEXT PRIMARY KEY,
        org_id TEXT NOT NULL,
        name TEXT NOT NULL,
        slug TEXT NOT NULL,
        kind TEXT NOT NULL,
        owner_user_id TEXT NOT NULL,
        role_prompt TEXT NOT NULL,
        model_endpoint_id TEXT,
        egress_policy TEXT NOT NULL,
        egress_allowlist_json TEXT NOT NULL DEFAULT '[]',
        allowed_capabilities_json TEXT NOT NULL,
        daily_budget_usd REAL NOT NULL,
        daily_budget_tokens INTEGER NOT NULL,
        frozen INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS ws_bot_shares (
        id TEXT PRIMARY KEY,
        org_id TEXT NOT NULL,
        bot_id TEXT NOT NULL,
        granted_by_user_id TEXT NOT NULL,
        target_type TEXT NOT NULL,
        target_id TEXT NOT NULL,
        grant_id TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS ws_channels (
        id TEXT PRIMARY KEY,
        org_id TEXT NOT NULL,
        name TEXT NOT NULL,
        kind TEXT NOT NULL,
        created_by_user_id TEXT NOT NULL,
        member_user_ids_json TEXT NOT NULL,
        bot_ids_json TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS ws_channel_guardrails (
        channel_id TEXT PRIMARY KEY,
        org_id TEXT NOT NULL,
        armed INTEGER NOT NULL DEFAULT 0,
        trigger_uri TEXT,
        armed_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS ws_messages (
        id TEXT PRIMARY KEY,
        org_id TEXT NOT NULL,
        channel_id TEXT NOT NULL,
        author_id TEXT NOT NULL,
        author_type TEXT NOT NULL,
        author_name TEXT NOT NULL,
        content TEXT NOT NULL,
        run_id TEXT,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS ws_pending_approvals (
        request_id TEXT PRIMARY KEY,
        org_id TEXT NOT NULL,
        channel_id TEXT NOT NULL,
        run_id TEXT NOT NULL,
        bot_id TEXT NOT NULL,
        actor_user_id TEXT NOT NULL,
        approver_group TEXT,
        capability TEXT NOT NULL,
        input_json TEXT NOT NULL,
        input_hash TEXT NOT NULL,
        action_token TEXT NOT NULL,
        reason TEXT NOT NULL,
        guardrail_triggered INTEGER NOT NULL DEFAULT 0,
        status TEXT NOT NULL,
        resolved_by_user_id TEXT,
        resolved_at TEXT,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS ws_memories (
        id TEXT PRIMARY KEY,
        org_id TEXT NOT NULL,
        scope TEXT NOT NULL,
        owner_user_id TEXT,
        channel_id TEXT,
        bot_id TEXT NOT NULL,
        content TEXT NOT NULL,
        provenance_run_id TEXT,
        provenance_source TEXT,
        status TEXT NOT NULL,
        expires_at TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS ws_checkpoints (
        id TEXT PRIMARY KEY,
        org_id TEXT NOT NULL,
        bot_id TEXT NOT NULL,
        scope_key TEXT NOT NULL,
        rel_path TEXT NOT NULL,
        existed_before INTEGER NOT NULL DEFAULT 0,
        previous_content TEXT,
        trashed_path TEXT,
        reverted_at TEXT,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS ws_audit_events (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        id TEXT NOT NULL UNIQUE,
        org_id TEXT NOT NULL,
        channel_id TEXT,
        bot_id TEXT,
        actor_id TEXT NOT NULL,
        initiator_kind TEXT NOT NULL,
        credential_kind TEXT NOT NULL,
        guardrail_triggered INTEGER NOT NULL DEFAULT 0,
        capability TEXT NOT NULL,
        decision TEXT NOT NULL,
        receipt_id TEXT,
        checkpoint_id TEXT,
        summary TEXT NOT NULL,
        prev_hash TEXT NOT NULL,
        event_hash TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS ws_vault_secrets (
        org_id TEXT NOT NULL,
        name TEXT NOT NULL,
        allow_targets_json TEXT NOT NULL,
        envelope_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        PRIMARY KEY (org_id, name)
      );

      CREATE TABLE IF NOT EXISTS ws_model_endpoints (
        id TEXT PRIMARY KEY,
        org_id TEXT NOT NULL,
        label TEXT NOT NULL,
        provider TEXT NOT NULL,
        model TEXT NOT NULL,
        base_url TEXT,
        secret_name TEXT,
        sovereign_vpc_only INTEGER NOT NULL DEFAULT 0,
        cost_in REAL,
        cost_out REAL,
        is_default INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS ws_messaging_bridges (
        id TEXT PRIMARY KEY,
        org_id TEXT NOT NULL,
        provider TEXT NOT NULL,
        name TEXT NOT NULL,
        bot_id TEXT NOT NULL,
        target_channel_id TEXT,
        mode TEXT NOT NULL,
        enabled INTEGER NOT NULL DEFAULT 1,
        external_sender_policy TEXT NOT NULL DEFAULT 'deny',
        external_channel_allowlist_json TEXT NOT NULL DEFAULT '[]',
        app_id TEXT,
        tenant_id TEXT,
        bot_token_secret_name TEXT,
        signing_secret_name TEXT,
        app_token_secret_name TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS ws_sessions (
        token_hash TEXT PRIMARY KEY,
        org_id TEXT NOT NULL,
        user_id TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS ws_routines (
        id TEXT PRIMARY KEY,
        org_id TEXT NOT NULL,
        name TEXT NOT NULL,
        bot_id TEXT NOT NULL,
        channel_id TEXT NOT NULL,
        owner_user_id TEXT NOT NULL,
        trigger_kind TEXT NOT NULL,
        interval_ms INTEGER,
        webhook_secret TEXT,
        prompt TEXT NOT NULL,
        enabled INTEGER NOT NULL DEFAULT 1,
        max_daily_usd REAL NOT NULL DEFAULT 2.0,
        last_run_at TEXT,
        next_run_at TEXT,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS ws_kv_state (
        org_id TEXT NOT NULL,
        namespace TEXT NOT NULL,
        value_json TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        PRIMARY KEY (org_id, namespace)
      );

      -- Secondary indexes for high-performance multi-user & audit queries
      CREATE INDEX IF NOT EXISTS idx_ws_users_org_email ON ws_users (org_id, lower(email));
      CREATE INDEX IF NOT EXISTS idx_ws_groups_org_slug ON ws_groups (org_id, slug);
      CREATE INDEX IF NOT EXISTS idx_ws_bots_org_owner ON ws_bots (org_id, owner_user_id);
      CREATE INDEX IF NOT EXISTS idx_ws_bot_shares_org_bot ON ws_bot_shares (org_id, bot_id);
      CREATE INDEX IF NOT EXISTS idx_ws_channels_org_created ON ws_channels (org_id, created_at);
      CREATE INDEX IF NOT EXISTS idx_ws_messages_channel_created ON ws_messages (channel_id, created_at DESC);
      CREATE INDEX IF NOT EXISTS idx_ws_messages_org ON ws_messages (org_id, created_at);
      CREATE INDEX IF NOT EXISTS idx_ws_approvals_org_status ON ws_pending_approvals (org_id, status, created_at DESC);
      CREATE INDEX IF NOT EXISTS idx_ws_approvals_channel ON ws_pending_approvals (org_id, channel_id);
      CREATE INDEX IF NOT EXISTS idx_ws_approvals_bot ON ws_pending_approvals (org_id, bot_id);
      CREATE INDEX IF NOT EXISTS idx_ws_memories_org_scope ON ws_memories (org_id, scope, status);
      CREATE INDEX IF NOT EXISTS idx_ws_memories_bot ON ws_memories (org_id, bot_id);
      CREATE INDEX IF NOT EXISTS idx_ws_checkpoints_org_created ON ws_checkpoints (org_id, created_at DESC);
      CREATE INDEX IF NOT EXISTS idx_ws_audit_org_seq ON ws_audit_events (org_id, seq DESC);
      CREATE INDEX IF NOT EXISTS idx_ws_audit_org_actor ON ws_audit_events (org_id, actor_id, seq DESC);
      CREATE INDEX IF NOT EXISTS idx_ws_audit_org_bot ON ws_audit_events (org_id, bot_id, seq DESC);
      CREATE INDEX IF NOT EXISTS idx_ws_audit_org_channel ON ws_audit_events (org_id, channel_id, seq DESC);
      CREATE INDEX IF NOT EXISTS idx_ws_audit_org_decision ON ws_audit_events (org_id, decision, seq DESC);
      CREATE INDEX IF NOT EXISTS idx_ws_sessions_user ON ws_sessions (org_id, user_id);
      CREATE INDEX IF NOT EXISTS idx_ws_sessions_expires ON ws_sessions (expires_at);
      CREATE INDEX IF NOT EXISTS idx_ws_routines_org_bot ON ws_routines (org_id, bot_id);
      CREATE INDEX IF NOT EXISTS idx_ws_routines_org_owner ON ws_routines (org_id, owner_user_id);
      CREATE INDEX IF NOT EXISTS idx_ws_bridges_org_bot ON ws_messaging_bridges (org_id, bot_id);
      CREATE INDEX IF NOT EXISTS idx_ws_models_org ON ws_model_endpoints (org_id, is_default DESC);
    `);
    this.ensureColumn('ws_users', 'password_hash', 'TEXT');
    this.ensureColumn('ws_bots', 'egress_allowlist_json', "TEXT NOT NULL DEFAULT '[]'");
    this.ensureColumn('ws_audit_events', 'checkpoint_id', 'TEXT');
    this.ensureColumn('ws_channels', 'description', 'TEXT');
    this.ensureColumn('ws_channels', 'permissions_json', "TEXT NOT NULL DEFAULT '{}'");
  }

  private ensureColumn(table: string, column: string, definition: string): void {
    const cols = this.db.prepare(`PRAGMA table_info(${table})`).all() as Array<{ name: string }>;
    if (!cols.some((c) => c.name === column)) {
      this.db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${definition}`);
    }
  }

  close(): void {
    this.db.close();
  }

  // --- Users & Sessions ---
  upsertUser(user: WorkforceUser): void {
    this.db
      .prepare(
        `INSERT INTO ws_users (id, org_id, email, display_name, roles_json, groups_json, active, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET
           email = excluded.email,
           display_name = excluded.display_name,
           roles_json = excluded.roles_json,
           groups_json = excluded.groups_json,
           active = excluded.active`,
      )
      .run(
        user.id,
        user.orgId,
        user.email,
        user.displayName,
        JSON.stringify(user.roles),
        JSON.stringify(user.groups),
        user.active ? 1 : 0,
        user.createdAt,
      );
  }

  setUserPasswordHash(userId: string, passwordHash: string): void {
    this.db.prepare('UPDATE ws_users SET password_hash = ? WHERE id = ?').run(passwordHash, userId);
  }

  getUserPasswordHash(userId: string): string | undefined {
    const row = this.db.prepare('SELECT password_hash FROM ws_users WHERE id = ?').get(userId) as
      | { password_hash?: string | null }
      | undefined;
    return row?.password_hash ? String(row.password_hash) : undefined;
  }

  getUser(userId: string, orgId?: string): WorkforceUser | undefined {
    const row = (
      orgId
        ? this.db.prepare('SELECT * FROM ws_users WHERE id = ? AND org_id = ?').get(userId, orgId)
        : this.db.prepare('SELECT * FROM ws_users WHERE id = ?').get(userId)
    ) as Record<string, unknown> | undefined;
    return row ? this.mapUser(row) : undefined;
  }

  getUserByEmail(orgId: string, email: string): WorkforceUser | undefined {
    const row = this.db
      .prepare('SELECT * FROM ws_users WHERE org_id = ? AND lower(email) = lower(?) LIMIT 1')
      .get(orgId, email.trim()) as Record<string, unknown> | undefined;
    return row ? this.mapUser(row) : undefined;
  }

  listUsers(orgId: string): WorkforceUser[] {
    const rows = this.db.prepare('SELECT * FROM ws_users WHERE org_id = ? ORDER BY created_at ASC').all(orgId) as Record<
      string,
      unknown
    >[];
    return rows.map((r) => this.mapUser(r));
  }

  saveSession(session: { tokenHash: string; orgId: string; userId: string; expiresAt: string; createdAt: string }): void {
    this.db
      .prepare(
        `INSERT OR REPLACE INTO ws_sessions (token_hash, org_id, user_id, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?)`,
      )
      .run(session.tokenHash, session.orgId, session.userId, session.expiresAt, session.createdAt);
  }

  getSessionByTokenHash(
    tokenHash: string,
  ): { tokenHash: string; orgId: string; userId: string; expiresAt: string; createdAt: string } | undefined {
    const r = this.db.prepare('SELECT * FROM ws_sessions WHERE token_hash = ?').get(tokenHash) as
      | Record<string, unknown>
      | undefined;
    if (!r) return undefined;
    return {
      tokenHash: String(r.token_hash),
      orgId: String(r.org_id),
      userId: String(r.user_id),
      expiresAt: String(r.expires_at),
      createdAt: String(r.created_at),
    };
  }

  deleteSessionByTokenHash(tokenHash: string): void {
    this.db.prepare('DELETE FROM ws_sessions WHERE token_hash = ?').run(tokenHash);
  }

  deleteSessionsForUser(userId: string): void {
    this.db.prepare('DELETE FROM ws_sessions WHERE user_id = ?').run(userId);
  }

  deleteSessionsForUserExcept(userId: string, keepTokenHash: string): void {
    this.db.prepare('DELETE FROM ws_sessions WHERE user_id = ? AND token_hash != ?').run(userId, keepTokenHash);
  }

  listUserSessions(orgId: string, userId: string, currentTokenHash?: string): UserSessionInfo[] {
    const nowIso = new Date().toISOString();
    const rows = this.db
      .prepare('SELECT token_hash, org_id, user_id, created_at, expires_at FROM ws_sessions WHERE org_id = ? AND user_id = ? AND expires_at > ? ORDER BY created_at DESC')
      .all(orgId, userId, nowIso) as Record<string, unknown>[];
    return rows.map((r) => {
      const fullHash = String(r.token_hash);
      return {
        tokenHashPrefix: fullHash.slice(0, 12),
        userId: String(r.user_id),
        orgId: String(r.org_id),
        createdAt: String(r.created_at),
        expiresAt: String(r.expires_at),
        current: currentTokenHash ? fullHash === currentTokenHash : false,
      };
    });
  }

  revokeUserSessionByPrefix(orgId: string, userId: string, prefix: string): number {
    if (!prefix || prefix.length < 8) return 0;
    const info = this.db
      .prepare('DELETE FROM ws_sessions WHERE org_id = ? AND user_id = ? AND substr(token_hash, 1, ?) = ?')
      .run(orgId, userId, prefix.length, prefix);
    return Number(info.changes);
  }

  pruneExpiredSessions(nowIso = new Date().toISOString()): number {
    const info = this.db.prepare('DELETE FROM ws_sessions WHERE expires_at <= ?').run(nowIso);
    return Number(info.changes);
  }

  // --- Teams / Groups ---
  saveGroup(group: WorkforceGroup): void {
    this.db
      .prepare(
        `INSERT OR REPLACE INTO ws_groups
         (id, org_id, name, slug, description, member_user_ids_json, admin_user_ids_json, created_by_user_id, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        group.id,
        group.orgId,
        group.name,
        group.slug,
        group.description ?? null,
        JSON.stringify(group.memberUserIds),
        JSON.stringify(group.adminUserIds),
        group.createdByUserId,
        group.createdAt,
        group.updatedAt,
      );
  }

  getGroup(groupId: string, orgId?: string): WorkforceGroup | undefined {
    const row = (
      orgId
        ? this.db.prepare('SELECT * FROM ws_groups WHERE (id = ? OR slug = ?) AND org_id = ?').get(groupId, groupId, orgId)
        : this.db.prepare('SELECT * FROM ws_groups WHERE id = ? OR slug = ?').get(groupId, groupId)
    ) as Record<string, unknown> | undefined;
    return row ? this.mapGroup(row) : undefined;
  }

  listGroups(orgId: string): WorkforceGroup[] {
    const rows = this.db
      .prepare('SELECT * FROM ws_groups WHERE org_id = ? ORDER BY name ASC')
      .all(orgId) as Record<string, unknown>[];
    return rows.map((r) => this.mapGroup(r));
  }

  deleteGroup(orgId: string, groupId: string): boolean {
    const info = this.db.prepare('DELETE FROM ws_groups WHERE org_id = ? AND (id = ? OR slug = ?)').run(orgId, groupId, groupId);
    return Number(info.changes) > 0;
  }

  private mapGroup(r: Record<string, unknown>): WorkforceGroup {
    return {
      id: String(r.id),
      orgId: String(r.org_id),
      name: String(r.name),
      slug: String(r.slug),
      description: r.description ? String(r.description) : undefined,
      memberUserIds: JSON.parse(String(r.member_user_ids_json ?? '[]')) as string[],
      adminUserIds: JSON.parse(String(r.admin_user_ids_json ?? '[]')) as string[],
      createdByUserId: String(r.created_by_user_id),
      createdAt: String(r.created_at),
      updatedAt: String(r.updated_at),
    };
  }

  private mapUser(r: Record<string, unknown>): WorkforceUser {
    return {
      id: String(r.id),
      orgId: String(r.org_id),
      email: String(r.email),
      displayName: String(r.display_name),
      roles: JSON.parse(String(r.roles_json)) as string[],
      groups: JSON.parse(String(r.groups_json)) as string[],
      active: Number(r.active) === 1,
      createdAt: String(r.created_at),
    };
  }

  // --- Bots ---
  saveBot(bot: BotProfile): void {
    this.db
      .prepare(
        `INSERT OR REPLACE INTO ws_bots
         (id, org_id, name, slug, kind, owner_user_id, role_prompt, model_endpoint_id, egress_policy, egress_allowlist_json,
          allowed_capabilities_json, daily_budget_usd, daily_budget_tokens, frozen, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        bot.id,
        bot.orgId,
        bot.name,
        bot.slug,
        bot.kind,
        bot.ownerUserId,
        bot.rolePrompt,
        bot.modelEndpointId ?? null,
        bot.egressPolicy,
        JSON.stringify(bot.egressAllowlist ?? []),
        JSON.stringify(bot.allowedCapabilities),
        bot.dailyBudgetUsd,
        bot.dailyBudgetTokens,
        bot.frozen ? 1 : 0,
        bot.createdAt,
      );
  }

  getBot(botId: string, orgId?: string): BotProfile | undefined {
    const row = (
      orgId
        ? this.db.prepare('SELECT * FROM ws_bots WHERE id = ? AND org_id = ?').get(botId, orgId)
        : this.db.prepare('SELECT * FROM ws_bots WHERE id = ?').get(botId)
    ) as Record<string, unknown> | undefined;
    return row ? this.mapBot(row) : undefined;
  }

  listBots(orgId: string): BotProfile[] {
    const rows = this.db.prepare('SELECT * FROM ws_bots WHERE org_id = ? ORDER BY created_at ASC').all(orgId) as Record<
      string,
      unknown
    >[];
    return rows.map((r) => this.mapBot(r));
  }

  setBotFrozen(botId: string, frozen: boolean): void {
    this.db.prepare('UPDATE ws_bots SET frozen = ? WHERE id = ?').run(frozen ? 1 : 0, botId);
  }

  deleteBot(orgId: string, botId: string): boolean {
    this.db.prepare('DELETE FROM ws_bot_shares WHERE org_id = ? AND bot_id = ?').run(orgId, botId);
    this.db.prepare('DELETE FROM ws_pending_approvals WHERE org_id = ? AND bot_id = ? AND status = ?').run(orgId, botId, 'pending');
    this.db.prepare('DELETE FROM ws_routines WHERE org_id = ? AND bot_id = ?').run(orgId, botId);
    const info = this.db.prepare('DELETE FROM ws_bots WHERE org_id = ? AND id = ?').run(orgId, botId);
    return Number(info.changes) > 0;
  }

  private mapBot(r: Record<string, unknown>): BotProfile {
    return {
      id: String(r.id),
      orgId: String(r.org_id),
      name: String(r.name),
      slug: String(r.slug),
      kind: String(r.kind) as BotProfile['kind'],
      ownerUserId: String(r.owner_user_id),
      rolePrompt: String(r.role_prompt),
      modelEndpointId: r.model_endpoint_id ? String(r.model_endpoint_id) : undefined,
      egressPolicy: String(r.egress_policy) as BotProfile['egressPolicy'],
      egressAllowlist: r.egress_allowlist_json ? (JSON.parse(String(r.egress_allowlist_json)) as string[]) : [],
      allowedCapabilities: JSON.parse(String(r.allowed_capabilities_json)) as string[],
      dailyBudgetUsd: Number(r.daily_budget_usd),
      dailyBudgetTokens: Number(r.daily_budget_tokens),
      frozen: Number(r.frozen) === 1,
      createdAt: String(r.created_at),
    };
  }

  // --- Bot Shares (Multiplayer) ---
  saveBotShare(share: BotShare): void {
    this.db
      .prepare(
        `INSERT OR REPLACE INTO ws_bot_shares (id, org_id, bot_id, granted_by_user_id, target_type, target_id, grant_id, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        share.id,
        share.orgId,
        share.botId,
        share.grantedByUserId,
        share.targetType,
        share.targetId,
        share.grantId,
        share.createdAt,
      );
  }

  getBotShare(shareId: string, orgId?: string): BotShare | undefined {
    const r = (
      orgId
        ? this.db.prepare('SELECT * FROM ws_bot_shares WHERE id = ? AND org_id = ?').get(shareId, orgId)
        : this.db.prepare('SELECT * FROM ws_bot_shares WHERE id = ?').get(shareId)
    ) as Record<string, unknown> | undefined;
    if (!r) return undefined;
    return {
      id: String(r.id),
      orgId: String(r.org_id),
      botId: String(r.bot_id),
      grantedByUserId: String(r.granted_by_user_id),
      targetType: String(r.target_type) as BotShare['targetType'],
      targetId: String(r.target_id),
      grantId: String(r.grant_id),
      createdAt: String(r.created_at),
    };
  }

  deleteBotShare(orgId: string, shareId: string): boolean {
    const info = this.db.prepare('DELETE FROM ws_bot_shares WHERE org_id = ? AND id = ?').run(orgId, shareId);
    return Number(info.changes) > 0;
  }

  listBotShares(orgId: string, botId?: string): BotShare[] {
    const rows = botId
      ? (this.db.prepare('SELECT * FROM ws_bot_shares WHERE org_id = ? AND bot_id = ?').all(orgId, botId) as Record<
          string,
          unknown
        >[])
      : (this.db.prepare('SELECT * FROM ws_bot_shares WHERE org_id = ?').all(orgId) as Record<string, unknown>[]);
    return rows.map((r) => ({
      id: String(r.id),
      orgId: String(r.org_id),
      botId: String(r.bot_id),
      grantedByUserId: String(r.granted_by_user_id),
      targetType: String(r.target_type) as BotShare['targetType'],
      targetId: String(r.target_id),
      grantId: String(r.grant_id),
      createdAt: String(r.created_at),
    }));
  }

  listBotSharesByBotMap(orgId: string): Map<string, BotShare[]> {
    const map = new Map<string, BotShare[]>();
    for (const share of this.listBotShares(orgId)) {
      const list = map.get(share.botId);
      if (list) list.push(share);
      else map.set(share.botId, [share]);
    }
    return map;
  }

  explainUserBotAccess(
    user: WorkforceUser,
    bot: BotProfile,
    preloadedShares?: readonly BotShare[],
  ): { allowed: boolean; reason: string } {
    if (user.orgId !== bot.orgId) return { allowed: false, reason: 'ORG_MISMATCH' };
    if (!user.active) return { allowed: false, reason: 'USER_INACTIVE' };
    if (bot.ownerUserId === user.id) return { allowed: true, reason: 'OWNER' };
    if (user.roles.includes('owner') || user.roles.includes('admin')) {
      return { allowed: true, reason: 'ORG_ADMIN' };
    }
    if (user.roles.includes('security_admin')) {
      return { allowed: true, reason: 'SECURITY_ADMIN' };
    }
    const shares = preloadedShares ?? this.listBotShares(bot.orgId, bot.id);
    for (const s of shares) {
      if (s.targetType === 'org' && s.targetId === user.orgId) {
        return { allowed: true, reason: 'SHARED_WITH_ORG' };
      }
      if (s.targetType === 'user' && s.targetId === user.id) {
        return { allowed: true, reason: 'SHARED_WITH_USER' };
      }
      if (s.targetType === 'group' && user.groups.includes(s.targetId)) {
        return { allowed: true, reason: `SHARED_WITH_GROUP:${s.targetId}` };
      }
    }
    return { allowed: false, reason: 'NOT_SHARED' };
  }

  canUserAccessBot(user: WorkforceUser, bot: BotProfile, preloadedShares?: readonly BotShare[]): boolean {
    return this.explainUserBotAccess(user, bot, preloadedShares).allowed;
  }

  // --- Channels & Messages ---
  saveChannel(channel: Channel): void {
    this.db
      .prepare(
        `INSERT OR REPLACE INTO ws_channels
         (id, org_id, name, description, kind, created_by_user_id, member_user_ids_json, bot_ids_json, permissions_json, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        channel.id,
        channel.orgId,
        channel.name,
        channel.description ?? null,
        channel.kind,
        channel.createdByUserId,
        JSON.stringify(channel.memberUserIds),
        JSON.stringify(channel.botIds),
        JSON.stringify(channel.permissions ?? {}),
        channel.createdAt,
      );
  }

  deleteChannel(orgId: string, channelId: string): boolean {
    this.db.prepare('DELETE FROM ws_messages WHERE org_id = ? AND channel_id = ?').run(orgId, channelId);
    this.db.prepare('DELETE FROM ws_channel_guardrails WHERE org_id = ? AND channel_id = ?').run(orgId, channelId);
    this.db.prepare('DELETE FROM ws_pending_approvals WHERE org_id = ? AND channel_id = ? AND status = ?').run(orgId, channelId, 'pending');
    this.db.prepare('DELETE FROM ws_routines WHERE org_id = ? AND channel_id = ?').run(orgId, channelId);
    const info = this.db.prepare('DELETE FROM ws_channels WHERE org_id = ? AND id = ?').run(orgId, channelId);
    return Number(info.changes) > 0;
  }

  getChannel(channelId: string, orgId?: string): Channel | undefined {
    const row = (
      orgId
        ? this.db.prepare('SELECT * FROM ws_channels WHERE id = ? AND org_id = ?').get(channelId, orgId)
        : this.db.prepare('SELECT * FROM ws_channels WHERE id = ?').get(channelId)
    ) as Record<string, unknown> | undefined;
    return row ? this.mapChannel(row) : undefined;
  }

  listAllChannels(orgId: string): Channel[] {
    const rows = this.db.prepare('SELECT * FROM ws_channels WHERE org_id = ? ORDER BY created_at ASC').all(orgId) as Record<
      string,
      unknown
    >[];
    return rows.map((r) => this.mapChannel(r));
  }

  listChannelsForUser(orgId: string, userId: string): Channel[] {
    return this.listAllChannels(orgId).filter((c) => c.memberUserIds.includes(userId));
  }

  private mapChannel(r: Record<string, unknown>): Channel {
    let parsedPerms: ChannelPermissions | undefined;
    if (r.permissions_json) {
      try {
        const obj = JSON.parse(String(r.permissions_json)) as Partial<ChannelPermissions>;
        if (obj && typeof obj === 'object' && Object.keys(obj).length > 0) {
          parsedPerms = {
            approvalPolicy:
              obj.approvalPolicy === 'admins_only' ||
              obj.approvalPolicy === 'actor_only' ||
              obj.approvalPolicy === 'group_only'
                ? obj.approvalPolicy
                : 'any_member',
            approverGroupId: typeof obj.approverGroupId === 'string' && obj.approverGroupId.trim() ? obj.approverGroupId.trim() : undefined,
            allowedCapabilities: Array.isArray(obj.allowedCapabilities) ? obj.allowedCapabilities : undefined,
            allowBotHandoffs: obj.allowBotHandoffs !== false,
            memoryScope: obj.memoryScope === 'none' ? 'none' : 'channel',
            requireApprovalForAllWrites: Boolean(obj.requireApprovalForAllWrites),
          };
        }
      } catch {
        // ignore malformed legacy json
      }
    }
    return {
      id: String(r.id),
      orgId: String(r.org_id),
      name: String(r.name),
      description: r.description ? String(r.description) : undefined,
      kind: String(r.kind) as Channel['kind'],
      createdByUserId: String(r.created_by_user_id),
      memberUserIds: JSON.parse(String(r.member_user_ids_json)) as string[],
      botIds: JSON.parse(String(r.bot_ids_json)) as string[],
      permissions: parsedPerms,
      createdAt: String(r.created_at),
    };
  }

  appendMessage(msg: ChannelMessage): void {
    this.db
      .prepare(
        `INSERT INTO ws_messages (id, org_id, channel_id, author_id, author_type, author_name, content, run_id, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        msg.id,
        msg.orgId,
        msg.channelId,
        msg.authorId,
        msg.authorType,
        msg.authorName,
        msg.content,
        msg.runId ?? null,
        msg.createdAt,
      );
  }

  listMessages(channelId: string, limit = 100, beforeCreatedAt?: string): ChannelMessage[] {
    const safeLimit = Math.max(1, Math.min(500, Math.floor(limit)));
    const rows = (
      beforeCreatedAt
        ? this.db
            .prepare(
              'SELECT * FROM ws_messages WHERE channel_id = ? AND created_at < ? ORDER BY created_at DESC, rowid DESC LIMIT ?',
            )
            .all(channelId, beforeCreatedAt, safeLimit)
        : this.db
            .prepare('SELECT * FROM ws_messages WHERE channel_id = ? ORDER BY created_at DESC, rowid DESC LIMIT ?')
            .all(channelId, safeLimit)
    ) as Record<string, unknown>[];
    rows.reverse();
    return rows.map((r) => ({
      id: String(r.id),
      orgId: String(r.org_id),
      channelId: String(r.channel_id),
      authorId: String(r.author_id),
      authorType: String(r.author_type) as ChannelMessage['authorType'],
      authorName: String(r.author_name),
      content: String(r.content),
      runId: r.run_id ? String(r.run_id) : undefined,
      createdAt: String(r.created_at),
    }));
  }

  // --- Pending Approvals ---
  savePendingApproval(ap: PendingApproval): void {
    this.db
      .prepare(
        `INSERT OR REPLACE INTO ws_pending_approvals
         (request_id, org_id, channel_id, run_id, bot_id, actor_user_id, approver_group, capability,
          input_json, input_hash, action_token, reason, guardrail_triggered, status, resolved_by_user_id, resolved_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        ap.requestId,
        ap.orgId,
        ap.channelId,
        ap.runId,
        ap.botId,
        ap.actorUserId,
        ap.approverGroup ?? null,
        ap.capability,
        JSON.stringify(ap.input),
        ap.inputHash,
        ap.actionToken,
        ap.reason,
        ap.guardrailTriggered ? 1 : 0,
        ap.status,
        ap.resolvedByUserId ?? null,
        ap.resolvedAt ?? null,
        ap.createdAt,
      );
  }

  getPendingApproval(requestId: string, orgId?: string): PendingApproval | undefined {
    const r = (
      orgId
        ? this.db.prepare('SELECT * FROM ws_pending_approvals WHERE request_id = ? AND org_id = ?').get(requestId, orgId)
        : this.db.prepare('SELECT * FROM ws_pending_approvals WHERE request_id = ?').get(requestId)
    ) as Record<string, unknown> | undefined;
    return r ? this.mapApproval(r) : undefined;
  }

  listPendingApprovals(orgId: string, status?: PendingApproval['status']): PendingApproval[] {
    const rows = status
      ? (this.db
          .prepare('SELECT * FROM ws_pending_approvals WHERE org_id = ? AND status = ? ORDER BY created_at DESC')
          .all(orgId, status) as Record<string, unknown>[])
      : (this.db
          .prepare('SELECT * FROM ws_pending_approvals WHERE org_id = ? ORDER BY created_at DESC')
          .all(orgId) as Record<string, unknown>[]);
    return rows.map((r) => this.mapApproval(r));
  }

  private mapApproval(r: Record<string, unknown>): PendingApproval {
    return {
      requestId: String(r.request_id),
      orgId: String(r.org_id),
      channelId: String(r.channel_id),
      runId: String(r.run_id),
      botId: String(r.bot_id),
      actorUserId: String(r.actor_user_id),
      approverGroup: r.approver_group ? String(r.approver_group) : undefined,
      capability: String(r.capability),
      input: JSON.parse(String(r.input_json)) as Record<string, unknown>,
      inputHash: String(r.input_hash),
      actionToken: String(r.action_token),
      reason: String(r.reason),
      guardrailTriggered: Number(r.guardrail_triggered) === 1,
      status: String(r.status) as PendingApproval['status'],
      resolvedByUserId: r.resolved_by_user_id ? String(r.resolved_by_user_id) : undefined,
      resolvedAt: r.resolved_at ? String(r.resolved_at) : undefined,
      createdAt: String(r.created_at),
    };
  }

  // --- Memory Hygiene (Review Queue + Scope Isolation + TTL) ---
  saveMemory(mem: MemoryItem): void {
    this.db
      .prepare(
        `INSERT OR REPLACE INTO ws_memories
         (id, org_id, scope, owner_user_id, channel_id, bot_id, content, provenance_run_id, provenance_source, status, expires_at, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        mem.id,
        mem.orgId,
        mem.scope,
        mem.ownerUserId ?? null,
        mem.channelId ?? null,
        mem.botId,
        mem.content,
        mem.provenanceRunId ?? null,
        mem.provenanceSource ?? null,
        mem.status,
        mem.expiresAt ?? null,
        mem.createdAt,
        mem.updatedAt,
      );
  }

  getMemory(id: string, orgId?: string): MemoryItem | undefined {
    const r = (
      orgId
        ? this.db.prepare('SELECT * FROM ws_memories WHERE id = ? AND org_id = ?').get(id, orgId)
        : this.db.prepare('SELECT * FROM ws_memories WHERE id = ?').get(id)
    ) as Record<string, unknown> | undefined;
    return r ? this.mapMemory(r) : undefined;
  }

  listMemories(orgId: string, filter?: { scope?: MemoryScope; status?: MemoryStatus; botId?: string }): MemoryItem[] {
    const rows = this.db.prepare('SELECT * FROM ws_memories WHERE org_id = ? ORDER BY created_at DESC').all(orgId) as Record<
      string,
      unknown
    >[];
    return rows
      .map((r) => this.mapMemory(r))
      .filter((m) => (!filter?.scope || m.scope === filter.scope) && (!filter?.status || m.status === filter.status) && (!filter?.botId || m.botId === filter.botId));
  }

  /**
   * Enforces multiplayer memory partitioning + review status + TTL expiration:
   * - Only `approved` memories that have not expired are recalled.
   * - In multiplayer group channels (`kind !== 'direct'`), `personal` memories are NEVER recalled.
   * - In direct 1:1 channels, only the active user's own `personal` memories (plus `org`) are recalled.
   */
  recallMemoriesForChannel(channel: Channel, actorUserId: string, botId: string, now = new Date()): MemoryItem[] {
    const nowMs = now.getTime();
    return this.listMemories(channel.orgId, { status: 'approved', botId }).filter((m) => {
      if (m.expiresAt && new Date(m.expiresAt).getTime() <= nowMs) return false;
      if (m.scope === 'org') return true;
      if (m.scope === 'channel') return m.channelId === channel.id;
      if (m.scope === 'personal') {
        return channel.kind === 'direct' && m.ownerUserId === actorUserId;
      }
      return false;
    });
  }

  private mapMemory(r: Record<string, unknown>): MemoryItem {
    return {
      id: String(r.id),
      orgId: String(r.org_id),
      scope: String(r.scope) as MemoryScope,
      ownerUserId: r.owner_user_id ? String(r.owner_user_id) : undefined,
      channelId: r.channel_id ? String(r.channel_id) : undefined,
      botId: String(r.bot_id),
      content: String(r.content),
      provenanceRunId: r.provenance_run_id ? String(r.provenance_run_id) : undefined,
      provenanceSource: r.provenance_source ? String(r.provenance_source) : undefined,
      status: String(r.status) as MemoryStatus,
      expiresAt: r.expires_at ? String(r.expires_at) : undefined,
      createdAt: String(r.created_at),
      updatedAt: String(r.updated_at),
    };
  }

  // --- Persisted Priority-50 Channel Guardrails ---
  setChannelGuardrail(state: ChannelGuardrailState): void {
    this.db
      .prepare(
        `INSERT OR REPLACE INTO ws_channel_guardrails (channel_id, org_id, armed, trigger_uri, armed_at)
         VALUES (?, ?, ?, ?, ?)`,
      )
      .run(state.channelId, state.orgId, state.armed ? 1 : 0, state.triggerUri ?? null, state.armedAt);
  }

  getChannelGuardrail(channelId: string, orgId?: string): ChannelGuardrailState | undefined {
    const r = (
      orgId
        ? this.db.prepare('SELECT * FROM ws_channel_guardrails WHERE channel_id = ? AND org_id = ?').get(channelId, orgId)
        : this.db.prepare('SELECT * FROM ws_channel_guardrails WHERE channel_id = ?').get(channelId)
    ) as Record<string, unknown> | undefined;
    if (!r) return undefined;
    return {
      channelId: String(r.channel_id),
      orgId: String(r.org_id),
      armed: Number(r.armed) === 1,
      triggerUri: r.trigger_uri ? String(r.trigger_uri) : undefined,
      armedAt: String(r.armed_at),
    };
  }

  listChannelGuardrails(orgId: string): ChannelGuardrailState[] {
    const rows = this.db.prepare('SELECT * FROM ws_channel_guardrails WHERE org_id = ?').all(orgId) as Record<
      string,
      unknown
    >[];
    return rows.map((r) => ({
      channelId: String(r.channel_id),
      orgId: String(r.org_id),
      armed: Number(r.armed) === 1,
      triggerUri: r.trigger_uri ? String(r.trigger_uri) : undefined,
      armedAt: String(r.armed_at),
    }));
  }

  // --- Persisted Pre-Write / Soft-Delete Checkpoints ---
  saveCheckpoint(cp: PersistedCheckpoint): void {
    this.db
      .prepare(
        `INSERT OR REPLACE INTO ws_checkpoints
         (id, org_id, bot_id, scope_key, rel_path, existed_before, previous_content, trashed_path, reverted_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        cp.id,
        cp.orgId,
        cp.botId,
        cp.scopeKey,
        cp.relPath,
        cp.existedBefore ? 1 : 0,
        cp.previousContent ?? null,
        cp.trashedPath ?? null,
        cp.revertedAt ?? null,
        cp.createdAt,
      );
  }

  getCheckpoint(id: string, orgId?: string): PersistedCheckpoint | undefined {
    const r = (
      orgId
        ? this.db.prepare('SELECT * FROM ws_checkpoints WHERE id = ? AND org_id = ?').get(id, orgId)
        : this.db.prepare('SELECT * FROM ws_checkpoints WHERE id = ?').get(id)
    ) as Record<string, unknown> | undefined;
    return r ? this.mapCheckpoint(r) : undefined;
  }

  listCheckpoints(orgId: string, limit = 50): PersistedCheckpoint[] {
    const rows = this.db
      .prepare('SELECT * FROM ws_checkpoints WHERE org_id = ? ORDER BY created_at DESC LIMIT ?')
      .all(orgId, limit) as Record<string, unknown>[];
    return rows.map((r) => this.mapCheckpoint(r));
  }

  markCheckpointReverted(id: string, revertedAt: string): void {
    this.db.prepare('UPDATE ws_checkpoints SET reverted_at = ? WHERE id = ?').run(revertedAt, id);
  }

  private mapCheckpoint(r: Record<string, unknown>): PersistedCheckpoint {
    return {
      id: String(r.id),
      orgId: String(r.org_id),
      botId: String(r.bot_id),
      scopeKey: String(r.scope_key),
      relPath: String(r.rel_path),
      existedBefore: Number(r.existed_before) === 1,
      previousContent: r.previous_content !== null && r.previous_content !== undefined ? String(r.previous_content) : undefined,
      trashedPath: r.trashed_path ? String(r.trashed_path) : undefined,
      revertedAt: r.reverted_at ? String(r.reverted_at) : undefined,
      createdAt: String(r.created_at),
    };
  }

  // --- Hash-Chained Immutable Audit Ledger ---
  appendAuditEvent(
    ev: Omit<AuditEvent, 'seq' | 'id' | 'prevHash' | 'eventHash' | 'createdAt'> & { id?: string; createdAt?: string },
  ): AuditEvent {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const last = this.db
        .prepare('SELECT event_hash FROM ws_audit_events WHERE org_id = ? ORDER BY seq DESC LIMIT 1')
        .get(ev.orgId) as { event_hash?: string } | undefined;
      const prevHash = last?.event_hash ?? 'GENESIS';
      const id = ev.id ?? `aud_${randomUUID()}`;
      const createdAt = ev.createdAt ?? new Date().toISOString();
      const canonical = JSON.stringify({
        id,
        orgId: ev.orgId,
        channelId: ev.channelId ?? null,
        botId: ev.botId ?? null,
        actorId: ev.actorId,
        initiatorKind: ev.initiatorKind,
        credentialKind: ev.credentialKind,
        guardrailTriggered: ev.guardrailTriggered,
        capability: ev.capability,
        decision: ev.decision,
        receiptId: ev.receiptId ?? null,
        checkpointId: ev.checkpointId ?? null,
        summary: ev.summary,
        createdAt,
      });
      const eventHash = createHash('sha256').update(`${prevHash}|${canonical}`).digest('hex');

      const info = this.db
        .prepare(
          `INSERT INTO ws_audit_events
           (id, org_id, channel_id, bot_id, actor_id, initiator_kind, credential_kind, guardrail_triggered,
            capability, decision, receipt_id, checkpoint_id, summary, prev_hash, event_hash, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          id,
          ev.orgId,
          ev.channelId ?? null,
          ev.botId ?? null,
          ev.actorId,
          ev.initiatorKind,
          ev.credentialKind,
          ev.guardrailTriggered ? 1 : 0,
          ev.capability,
          ev.decision,
          ev.receiptId ?? null,
          ev.checkpointId ?? null,
          ev.summary,
          prevHash,
          eventHash,
          createdAt,
        );
      this.db.exec('COMMIT');

      const seq = Number(info.lastInsertRowid);
      const cached = this.auditChainCache.get(ev.orgId);
      if (cached && cached.valid) {
        this.auditChainCache.set(ev.orgId, { valid: true, checked: cached.checked + 1, lastSeq: seq });
      } else {
        this.auditChainCache.delete(ev.orgId);
      }

      return {
        seq,
        id,
        orgId: ev.orgId,
        channelId: ev.channelId,
        botId: ev.botId,
        actorId: ev.actorId,
        initiatorKind: ev.initiatorKind,
        credentialKind: ev.credentialKind,
        guardrailTriggered: ev.guardrailTriggered,
        capability: ev.capability,
        decision: ev.decision,
        receiptId: ev.receiptId,
        checkpointId: ev.checkpointId,
        summary: ev.summary,
        prevHash,
        eventHash,
        createdAt,
      };
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }

  private mapAuditRow(r: Record<string, unknown>): AuditEvent {
    return {
      seq: Number(r.seq),
      id: String(r.id),
      orgId: String(r.org_id),
      channelId: r.channel_id ? String(r.channel_id) : undefined,
      botId: r.bot_id ? String(r.bot_id) : undefined,
      actorId: String(r.actor_id),
      initiatorKind: String(r.initiator_kind) as AuditEvent['initiatorKind'],
      credentialKind: String(r.credential_kind) as AuditEvent['credentialKind'],
      guardrailTriggered: Number(r.guardrail_triggered) === 1,
      capability: String(r.capability),
      decision: String(r.decision) as AuditEvent['decision'],
      receiptId: r.receipt_id ? String(r.receipt_id) : undefined,
      checkpointId: r.checkpoint_id ? String(r.checkpoint_id) : undefined,
      summary: String(r.summary),
      prevHash: String(r.prev_hash),
      eventHash: String(r.event_hash),
      createdAt: String(r.created_at),
    };
  }

  listAuditEvents(orgId: string, limit = 100): AuditEvent[] {
    const rows = this.db
      .prepare('SELECT * FROM ws_audit_events WHERE org_id = ? ORDER BY seq DESC LIMIT ?')
      .all(orgId, limit) as Record<string, unknown>[];
    return rows.map((r) => this.mapAuditRow(r));
  }

  queryAuditEvents(
    orgId: string,
    filters: {
      actorId?: string;
      botId?: string;
      channelId?: string;
      decision?: string;
      initiatorKind?: string;
      guardrailOnly?: boolean;
      q?: string;
      beforeSeq?: number;
      limit?: number;
    } = {},
  ): { events: AuditEvent[]; hasMore: boolean; nextBeforeSeq?: number } {
    const clauses = ['org_id = ?'];
    const params: Array<string | number> = [orgId];
    if (filters.actorId) {
      clauses.push('actor_id = ?');
      params.push(filters.actorId);
    }
    if (filters.botId) {
      clauses.push('bot_id = ?');
      params.push(filters.botId);
    }
    if (filters.channelId) {
      clauses.push('channel_id = ?');
      params.push(filters.channelId);
    }
    if (filters.decision) {
      clauses.push('decision = ?');
      params.push(filters.decision);
    }
    if (filters.initiatorKind) {
      clauses.push('initiator_kind = ?');
      params.push(filters.initiatorKind);
    }
    if (filters.guardrailOnly) {
      clauses.push('guardrail_triggered = 1');
    }
    if (filters.q && filters.q.trim()) {
      clauses.push('(summary LIKE ? OR capability LIKE ? OR actor_id LIKE ?)');
      const pat = `%${filters.q.trim()}%`;
      params.push(pat, pat, pat);
    }
    if (filters.beforeSeq && Number.isFinite(filters.beforeSeq)) {
      clauses.push('seq < ?');
      params.push(filters.beforeSeq);
    }
    const limit = Math.max(1, Math.min(200, Math.floor(filters.limit ?? 50)));
    params.push(limit + 1);
    const rows = this.db
      .prepare(`SELECT * FROM ws_audit_events WHERE ${clauses.join(' AND ')} ORDER BY seq DESC LIMIT ?`)
      .all(...params) as Record<string, unknown>[];
    const hasMore = rows.length > limit;
    const sliced = hasMore ? rows.slice(0, limit) : rows;
    const events = sliced.map((r) => this.mapAuditRow(r));
    return {
      events,
      hasMore,
      nextBeforeSeq: hasMore && events.length > 0 ? events[events.length - 1]!.seq : undefined,
    };
  }

  /**
   * Fast O(1) audit chain summary using the cached cryptographic verification state.
   * Performs full verification only once on cold boot; subsequent appends advance the counter incrementally.
   */
  getAuditChainSummary(orgId: string): { valid: boolean; checked: number } {
    const head = this.db
      .prepare('SELECT COUNT(*) as cnt, COALESCE(MAX(seq), 0) as max_seq FROM ws_audit_events WHERE org_id = ?')
      .get(orgId) as { cnt: number; max_seq: number } | undefined;
    const count = Number(head?.cnt ?? 0);
    const maxSeq = Number(head?.max_seq ?? 0);
    const cached = this.auditChainCache.get(orgId);
    if (cached && cached.checked === count && cached.lastSeq === maxSeq) {
      return { valid: cached.valid, checked: cached.checked };
    }
    return this.verifyAuditChain(orgId);
  }

  verifyAuditChain(orgId: string): { valid: boolean; checked: number } {
    const rows = this.db
      .prepare('SELECT * FROM ws_audit_events WHERE org_id = ? ORDER BY seq ASC')
      .all(orgId) as Record<string, unknown>[];
    let expectedPrev = 'GENESIS';
    let lastSeq = 0;
    for (const r of rows) {
      lastSeq = Number(r.seq);
      if (String(r.prev_hash) !== expectedPrev) {
        this.auditChainCache.set(orgId, { valid: false, checked: rows.length, lastSeq });
        return { valid: false, checked: rows.length };
      }
      const canonical = JSON.stringify({
        id: String(r.id),
        orgId: String(r.org_id),
        channelId: r.channel_id ? String(r.channel_id) : null,
        botId: r.bot_id ? String(r.bot_id) : null,
        actorId: String(r.actor_id),
        initiatorKind: String(r.initiator_kind),
        credentialKind: String(r.credential_kind),
        guardrailTriggered: Number(r.guardrail_triggered) === 1,
        capability: String(r.capability),
        decision: String(r.decision),
        receiptId: r.receipt_id ? String(r.receipt_id) : null,
        checkpointId: r.checkpoint_id ? String(r.checkpoint_id) : null,
        summary: String(r.summary),
        createdAt: String(r.created_at),
      });
      const computed = createHash('sha256').update(`${expectedPrev}|${canonical}`).digest('hex');
      if (computed !== String(r.event_hash)) {
        this.auditChainCache.set(orgId, { valid: false, checked: rows.length, lastSeq });
        return { valid: false, checked: rows.length };
      }
      expectedPrev = computed;
    }
    this.auditChainCache.set(orgId, { valid: true, checked: rows.length, lastSeq });
    return { valid: true, checked: rows.length };
  }

  // --- Persisted Routines ---
  saveRoutine(r: PersistedRoutineRecord): void {
    this.db
      .prepare(
        `INSERT OR REPLACE INTO ws_routines
         (id, org_id, name, bot_id, channel_id, owner_user_id, trigger_kind, interval_ms, webhook_secret,
          prompt, enabled, max_daily_usd, last_run_at, next_run_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        r.id,
        r.orgId,
        r.name,
        r.botId,
        r.channelId,
        r.ownerUserId,
        r.triggerKind,
        r.intervalMs ?? null,
        r.webhookSecret ?? null,
        r.prompt,
        r.enabled ? 1 : 0,
        r.maxDailyUsd,
        r.lastRunAt ?? null,
        r.nextRunAt ?? null,
        r.createdAt,
      );
  }

  listRoutines(orgId: string): PersistedRoutineRecord[] {
    const rows = this.db
      .prepare('SELECT * FROM ws_routines WHERE org_id = ? ORDER BY created_at ASC')
      .all(orgId) as Record<string, unknown>[];
    return rows.map((r) => ({
      id: String(r.id),
      orgId: String(r.org_id),
      name: String(r.name),
      botId: String(r.bot_id),
      channelId: String(r.channel_id),
      ownerUserId: String(r.owner_user_id),
      triggerKind: String(r.trigger_kind) as 'interval' | 'webhook',
      intervalMs: r.interval_ms !== null && r.interval_ms !== undefined ? Number(r.interval_ms) : undefined,
      webhookSecret: r.webhook_secret ? String(r.webhook_secret) : undefined,
      prompt: String(r.prompt),
      enabled: Number(r.enabled) === 1,
      maxDailyUsd: Number(r.max_daily_usd),
      lastRunAt: r.last_run_at ? String(r.last_run_at) : undefined,
      nextRunAt: r.next_run_at ? String(r.next_run_at) : undefined,
      createdAt: String(r.created_at),
    }));
  }

  deleteRoutine(orgId: string, routineId: string): void {
    this.db.prepare('DELETE FROM ws_routines WHERE org_id = ? AND id = ?').run(orgId, routineId);
  }

  // --- Generic Persisted Org KV State (connectors, IdPs, etc.) ---
  saveKvState(orgId: string, namespace: string, value: unknown): void {
    this.db
      .prepare(
        `INSERT OR REPLACE INTO ws_kv_state (org_id, namespace, value_json, updated_at)
         VALUES (?, ?, ?, ?)`,
      )
      .run(orgId, namespace, JSON.stringify(value), new Date().toISOString());
  }

  getKvState<T>(orgId: string, namespace: string): T | undefined {
    const row = this.db
      .prepare('SELECT value_json FROM ws_kv_state WHERE org_id = ? AND namespace = ?')
      .get(orgId, namespace) as { value_json?: string } | undefined;
    if (!row?.value_json) return undefined;
    try {
      return JSON.parse(row.value_json) as T;
    } catch {
      return undefined;
    }
  }

  exportSnapshot(orgId: string): WorkforceBackupSnapshot {
    return {
      orgId,
      exportedAt: new Date().toISOString(),
      users: this.listUsers(orgId),
      groups: this.listGroups(orgId),
      bots: this.listBots(orgId),
      shares: this.listBotShares(orgId),
      channels: (
        this.db.prepare('SELECT * FROM ws_channels WHERE org_id = ? ORDER BY created_at ASC').all(orgId) as Record<
          string,
          unknown
        >[]
      ).map((r) => this.mapChannel(r)),
      messages: (
        this.db.prepare('SELECT * FROM ws_messages WHERE org_id = ? ORDER BY created_at ASC').all(orgId) as Record<
          string,
          unknown
        >[]
      ).map((r) => ({
        id: String(r.id),
        orgId: String(r.org_id),
        channelId: String(r.channel_id),
        authorId: String(r.author_id),
        authorType: String(r.author_type) as ChannelMessage['authorType'],
        authorName: String(r.author_name),
        content: String(r.content),
        runId: r.run_id ? String(r.run_id) : undefined,
        createdAt: String(r.created_at),
      })),
      memories: this.listMemories(orgId),
      auditEvents: this.listAuditEvents(orgId, 10_000).reverse(),
    };
  }

  importSnapshot(snap: WorkforceBackupSnapshot): void {
    for (const u of snap.users) this.upsertUser(u);
    for (const g of snap.groups ?? []) this.saveGroup(g);
    for (const b of snap.bots) this.saveBot(b);
    for (const s of snap.shares) this.saveBotShare(s);
    for (const c of snap.channels) this.saveChannel(c);
    for (const m of snap.messages) {
      this.db
        .prepare(
          `INSERT OR IGNORE INTO ws_messages (id, org_id, channel_id, author_id, author_type, author_name, content, run_id, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(m.id, m.orgId, m.channelId, m.authorId, m.authorType, m.authorName, m.content, m.runId ?? null, m.createdAt);
    }
    for (const mem of snap.memories) this.saveMemory(mem);
  }

  // --- Encrypted Vault Secrets (envelope-only, never plaintext) ---
  saveVaultSecret(record: SecretRecord): void {
    this.db
      .prepare(
        `INSERT OR REPLACE INTO ws_vault_secrets (org_id, name, allow_targets_json, envelope_json, created_at)
         VALUES (?, ?, ?, ?, ?)`,
      )
      .run(
        record.orgId,
        record.name,
        JSON.stringify(record.allowTargets),
        JSON.stringify(record.envelope),
        record.createdAt,
      );
  }

  listVaultSecrets(orgId: string): SecretRecord[] {
    const rows = this.db
      .prepare('SELECT * FROM ws_vault_secrets WHERE org_id = ? ORDER BY created_at ASC')
      .all(orgId) as Record<string, unknown>[];
    return rows.map((r) => ({
      orgId: String(r.org_id),
      name: String(r.name),
      allowTargets: JSON.parse(String(r.allow_targets_json)) as string[],
      envelope: JSON.parse(String(r.envelope_json)) as SecretRecord['envelope'],
      createdAt: String(r.created_at),
    }));
  }

  deleteVaultSecret(orgId: string, name: string): void {
    this.db.prepare('DELETE FROM ws_vault_secrets WHERE org_id = ? AND name = ?').run(orgId, name);
  }

  // --- Persisted BYOM Model Endpoints (references encrypted vault secret_name) ---
  saveModelEndpoint(ep: PersistedModelEndpoint): void {
    if (ep.isDefault) {
      this.db.prepare('UPDATE ws_model_endpoints SET is_default = 0 WHERE org_id = ?').run(ep.orgId);
    }
    this.db
      .prepare(
        `INSERT OR REPLACE INTO ws_model_endpoints (
          id, org_id, label, provider, model, base_url, secret_name,
          sovereign_vpc_only, cost_in, cost_out, is_default, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        ep.id,
        ep.orgId,
        ep.label,
        ep.provider,
        ep.model,
        ep.baseUrl ?? null,
        ep.secretName ?? null,
        ep.sovereignVpcOnly ? 1 : 0,
        ep.costPer1kInputUsd ?? null,
        ep.costPer1kOutputUsd ?? null,
        ep.isDefault ? 1 : 0,
        ep.createdAt,
      );
  }

  listModelEndpoints(orgId: string): PersistedModelEndpoint[] {
    const rows = this.db
      .prepare('SELECT * FROM ws_model_endpoints WHERE org_id = ? ORDER BY is_default DESC, created_at ASC')
      .all(orgId) as Record<string, unknown>[];
    return rows.map((r) => ({
      id: String(r.id),
      orgId: String(r.org_id),
      label: String(r.label),
      provider: String(r.provider) as ModelProviderKind,
      model: String(r.model),
      baseUrl: r.base_url ? String(r.base_url) : undefined,
      secretName: r.secret_name ? String(r.secret_name) : undefined,
      sovereignVpcOnly: Number(r.sovereign_vpc_only) === 1,
      costPer1kInputUsd: r.cost_in !== null && r.cost_in !== undefined ? Number(r.cost_in) : undefined,
      costPer1kOutputUsd: r.cost_out !== null && r.cost_out !== undefined ? Number(r.cost_out) : undefined,
      isDefault: Number(r.is_default) === 1,
      createdAt: String(r.created_at),
    }));
  }

  setDefaultModelEndpoint(orgId: string, endpointId: string): void {
    this.db.prepare('UPDATE ws_model_endpoints SET is_default = 0 WHERE org_id = ?').run(orgId);
    this.db.prepare('UPDATE ws_model_endpoints SET is_default = 1 WHERE org_id = ? AND id = ?').run(orgId, endpointId);
  }

  deleteModelEndpoint(orgId: string, endpointId: string): void {
    this.db.prepare('DELETE FROM ws_model_endpoints WHERE org_id = ? AND id = ?').run(orgId, endpointId);
  }

  // --- Persisted Enterprise Messaging Bridges (Slack / Microsoft Teams) ---
  saveMessagingBridge(bridge: MessagingBridgeConfig): void {
    this.db
      .prepare(
        `INSERT OR REPLACE INTO ws_messaging_bridges (
          id, org_id, provider, name, bot_id, target_channel_id, mode, enabled,
          external_sender_policy, external_channel_allowlist_json, app_id, tenant_id,
          bot_token_secret_name, signing_secret_name, app_token_secret_name, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        bridge.id,
        bridge.orgId,
        bridge.provider,
        bridge.name,
        bridge.botId,
        bridge.targetChannelId ?? null,
        bridge.mode,
        bridge.enabled ? 1 : 0,
        bridge.externalSenderPolicy,
        JSON.stringify(bridge.externalChannelAllowlist ?? []),
        bridge.appId ?? null,
        bridge.tenantId ?? null,
        bridge.botTokenSecretName ?? null,
        bridge.signingSecretName ?? null,
        bridge.appTokenSecretName ?? null,
        bridge.createdAt,
        bridge.updatedAt,
      );
  }

  getMessagingBridge(id: string, orgId?: string): MessagingBridgeConfig | undefined {
    const row = (
      orgId
        ? this.db.prepare('SELECT * FROM ws_messaging_bridges WHERE id = ? AND org_id = ?').get(id, orgId)
        : this.db.prepare('SELECT * FROM ws_messaging_bridges WHERE id = ?').get(id)
    ) as Record<string, unknown> | undefined;
    return row ? this.mapBridge(row) : undefined;
  }

  listMessagingBridges(orgId: string): MessagingBridgeConfig[] {
    const rows = this.db
      .prepare('SELECT * FROM ws_messaging_bridges WHERE org_id = ? ORDER BY created_at ASC')
      .all(orgId) as Record<string, unknown>[];
    return rows.map((r) => this.mapBridge(r));
  }

  deleteMessagingBridge(orgId: string, id: string): void {
    this.db.prepare('DELETE FROM ws_messaging_bridges WHERE org_id = ? AND id = ?').run(orgId, id);
  }

  private mapBridge(r: Record<string, unknown>): MessagingBridgeConfig {
    return {
      id: String(r.id),
      orgId: String(r.org_id),
      provider: String(r.provider) as MessagingBridgeProvider,
      name: String(r.name),
      botId: String(r.bot_id),
      targetChannelId: r.target_channel_id ? String(r.target_channel_id) : undefined,
      mode: String(r.mode) as MessagingBridgeMode,
      enabled: Number(r.enabled) === 1,
      externalSenderPolicy: String(r.external_sender_policy) as ExternalSenderPolicy,
      externalChannelAllowlist: JSON.parse(String(r.external_channel_allowlist_json ?? '[]')) as string[],
      appId: r.app_id ? String(r.app_id) : undefined,
      tenantId: r.tenant_id ? String(r.tenant_id) : undefined,
      botTokenSecretName: r.bot_token_secret_name ? String(r.bot_token_secret_name) : undefined,
      signingSecretName: r.signing_secret_name ? String(r.signing_secret_name) : undefined,
      appTokenSecretName: r.app_token_secret_name ? String(r.app_token_secret_name) : undefined,
      createdAt: String(r.created_at),
      updatedAt: String(r.updated_at),
    };
  }
}

