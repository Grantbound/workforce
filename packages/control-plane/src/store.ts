import { createHash, randomUUID } from 'node:crypto';
import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { DatabaseSync, type StatementSync } from 'node:sqlite';
import type { SecretRecord } from '@grantbound/workforce-connectors';
import type { ModelProviderKind } from '@grantbound/workforce-model-router';
import type {
  ArtifactComment,
  ArtifactVersion,
  AuditEvent,
  ArchivedWorkspaceFile,
  BotProfile,
  BotShare,
  BrowserLoginEntry,
  Channel,
  ChannelGuardrailState,
  ChannelMessage,
  ChannelPermissions,
  ComputerTakeoverRequest,
  CredentialKind,
  ExternalSenderPolicy,
  HumanDecision,
  InitiatorKind,
  MemoryItem,
  MemoryScope,
  MemoryStatus,
  MessageAttachment,
  MessagingBridgeConfig,
  MessagingBridgeMode,
  MessagingBridgeProvider,
  PendingApproval,
  PersistedCheckpoint,
  RemoteAguiConfig,
  RoutineMode,
  RoutineOnlyIfRule,
  RoutineThreadRouting,
  SubagentLimitsConfig,
  SubagentRunRecord,
  UserSessionInfo,
  WatchtowerVisibility,
  WorkforceArtifact,
  WorkforceGroup,
  WorkforceSkill,
  WorkforceTask,
  WorkforceTaskStep,
  WorkforceUser,
  WorkspaceArchiveRecord,
} from './types.js';

export interface PersistedRoutineRecord {
  id: string;
  orgId: string;
  name: string;
  botId: string;
  channelId: string;
  ownerUserId: string;
  triggerKind: 'interval' | 'cron' | 'webhook';
  intervalMs?: number;
  cronExpression?: string;
  timezone?: string;
  webhookSecret?: string;
  prompt: string;
  enabled: boolean;
  maxDailyUsd: number;
  mode?: RoutineMode;
  untilCriteria?: string;
  goalCompletedAt?: string;
  onlyIf?: RoutineOnlyIfRule;
  threadRouting?: RoutineThreadRouting;
  lastRunAt?: string;
  nextRunAt?: string;
  lastStatus?: 'ok' | 'error' | 'blocked' | 'skipped';
  lastError?: string;
  runCount?: number;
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
  userPasswordHashes?: Record<string, string>;
  groups?: WorkforceGroup[];
  bots: BotProfile[];
  shares: BotShare[];
  channels: Channel[];
  channelGuardrails?: ChannelGuardrailState[];
  messages: ChannelMessage[];
  attachments?: MessageAttachment[];
  pendingApprovals?: PendingApproval[];
  memories: MemoryItem[];
  checkpoints?: PersistedCheckpoint[];
  auditEvents: AuditEvent[];
  routines?: PersistedRoutineRecord[];
  modelEndpoints?: PersistedModelEndpoint[];
  vaultSecrets?: SecretRecord[];
  messagingBridges?: MessagingBridgeConfig[];
  kvState?: Record<string, unknown>;
  tasks?: WorkforceTask[];
  subagentRuns?: SubagentRunRecord[];
  humanDecisions?: HumanDecision[];
  userWatchtowerPrefs?: Array<{ userId: string; globalVisibility: WatchtowerVisibility }>;
  artifacts?: WorkforceArtifact[];
  artifactVersions?: ArtifactVersion[];
  artifactComments?: ArtifactComment[];
  computerTakeoverRequests?: ComputerTakeoverRequest[];
  skills?: WorkforceSkill[];
  browserLogins?: BrowserLoginEntry[];
}

/**
 * Embedded `node:sqlite` store for single-node deployments (e.g., 16GB Mac mini M4)
 * with zero native database dependencies. Uses prepared-statement caching and WAL mode.
 */
export class WorkforceStore {
  readonly db: DatabaseSync;
  private readonly stmtCache = new Map<string, StatementSync>();
  private auditChainCache = new Map<string, { valid: boolean; checked: number; lastSeq: number; headHash: string; verifiedAtMs: number }>();
  onAuditEvent?: (event: AuditEvent) => void;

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

  private botAccessEvaluator?: (params: {
    user: WorkforceUser;
    bot: BotProfile;
    shares: readonly BotShare[];
  }) => { allowed: boolean; reason: string };

  setBotAccessEvaluator(
    evaluator: (params: {
      user: WorkforceUser;
      bot: BotProfile;
      shares: readonly BotShare[];
    }) => { allowed: boolean; reason: string },
  ): void {
    this.botAccessEvaluator = evaluator;
  }

  private stmt(sql: string): StatementSync {
    let cached = this.stmtCache.get(sql);
    if (!cached) {
      cached = this.db.prepare(sql);
      if (this.stmtCache.size > 256) {
        const oldest = this.stmtCache.keys().next().value;
        if (oldest !== undefined) this.stmtCache.delete(oldest);
      }
      this.stmtCache.set(sql, cached);
    }
    return cached;
  }

  private txDepth = 0;

  transaction<T>(fn: () => T): T {
    const depth = this.txDepth;
    if (depth === 0) {
      this.db.exec('BEGIN IMMEDIATE');
    } else {
      this.db.exec(`SAVEPOINT wf_sp_${depth}`);
    }
    this.txDepth = depth + 1;
    try {
      const result = fn();
      if (depth === 0) {
        this.db.exec('COMMIT');
      } else {
        this.db.exec(`RELEASE SAVEPOINT wf_sp_${depth}`);
      }
      return result;
    } catch (err) {
      try {
        if (depth === 0) {
          this.db.exec('ROLLBACK');
        } else {
          this.db.exec(`ROLLBACK TO SAVEPOINT wf_sp_${depth}`);
          this.db.exec(`RELEASE SAVEPOINT wf_sp_${depth}`);
        }
      } catch {
        // ignore rollback error if not in tx
      }
      throw err;
    } finally {
      this.txDepth = depth;
    }
  }

  private migrate(): void {
    this.transaction(() => {
      this.db.exec(`
        CREATE TABLE IF NOT EXISTS ws_schema_migrations (
          version INTEGER PRIMARY KEY,
          name TEXT NOT NULL,
          applied_at TEXT NOT NULL
        );
      `);
      const appliedRows = this.db
        .prepare('SELECT version FROM ws_schema_migrations')
        .all() as Array<{ version: number }>;
      const applied = new Set<number>(appliedRows.map((r) => Number(r.version)));
      const recordMigration = (version: number, name: string, run: () => void): void => {
        run();
        if (!applied.has(version)) {
          this.db
            .prepare('INSERT OR IGNORE INTO ws_schema_migrations (version, name, applied_at) VALUES (?, ?, ?)')
            .run(version, name, new Date().toISOString());
          applied.add(version);
        }
      };

      recordMigration(1, '001_core_tables_and_indexes', () => {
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
      CREATE INDEX IF NOT EXISTS idx_ws_audit_org_created ON ws_audit_events (org_id, created_at DESC);
      CREATE INDEX IF NOT EXISTS idx_ws_audit_org_cap ON ws_audit_events (org_id, capability, seq DESC);
      CREATE INDEX IF NOT EXISTS idx_ws_sessions_user ON ws_sessions (org_id, user_id);
      CREATE INDEX IF NOT EXISTS idx_ws_sessions_user_only ON ws_sessions (user_id);
      CREATE INDEX IF NOT EXISTS idx_ws_sessions_expires ON ws_sessions (expires_at);
      CREATE INDEX IF NOT EXISTS idx_ws_routines_org_bot ON ws_routines (org_id, bot_id);
      CREATE INDEX IF NOT EXISTS idx_ws_routines_org_owner ON ws_routines (org_id, owner_user_id);
      CREATE INDEX IF NOT EXISTS idx_ws_bridges_org_bot ON ws_messaging_bridges (org_id, bot_id);
      CREATE INDEX IF NOT EXISTS idx_ws_models_org ON ws_model_endpoints (org_id, is_default DESC);
        `);
      });

      recordMigration(2, '002_auth_channel_bot_audit_columns', () => {
        this.ensureColumn('ws_users', 'password_hash', 'TEXT');
        this.ensureColumn('ws_bots', 'egress_allowlist_json', "TEXT NOT NULL DEFAULT '[]'");
        this.ensureColumn('ws_audit_events', 'checkpoint_id', 'TEXT');
        this.ensureColumn('ws_channels', 'description', 'TEXT');
        this.ensureColumn('ws_channels', 'permissions_json', "TEXT NOT NULL DEFAULT '{}'");
      });

      recordMigration(3, '003_routine_cron_and_status_columns', () => {
        this.ensureColumn('ws_routines', 'cron_expression', 'TEXT');
        this.ensureColumn('ws_routines', 'timezone', 'TEXT');
        this.ensureColumn('ws_routines', 'last_status', 'TEXT');
        this.ensureColumn('ws_routines', 'last_error', 'TEXT');
        this.ensureColumn('ws_routines', 'run_count', 'INTEGER NOT NULL DEFAULT 0');
      });

      recordMigration(4, '004_wave4_durable_runtime_and_archives', () => {
        this.db.exec(`
      CREATE TABLE IF NOT EXISTS ws_run_checkpoints (
        request_id TEXT PRIMARY KEY,
        run_id TEXT NOT NULL,
        org_id TEXT NOT NULL,
        channel_id TEXT NOT NULL,
        bot_id TEXT NOT NULL,
        actor_user_id TEXT NOT NULL,
        tool_call_id TEXT NOT NULL,
        messages_json TEXT NOT NULL,
        provenance_json TEXT NOT NULL DEFAULT '[]',
        initiator_kind TEXT NOT NULL DEFAULT 'person',
        credential_kind TEXT NOT NULL DEFAULT 'local_session',
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS ws_run_events (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        org_id TEXT NOT NULL,
        channel_id TEXT NOT NULL,
        run_id TEXT NOT NULL,
        event_type TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS ws_siem_dlq (
        id TEXT PRIMARY KEY,
        org_id TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 0,
        last_error TEXT,
        next_retry_at TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS ws_workspace_archives (
        id TEXT PRIMARY KEY,
        org_id TEXT NOT NULL,
        bot_id TEXT NOT NULL,
        bot_name TEXT NOT NULL,
        scope_key TEXT NOT NULL,
        channel_id TEXT,
        owner_user_id TEXT,
        file_count INTEGER NOT NULL DEFAULT 0,
        total_bytes INTEGER NOT NULL DEFAULT 0,
        compressed_bytes INTEGER NOT NULL DEFAULT 0,
        files_json TEXT NOT NULL DEFAULT '[]',
        search_text TEXT NOT NULL DEFAULT '',
        archive_path TEXT NOT NULL,
        last_activity_at TEXT NOT NULL,
        archived_at TEXT NOT NULL,
        archived_by TEXT NOT NULL,
        reason TEXT NOT NULL DEFAULT 'retention_policy',
        restored_at TEXT
      );

      CREATE INDEX IF NOT EXISTS idx_ws_run_checkpoints_run ON ws_run_checkpoints (org_id, run_id);
      CREATE INDEX IF NOT EXISTS idx_ws_run_events_channel_seq ON ws_run_events (org_id, channel_id, seq ASC);
      CREATE INDEX IF NOT EXISTS idx_ws_run_events_run ON ws_run_events (org_id, run_id, seq ASC);
      CREATE INDEX IF NOT EXISTS idx_ws_siem_dlq_retry ON ws_siem_dlq (org_id, next_retry_at ASC);
      CREATE INDEX IF NOT EXISTS idx_ws_workspace_archives_org_archived ON ws_workspace_archives (org_id, archived_at DESC);
      CREATE INDEX IF NOT EXISTS idx_ws_workspace_archives_org_bot ON ws_workspace_archives (org_id, bot_id);
        `);
      });

      recordMigration(5, '005_wave5_tasks_subagents_watchtower', () => {
        this.db.exec(`
      CREATE TABLE IF NOT EXISTS ws_tasks (
        id TEXT PRIMARY KEY,
        org_id TEXT NOT NULL,
        title TEXT NOT NULL,
        objective TEXT NOT NULL,
        status TEXT NOT NULL,
        lead_bot_id TEXT NOT NULL,
        channel_id TEXT NOT NULL,
        created_by_user_id TEXT NOT NULL,
        plan_summary TEXT,
        plan_approved_by_user_id TEXT,
        plan_approved_at TEXT,
        guardrail_triggered INTEGER NOT NULL DEFAULT 0,
        estimated_usd REAL NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        completed_at TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_ws_tasks_org_status ON ws_tasks (org_id, status, updated_at DESC);
      CREATE INDEX IF NOT EXISTS idx_ws_tasks_channel ON ws_tasks (org_id, channel_id);
      CREATE INDEX IF NOT EXISTS idx_ws_tasks_lead_bot ON ws_tasks (org_id, lead_bot_id);

      CREATE TABLE IF NOT EXISTS ws_task_steps (
        id TEXT PRIMARY KEY,
        task_id TEXT NOT NULL,
        order_index INTEGER NOT NULL,
        title TEXT NOT NULL,
        description TEXT,
        assignee_type TEXT NOT NULL,
        assignee_label TEXT NOT NULL,
        status TEXT NOT NULL,
        subagent_run_id TEXT,
        workspace_path TEXT,
        summary TEXT,
        started_at TEXT,
        completed_at TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_ws_task_steps_task ON ws_task_steps (task_id, order_index ASC);

      CREATE TABLE IF NOT EXISTS ws_subagent_runs (
        id TEXT PRIMARY KEY,
        org_id TEXT NOT NULL,
        task_id TEXT,
        task_step_id TEXT,
        parent_run_id TEXT NOT NULL,
        parent_bot_id TEXT NOT NULL,
        channel_id TEXT NOT NULL,
        actor_user_id TEXT NOT NULL,
        name TEXT NOT NULL,
        role TEXT NOT NULL,
        objective TEXT NOT NULL,
        status TEXT NOT NULL,
        workspace_path TEXT NOT NULL,
        isolation_mode TEXT NOT NULL,
        allowed_capabilities_json TEXT NOT NULL DEFAULT '[]',
        blocked_capabilities_json TEXT NOT NULL DEFAULT '[]',
        grant_ids_json TEXT NOT NULL DEFAULT '[]',
        grants_revoked INTEGER NOT NULL DEFAULT 0,
        guardrail_triggered INTEGER NOT NULL DEFAULT 0,
        revision_count INTEGER NOT NULL DEFAULT 0,
        review_verdict TEXT,
        output_summary TEXT,
        logs_json TEXT NOT NULL DEFAULT '[]',
        started_at TEXT NOT NULL,
        completed_at TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_ws_subagents_org_channel ON ws_subagent_runs (org_id, channel_id, started_at DESC);
      CREATE INDEX IF NOT EXISTS idx_ws_subagents_task ON ws_subagent_runs (org_id, task_id, started_at ASC);

      CREATE TABLE IF NOT EXISTS ws_human_decisions (
        id TEXT PRIMARY KEY,
        org_id TEXT NOT NULL,
        channel_id TEXT NOT NULL,
        task_id TEXT,
        run_id TEXT,
        bot_id TEXT NOT NULL,
        actor_user_id TEXT NOT NULL,
        title TEXT NOT NULL,
        question TEXT NOT NULL,
        reason TEXT,
        options_json TEXT NOT NULL DEFAULT '[]',
        allow_freeform INTEGER NOT NULL DEFAULT 1,
        status TEXT NOT NULL DEFAULT 'pending',
        selected_option_id TEXT,
        freeform_text TEXT,
        resolved_by_user_id TEXT,
        resolved_at TEXT,
        created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_ws_decisions_org_status ON ws_human_decisions (org_id, status, created_at DESC);
      CREATE INDEX IF NOT EXISTS idx_ws_decisions_channel ON ws_human_decisions (org_id, channel_id);

      CREATE TABLE IF NOT EXISTS ws_user_watchtower_prefs (
        org_id TEXT NOT NULL,
        user_id TEXT NOT NULL,
        global_visibility TEXT NOT NULL DEFAULT 'none',
        updated_at TEXT NOT NULL,
        PRIMARY KEY (org_id, user_id)
      );
        `);
        this.ensureColumn('ws_bots', 'default_watchtower_visibility', 'TEXT');
        this.ensureColumn('ws_bots', 'subagent_limits_json', 'TEXT');
        this.ensureColumn('ws_channels', 'task_id', 'TEXT');
        this.ensureColumn('ws_channels', 'parent_bot_id', 'TEXT');
        this.ensureColumn('ws_channels', 'watchtower_visibility', 'TEXT');
        this.ensureColumn('ws_channels', 'archived', 'INTEGER NOT NULL DEFAULT 0');
      });

      recordMigration(6, '006_wave6_artifacts_and_computer_takeover', () => {
        this.db.exec(`
      CREATE TABLE IF NOT EXISTS ws_artifacts (
        id TEXT PRIMARY KEY,
        org_id TEXT NOT NULL,
        channel_id TEXT NOT NULL,
        task_id TEXT,
        bot_id TEXT NOT NULL,
        created_by_user_id TEXT NOT NULL,
        title TEXT NOT NULL,
        kind TEXT NOT NULL,
        mime_type TEXT NOT NULL,
        summary TEXT,
        current_version INTEGER NOT NULL DEFAULT 1,
        content TEXT NOT NULL,
        guardrail_triggered INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_ws_artifacts_org_updated ON ws_artifacts (org_id, updated_at DESC);
      CREATE INDEX IF NOT EXISTS idx_ws_artifacts_channel ON ws_artifacts (org_id, channel_id);

      CREATE TABLE IF NOT EXISTS ws_artifact_versions (
        id TEXT PRIMARY KEY,
        artifact_id TEXT NOT NULL,
        version INTEGER NOT NULL,
        content TEXT NOT NULL,
        change_note TEXT,
        created_by_id TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_ws_artifact_versions_art ON ws_artifact_versions (artifact_id, version DESC);

      CREATE TABLE IF NOT EXISTS ws_artifact_comments (
        id TEXT PRIMARY KEY,
        artifact_id TEXT NOT NULL,
        org_id TEXT NOT NULL,
        author_user_id TEXT NOT NULL,
        author_name TEXT NOT NULL,
        content TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_ws_artifact_comments_art ON ws_artifact_comments (artifact_id, created_at ASC);

      CREATE TABLE IF NOT EXISTS ws_computer_takeover_requests (
        id TEXT PRIMARY KEY,
        org_id TEXT NOT NULL,
        channel_id TEXT NOT NULL,
        bot_id TEXT NOT NULL,
        scope_key TEXT NOT NULL,
        actor_user_id TEXT NOT NULL,
        reason TEXT NOT NULL,
        url TEXT,
        status TEXT NOT NULL DEFAULT 'pending',
        resolved_by_user_id TEXT,
        resolved_at TEXT,
        created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_ws_takeovers_org_status ON ws_computer_takeover_requests (org_id, status, created_at DESC);
        `);
      });

      recordMigration(7, '007_wave7_agui_skills_routines_browser_vault', () => {
        this.db.exec(`
      CREATE TABLE IF NOT EXISTS ws_skills (
        id TEXT PRIMARY KEY,
        org_id TEXT NOT NULL,
        slug TEXT NOT NULL,
        name TEXT NOT NULL,
        description TEXT NOT NULL,
        scope TEXT NOT NULL DEFAULT 'personal',
        owner_user_id TEXT NOT NULL,
        bot_id TEXT,
        instructions TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'active',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        UNIQUE (org_id, slug)
      );
      CREATE INDEX IF NOT EXISTS idx_ws_skills_org_status ON ws_skills (org_id, status, slug);

      CREATE TABLE IF NOT EXISTS ws_browser_logins (
        id TEXT PRIMARY KEY,
        org_id TEXT NOT NULL,
        owner_user_id TEXT NOT NULL,
        bot_id TEXT,
        label TEXT NOT NULL,
        hostname TEXT NOT NULL,
        username TEXT NOT NULL,
        secret_ref TEXT NOT NULL,
        username_selector TEXT NOT NULL,
        password_selector TEXT NOT NULL,
        submit_selector TEXT,
        created_at TEXT NOT NULL,
        last_used_at TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_ws_browser_logins_org_host ON ws_browser_logins (org_id, hostname);
        `);
        this.ensureColumn('ws_bots', 'runtime_kind', "TEXT NOT NULL DEFAULT 'native'");
        this.ensureColumn('ws_bots', 'remote_agui_json', 'TEXT');
        this.ensureColumn('ws_routines', 'mode', "TEXT NOT NULL DEFAULT 'act'");
        this.ensureColumn('ws_routines', 'until_criteria', 'TEXT');
        this.ensureColumn('ws_routines', 'goal_completed_at', 'TEXT');
        this.ensureColumn('ws_routines', 'only_if_json', 'TEXT');
        this.ensureColumn('ws_routines', 'thread_routing', "TEXT NOT NULL DEFAULT 'same_thread'");
      });

      // Ensure auxiliary tables, approval provenance columns, and composite indexes exist on every boot
      this.db.exec(`
        CREATE TABLE IF NOT EXISTS ws_push_subscriptions (
          id TEXT PRIMARY KEY,
          org_id TEXT NOT NULL,
          user_id TEXT NOT NULL,
          endpoint TEXT NOT NULL UNIQUE,
          p256dh TEXT NOT NULL,
          auth TEXT NOT NULL,
          user_agent TEXT,
          created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS ws_attachments (
          id TEXT PRIMARY KEY,
          org_id TEXT NOT NULL,
          channel_id TEXT NOT NULL,
          uploaded_by_user_id TEXT NOT NULL,
          name TEXT NOT NULL,
          mime_type TEXT NOT NULL,
          size_bytes INTEGER NOT NULL,
          kind TEXT NOT NULL,
          sandbox_path TEXT,
          text_preview TEXT,
          truncated INTEGER NOT NULL DEFAULT 0,
          created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_ws_attachments_org_channel ON ws_attachments (org_id, channel_id, created_at DESC);
        CREATE INDEX IF NOT EXISTS idx_ws_push_subs_org_user ON ws_push_subscriptions (org_id, user_id);
        CREATE INDEX IF NOT EXISTS idx_ws_artifacts_org_kind ON ws_artifacts (org_id, kind, updated_at DESC);
        CREATE INDEX IF NOT EXISTS idx_ws_messages_org_chan_created ON ws_messages (org_id, channel_id, created_at);
        CREATE INDEX IF NOT EXISTS idx_ws_approvals_org_status_created ON ws_pending_approvals (org_id, status, created_at);
        CREATE INDEX IF NOT EXISTS idx_ws_audit_org_seq ON ws_audit_events (org_id, seq);
        CREATE INDEX IF NOT EXISTS idx_ws_bot_shares_org_bot ON ws_bot_shares (org_id, bot_id);
        CREATE INDEX IF NOT EXISTS idx_ws_tasks_org_chan_updated ON ws_tasks (org_id, channel_id, updated_at DESC);
        CREATE INDEX IF NOT EXISTS idx_ws_memories_org_bot_scope ON ws_memories (org_id, bot_id, scope);
      `);
      this.ensureColumn('ws_pending_approvals', 'initiator_kind', "TEXT NOT NULL DEFAULT 'person'");
      this.ensureColumn('ws_pending_approvals', 'credential_kind', "TEXT NOT NULL DEFAULT 'local_session'");
      this.ensureColumn('ws_messages', 'attachments_json', 'TEXT');
      this.ensureColumn('ws_run_checkpoints', 'metadata_json', 'TEXT');

      this.db.exec('PRAGMA user_version = 7');
    });
  }

  getSchemaVersion(): number {
    const row = this.db
      .prepare('SELECT COALESCE(MAX(version), 0) AS version FROM ws_schema_migrations')
      .get() as { version?: number } | undefined;
    return Number(row?.version ?? 0);
  }

  listAppliedMigrations(): Array<{ version: number; name: string; appliedAt: string }> {
    const rows = this.db
      .prepare('SELECT version, name, applied_at FROM ws_schema_migrations ORDER BY version ASC')
      .all() as Array<{ version: number; name: string; applied_at: string }>;
    return rows.map((r) => ({
      version: Number(r.version),
      name: String(r.name),
      appliedAt: String(r.applied_at),
    }));
  }

  private ensureColumn(table: string, column: string, definition: string): void {
    const cols = this.db.prepare(`PRAGMA table_info(${table})`).all() as Array<{ name: string }>;
    if (!cols.some((c) => c.name === column)) {
      this.db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${definition}`);
    }
  }

  checkpointWal(): void {
    try {
      this.db.exec('PRAGMA wal_checkpoint(TRUNCATE)');
    } catch {
      // Ignore checkpoint errors for :memory: databases or read-only handles
    }
  }

  close(): void {
    this.checkpointWal();
    this.stmtCache.clear();
    this.db.close();
  }

  // --- Users & Sessions ---
  upsertUser(user: WorkforceUser): void {
    this.stmt(
      `INSERT INTO ws_users (id, org_id, email, display_name, roles_json, groups_json, active, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(id) DO UPDATE SET
         email = excluded.email,
         display_name = excluded.display_name,
         roles_json = excluded.roles_json,
         groups_json = excluded.groups_json,
         active = excluded.active`,
    ).run(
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
    this.stmt('UPDATE ws_users SET password_hash = ? WHERE id = ?').run(passwordHash, userId);
  }

  getUserPasswordHash(userId: string): string | undefined {
    const row = this.stmt('SELECT password_hash FROM ws_users WHERE id = ?').get(userId) as
      | { password_hash?: string | null }
      | undefined;
    return row?.password_hash ? String(row.password_hash) : undefined;
  }

  getUser(userId: string, orgId?: string): WorkforceUser | undefined {
    const row = (
      orgId
        ? this.stmt('SELECT * FROM ws_users WHERE id = ? AND org_id = ?').get(userId, orgId)
        : this.stmt('SELECT * FROM ws_users WHERE id = ?').get(userId)
    ) as Record<string, unknown> | undefined;
    return row ? this.mapUser(row) : undefined;
  }

  getUserByEmail(orgId: string, email: string): WorkforceUser | undefined {
    const row = this.stmt('SELECT * FROM ws_users WHERE org_id = ? AND lower(email) = lower(?) LIMIT 1').get(
      orgId,
      email.trim(),
    ) as Record<string, unknown> | undefined;
    return row ? this.mapUser(row) : undefined;
  }

  listUsers(orgId: string): WorkforceUser[] {
    const rows = this.stmt('SELECT * FROM ws_users WHERE org_id = ? ORDER BY created_at ASC').all(orgId) as Record<
      string,
      unknown
    >[];
    return rows.map((r) => this.mapUser(r));
  }

  saveSession(session: { tokenHash: string; orgId: string; userId: string; expiresAt: string; createdAt: string }): void {
    this.stmt(
      `INSERT OR REPLACE INTO ws_sessions (token_hash, org_id, user_id, expires_at, created_at)
       VALUES (?, ?, ?, ?, ?)`,
    ).run(session.tokenHash, session.orgId, session.userId, session.expiresAt, session.createdAt);
  }

  getSessionByTokenHash(
    tokenHash: string,
  ): { tokenHash: string; orgId: string; userId: string; expiresAt: string; createdAt: string } | undefined {
    const r = this.stmt('SELECT * FROM ws_sessions WHERE token_hash = ?').get(tokenHash) as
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
    this.stmt('DELETE FROM ws_sessions WHERE token_hash = ?').run(tokenHash);
  }

  deleteSessionsForUser(userId: string): void {
    this.stmt('DELETE FROM ws_sessions WHERE user_id = ?').run(userId);
  }

  deleteSessionsForUserExcept(userId: string, keepTokenHash: string): void {
    this.stmt('DELETE FROM ws_sessions WHERE user_id = ? AND token_hash != ?').run(userId, keepTokenHash);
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
    const rows = this.stmt('SELECT * FROM ws_groups WHERE org_id = ? ORDER BY name ASC').all(orgId) as Record<
      string,
      unknown
    >[];
    return rows.map((r) => this.mapGroup(r));
  }

  deleteGroup(orgId: string, groupId: string): boolean {
    const info = this.stmt('DELETE FROM ws_groups WHERE org_id = ? AND (id = ? OR slug = ?)').run(orgId, groupId, groupId);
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
    this.stmt(
      `INSERT OR REPLACE INTO ws_bots
       (id, org_id, name, slug, kind, owner_user_id, role_prompt, model_endpoint_id, egress_policy, egress_allowlist_json,
        allowed_capabilities_json, daily_budget_usd, daily_budget_tokens, frozen, default_watchtower_visibility, subagent_limits_json, runtime_kind, remote_agui_json, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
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
        bot.defaultWatchtowerVisibility ?? null,
        bot.subagentLimits ? JSON.stringify(bot.subagentLimits) : null,
        bot.runtimeKind ?? 'native',
        bot.remoteAguiConfig ? JSON.stringify(bot.remoteAguiConfig) : null,
        bot.createdAt,
      );
  }

  getBot(botId: string, orgId?: string): BotProfile | undefined {
    const row = (
      orgId
        ? this.stmt('SELECT * FROM ws_bots WHERE id = ? AND org_id = ?').get(botId, orgId)
        : this.stmt('SELECT * FROM ws_bots WHERE id = ?').get(botId)
    ) as Record<string, unknown> | undefined;
    return row ? this.mapBot(row) : undefined;
  }

  listBots(orgId: string): BotProfile[] {
    const rows = this.stmt('SELECT * FROM ws_bots WHERE org_id = ? ORDER BY created_at ASC').all(orgId) as Record<
      string,
      unknown
    >[];
    return rows.map((r) => this.mapBot(r));
  }

  setBotFrozen(botId: string, frozen: boolean): void {
    this.stmt('UPDATE ws_bots SET frozen = ? WHERE id = ?').run(frozen ? 1 : 0, botId);
  }

  deleteBot(orgId: string, botId: string): boolean {
    return this.transaction(() => {
      this.stmt('DELETE FROM ws_bot_shares WHERE org_id = ? AND bot_id = ?').run(orgId, botId);
      this.stmt('DELETE FROM ws_pending_approvals WHERE org_id = ? AND bot_id = ? AND status = ?').run(orgId, botId, 'pending');
      this.stmt('DELETE FROM ws_routines WHERE org_id = ? AND bot_id = ?').run(orgId, botId);
      const info = this.stmt('DELETE FROM ws_bots WHERE org_id = ? AND id = ?').run(orgId, botId);
      return Number(info.changes) > 0;
    });
  }

  private mapBot(r: Record<string, unknown>): BotProfile {
    let subagentLimits: SubagentLimitsConfig | undefined;
    if (r.subagent_limits_json) {
      try {
        subagentLimits = JSON.parse(String(r.subagent_limits_json)) as SubagentLimitsConfig;
      } catch {
        // ignore malformed json
      }
    }
    const rawVis = r.default_watchtower_visibility ? String(r.default_watchtower_visibility) : undefined;
    const defaultWatchtowerVisibility: WatchtowerVisibility | undefined =
      rawVis === 'none' || rawVis === 'metadata' || rawVis === 'read' || rawVis === 'read_reply' ? rawVis : undefined;
    const rawRuntime = r.runtime_kind ? String(r.runtime_kind) : 'native';
    const runtimeKind: BotProfile['runtimeKind'] = rawRuntime === 'remote_agui' ? 'remote_agui' : 'native';
    let remoteAguiConfig: RemoteAguiConfig | undefined;
    if (r.remote_agui_json) {
      try {
        remoteAguiConfig = JSON.parse(String(r.remote_agui_json)) as RemoteAguiConfig;
      } catch {
        // ignore malformed json
      }
    }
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
      defaultWatchtowerVisibility,
      subagentLimits,
      runtimeKind,
      remoteAguiConfig,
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
    const info = this.stmt('DELETE FROM ws_bot_shares WHERE org_id = ? AND id = ?').run(orgId, shareId);
    return Number(info.changes) > 0;
  }

  listBotShares(orgId: string, botId?: string): BotShare[] {
    const rows = botId
      ? (this.stmt('SELECT * FROM ws_bot_shares WHERE org_id = ? AND bot_id = ?').all(orgId, botId) as Record<
          string,
          unknown
        >[])
      : (this.stmt('SELECT * FROM ws_bot_shares WHERE org_id = ?').all(orgId) as Record<string, unknown>[]);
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
    const shares = preloadedShares ?? this.listBotShares(bot.orgId, bot.id);
    if (this.botAccessEvaluator) {
      return this.botAccessEvaluator({ user, bot, shares });
    }
    if (bot.ownerUserId === user.id) return { allowed: true, reason: 'OWNER' };
    if (user.roles.includes('owner') || user.roles.includes('admin')) {
      return { allowed: true, reason: 'ORG_ADMIN' };
    }
    if (user.roles.includes('security_admin')) {
      return { allowed: true, reason: 'SECURITY_ADMIN' };
    }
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
    this.stmt(
      `INSERT OR REPLACE INTO ws_channels
       (id, org_id, name, description, kind, created_by_user_id, member_user_ids_json, bot_ids_json, permissions_json, task_id, parent_bot_id, watchtower_visibility, archived, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
        channel.id,
        channel.orgId,
        channel.name,
        channel.description ?? null,
        channel.kind,
        channel.createdByUserId,
        JSON.stringify(channel.memberUserIds),
        JSON.stringify(channel.botIds),
        JSON.stringify(channel.permissions ?? {}),
        channel.taskId ?? null,
        channel.parentBotId ?? null,
        channel.watchtowerVisibility ?? null,
        channel.archived ? 1 : 0,
        channel.createdAt,
      );
  }

  deleteChannel(orgId: string, channelId: string): boolean {
    return this.transaction(() => {
      this.stmt('DELETE FROM ws_messages WHERE org_id = ? AND channel_id = ?').run(orgId, channelId);
      this.stmt('DELETE FROM ws_channel_guardrails WHERE org_id = ? AND channel_id = ?').run(orgId, channelId);
      this.stmt('DELETE FROM ws_pending_approvals WHERE org_id = ? AND channel_id = ? AND status = ?').run(orgId, channelId, 'pending');
      this.stmt('DELETE FROM ws_routines WHERE org_id = ? AND channel_id = ?').run(orgId, channelId);
      const info = this.stmt('DELETE FROM ws_channels WHERE org_id = ? AND id = ?').run(orgId, channelId);
      return Number(info.changes) > 0;
    });
  }

  getChannel(channelId: string, orgId?: string): Channel | undefined {
    const row = (
      orgId
        ? this.stmt('SELECT * FROM ws_channels WHERE id = ? AND org_id = ?').get(channelId, orgId)
        : this.stmt('SELECT * FROM ws_channels WHERE id = ?').get(channelId)
    ) as Record<string, unknown> | undefined;
    return row ? this.mapChannel(row) : undefined;
  }

  listAllChannels(orgId: string): Channel[] {
    const rows = this.stmt('SELECT * FROM ws_channels WHERE org_id = ? ORDER BY created_at ASC').all(orgId) as Record<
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
    const rawVis = r.watchtower_visibility ? String(r.watchtower_visibility) : undefined;
    const watchtowerVisibility: WatchtowerVisibility | undefined =
      rawVis === 'none' || rawVis === 'metadata' || rawVis === 'read' || rawVis === 'read_reply' ? rawVis : undefined;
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
      taskId: r.task_id ? String(r.task_id) : undefined,
      parentBotId: r.parent_bot_id ? String(r.parent_bot_id) : undefined,
      watchtowerVisibility,
      archived: Number(r.archived ?? 0) === 1,
      createdAt: String(r.created_at),
    };
  }

  private parseAttachmentsJson(raw: unknown): MessageAttachment[] | undefined {
    if (typeof raw !== 'string' || !raw.trim()) return undefined;
    try {
      const parsed = JSON.parse(raw) as unknown;
      return Array.isArray(parsed) && parsed.length > 0 ? (parsed as MessageAttachment[]) : undefined;
    } catch {
      return undefined;
    }
  }

  private mapAttachment(r: Record<string, unknown>): MessageAttachment {
    return {
      id: String(r.id),
      orgId: String(r.org_id),
      channelId: String(r.channel_id),
      uploadedByUserId: String(r.uploaded_by_user_id),
      name: String(r.name),
      mimeType: String(r.mime_type),
      sizeBytes: Number(r.size_bytes ?? 0),
      kind: String(r.kind) as MessageAttachment['kind'],
      sandboxPath: r.sandbox_path ? String(r.sandbox_path) : undefined,
      textPreview: typeof r.text_preview === 'string' ? r.text_preview : undefined,
      truncated: Number(r.truncated ?? 0) === 1 ? true : undefined,
      createdAt: String(r.created_at),
    };
  }

  saveAttachment(att: MessageAttachment): void {
    this.stmt(
      `INSERT OR REPLACE INTO ws_attachments
       (id, org_id, channel_id, uploaded_by_user_id, name, mime_type, size_bytes, kind, sandbox_path, text_preview, truncated, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      att.id,
      att.orgId,
      att.channelId,
      att.uploadedByUserId,
      att.name,
      att.mimeType,
      att.sizeBytes,
      att.kind,
      att.sandboxPath ?? null,
      att.textPreview ?? null,
      att.truncated ? 1 : 0,
      att.createdAt,
    );
  }

  getAttachment(id: string, orgId: string): MessageAttachment | undefined {
    const row = this.stmt('SELECT * FROM ws_attachments WHERE id = ? AND org_id = ?').get(id, orgId) as
      | Record<string, unknown>
      | undefined;
    return row ? this.mapAttachment(row) : undefined;
  }

  listAttachmentsByIds(ids: readonly string[], orgId: string, channelId: string): MessageAttachment[] {
    if (ids.length === 0) return [];
    const seen = new Set<string>();
    const unique: string[] = [];
    for (const id of ids) {
      if (typeof id === 'string' && id.trim() && !seen.has(id.trim())) {
        seen.add(id.trim());
        unique.push(id.trim());
      }
    }
    const out: MessageAttachment[] = [];
    for (const id of unique) {
      const row = this.stmt('SELECT * FROM ws_attachments WHERE id = ? AND org_id = ? AND channel_id = ?').get(
        id,
        orgId,
        channelId,
      ) as Record<string, unknown> | undefined;
      if (row) out.push(this.mapAttachment(row));
    }
    return out;
  }

  listAttachmentsByOrg(orgId: string): MessageAttachment[] {
    const rows = this.stmt('SELECT * FROM ws_attachments WHERE org_id = ? ORDER BY created_at ASC').all(orgId) as Record<
      string,
      unknown
    >[];
    return rows.map((r) => this.mapAttachment(r));
  }

  appendMessage(msg: ChannelMessage): void {
    this.stmt(
      `INSERT INTO ws_messages (id, org_id, channel_id, author_id, author_type, author_name, content, attachments_json, run_id, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      msg.id,
      msg.orgId,
      msg.channelId,
      msg.authorId,
      msg.authorType,
      msg.authorName,
      msg.content,
      msg.attachments && msg.attachments.length > 0 ? JSON.stringify(msg.attachments) : null,
      msg.runId ?? null,
      msg.createdAt,
    );
  }

  listMessages(channelId: string, limit = 100, beforeCreatedAt?: string): ChannelMessage[] {
    const safeLimit = Math.max(1, Math.min(500, Math.floor(limit)));
    const rows = (
      beforeCreatedAt
        ? this.stmt(
            'SELECT * FROM ws_messages WHERE channel_id = ? AND created_at < ? ORDER BY created_at DESC, rowid DESC LIMIT ?',
          ).all(channelId, beforeCreatedAt, safeLimit)
        : this.stmt('SELECT * FROM ws_messages WHERE channel_id = ? ORDER BY created_at DESC, rowid DESC LIMIT ?').all(
            channelId,
            safeLimit,
          )
    ) as Record<string, unknown>[];
    rows.reverse();
    return rows.map((r) => {
      const attachments = this.parseAttachmentsJson(r.attachments_json);
      return {
        id: String(r.id),
        orgId: String(r.org_id),
        channelId: String(r.channel_id),
        authorId: String(r.author_id),
        authorType: String(r.author_type) as ChannelMessage['authorType'],
        authorName: String(r.author_name),
        content: String(r.content),
        ...(attachments ? { attachments } : {}),
        runId: r.run_id ? String(r.run_id) : undefined,
        createdAt: String(r.created_at),
      };
    });
  }

  // --- Pending Approvals ---
  savePendingApproval(ap: PendingApproval): void {
    this.stmt(
      `INSERT OR REPLACE INTO ws_pending_approvals
       (request_id, org_id, channel_id, run_id, bot_id, actor_user_id, initiator_kind, credential_kind, approver_group, capability,
        input_json, input_hash, action_token, reason, guardrail_triggered, status, resolved_by_user_id, resolved_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      ap.requestId,
      ap.orgId,
      ap.channelId,
      ap.runId,
      ap.botId,
      ap.actorUserId,
      ap.initiatorKind ?? 'person',
      ap.credentialKind ?? 'local_session',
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
        ? this.stmt('SELECT * FROM ws_pending_approvals WHERE request_id = ? AND org_id = ?').get(requestId, orgId)
        : this.stmt('SELECT * FROM ws_pending_approvals WHERE request_id = ?').get(requestId)
    ) as Record<string, unknown> | undefined;
    return r ? this.mapApproval(r) : undefined;
  }

  listPendingApprovals(orgId: string, status?: PendingApproval['status']): PendingApproval[] {
    const rows = status
      ? (this.stmt('SELECT * FROM ws_pending_approvals WHERE org_id = ? AND status = ? ORDER BY created_at DESC').all(
          orgId,
          status,
        ) as Record<string, unknown>[])
      : (this.stmt('SELECT * FROM ws_pending_approvals WHERE org_id = ? ORDER BY created_at DESC').all(orgId) as Record<
          string,
          unknown
        >[]);
    return rows.map((r) => this.mapApproval(r));
  }

  listActivePendingApprovals(orgId: string): PendingApproval[] {
    return this.listPendingApprovals(orgId, 'pending');
  }

  private mapApproval(r: Record<string, unknown>): PendingApproval {
    return {
      requestId: String(r.request_id),
      orgId: String(r.org_id),
      channelId: String(r.channel_id),
      runId: String(r.run_id),
      botId: String(r.bot_id),
      actorUserId: String(r.actor_user_id),
      initiatorKind: (r.initiator_kind ? String(r.initiator_kind) : 'person') as InitiatorKind,
      credentialKind: (r.credential_kind ? String(r.credential_kind) : 'local_session') as CredentialKind,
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
    this.stmt(
      `INSERT OR REPLACE INTO ws_memories
       (id, org_id, scope, owner_user_id, channel_id, bot_id, content, provenance_run_id, provenance_source, status, expires_at, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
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
        ? this.stmt('SELECT * FROM ws_memories WHERE id = ? AND org_id = ?').get(id, orgId)
        : this.stmt('SELECT * FROM ws_memories WHERE id = ?').get(id)
    ) as Record<string, unknown> | undefined;
    return r ? this.mapMemory(r) : undefined;
  }

  listMemories(orgId: string, filter?: { scope?: MemoryScope; status?: MemoryStatus; botId?: string }): MemoryItem[] {
    const clauses = ['org_id = ?'];
    const params: string[] = [orgId];
    if (filter?.scope) {
      clauses.push('scope = ?');
      params.push(filter.scope);
    }
    if (filter?.status) {
      clauses.push('status = ?');
      params.push(filter.status);
    }
    if (filter?.botId) {
      clauses.push('bot_id = ?');
      params.push(filter.botId);
    }
    const sql = `SELECT * FROM ws_memories WHERE ${clauses.join(' AND ')} ORDER BY created_at DESC`;
    const rows = this.stmt(sql).all(...params) as Record<string, unknown>[];
    return rows.map((r) => this.mapMemory(r));
  }

  deleteMemory(orgId: string, id: string): boolean {
    const res = this.stmt('DELETE FROM ws_memories WHERE org_id = ? AND id = ?').run(orgId, id);
    return Number(res.changes ?? 0) > 0;
  }

  /**
   * Enforces multiplayer memory partitioning + review status + TTL expiration + optional relevance ranking:
   * - Only `approved` memories that have not expired are recalled.
   * - In multiplayer group channels (`kind !== 'direct'`), `personal` memories are NEVER recalled.
   * - In direct 1:1 channels, only the active user's own `personal` memories (plus `org`) are recalled.
   * - When `queryText` is provided, ranks matching memories by lexical BM25-like overlap + recency.
   */
  recallMemoriesForChannel(
    channel: Channel,
    actorUserId: string,
    botId: string,
    now = new Date(),
    queryText?: string,
  ): MemoryItem[] {
    const nowMs = now.getTime();
    const eligible = this.listMemories(channel.orgId, { status: 'approved', botId }).filter((m) => {
      if (m.expiresAt && new Date(m.expiresAt).getTime() <= nowMs) return false;
      if (m.scope === 'org') return true;
      if (m.scope === 'channel') return m.channelId === channel.id;
      if (m.scope === 'personal') {
        return channel.kind === 'direct' && m.ownerUserId === actorUserId;
      }
      return false;
    });
    if (!queryText || !queryText.trim()) return eligible;
    const terms = Array.from(
      new Set(
        queryText
          .toLowerCase()
          .split(/[^a-z0-9]+/)
          .filter((t) => t.length >= 3),
      ),
    );
    if (terms.length === 0) return eligible;
    return [...eligible].sort((a, b) => {
      const la = a.content.toLowerCase();
      const lb = b.content.toLowerCase();
      let sa = 0;
      let sb = 0;
      for (const term of terms) {
        if (la.includes(term)) sa += 1;
        if (lb.includes(term)) sb += 1;
      }
      if (sb !== sa) return sb - sa;
      return b.createdAt.localeCompare(a.createdAt);
    });
  }

  // --- Persisted Run Checkpoints (for Multi-Turn Approval Resumption) ---
  saveRunCheckpoint(cp: {
    requestId: string;
    runId: string;
    orgId: string;
    channelId: string;
    botId: string;
    actorUserId: string;
    toolCallId: string;
    messages: unknown[];
    provenance?: string[];
    initiatorKind: string;
    credentialKind: string;
    readOnlyMode?: boolean;
    budgetPolicy?: { maxDailyUsd?: number; maxDailyTokens?: number };
    attenuatedCapabilities?: string[];
    createdAt?: string;
  }): void {
    const metadata =
      cp.readOnlyMode !== undefined || cp.budgetPolicy !== undefined || cp.attenuatedCapabilities !== undefined
        ? JSON.stringify({
            ...(cp.readOnlyMode !== undefined ? { readOnlyMode: Boolean(cp.readOnlyMode) } : {}),
            ...(cp.budgetPolicy !== undefined ? { budgetPolicy: cp.budgetPolicy } : {}),
            ...(cp.attenuatedCapabilities !== undefined ? { attenuatedCapabilities: cp.attenuatedCapabilities } : {}),
          })
        : null;
    this.stmt(
      `INSERT OR REPLACE INTO ws_run_checkpoints
       (request_id, run_id, org_id, channel_id, bot_id, actor_user_id, tool_call_id, messages_json, provenance_json, initiator_kind, credential_kind, metadata_json, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      cp.requestId,
      cp.runId,
      cp.orgId,
      cp.channelId,
      cp.botId,
      cp.actorUserId,
      cp.toolCallId,
      JSON.stringify(cp.messages),
      JSON.stringify(cp.provenance ?? []),
      cp.initiatorKind,
      cp.credentialKind,
      metadata,
      cp.createdAt ?? new Date().toISOString(),
    );
  }

  getRunCheckpointByRequestId(
    requestId: string,
    orgId: string,
  ):
    | {
        requestId: string;
        runId: string;
        orgId: string;
        channelId: string;
        botId: string;
        actorUserId: string;
        toolCallId: string;
        messages: unknown[];
        provenance: string[];
        initiatorKind: string;
        credentialKind: string;
        readOnlyMode?: boolean;
        budgetPolicy?: { maxDailyUsd?: number; maxDailyTokens?: number };
        attenuatedCapabilities?: string[];
        createdAt: string;
      }
    | undefined {
    const r = this.stmt('SELECT * FROM ws_run_checkpoints WHERE request_id = ? AND org_id = ?').get(
      requestId,
      orgId,
    ) as Record<string, unknown> | undefined;
    if (!r) return undefined;
    let meta: {
      readOnlyMode?: boolean;
      budgetPolicy?: { maxDailyUsd?: number; maxDailyTokens?: number };
      attenuatedCapabilities?: string[];
    } = {};
    if (typeof r.metadata_json === 'string' && r.metadata_json.trim()) {
      try {
        meta = JSON.parse(r.metadata_json) as typeof meta;
      } catch {
        meta = {};
      }
    }
    return {
      requestId: String(r.request_id),
      runId: String(r.run_id),
      orgId: String(r.org_id),
      channelId: String(r.channel_id),
      botId: String(r.bot_id),
      actorUserId: String(r.actor_user_id),
      toolCallId: String(r.tool_call_id),
      messages: JSON.parse(String(r.messages_json ?? '[]')) as unknown[],
      provenance: JSON.parse(String(r.provenance_json ?? '[]')) as string[],
      initiatorKind: String(r.initiator_kind ?? 'person'),
      credentialKind: String(r.credential_kind ?? 'local_session'),
      ...(meta.readOnlyMode !== undefined ? { readOnlyMode: Boolean(meta.readOnlyMode) } : {}),
      ...(meta.budgetPolicy ? { budgetPolicy: meta.budgetPolicy } : {}),
      ...(Array.isArray(meta.attenuatedCapabilities) ? { attenuatedCapabilities: meta.attenuatedCapabilities } : {}),
      createdAt: String(r.created_at),
    };
  }

  updateRunCheckpointMessagesForRun(orgId: string, runId: string, messages: unknown[]): void {
    this.stmt(
      'UPDATE ws_run_checkpoints SET messages_json = ? WHERE org_id = ? AND run_id = ?',
    ).run(JSON.stringify(messages), orgId, runId);
  }

  deleteRunCheckpoint(requestId: string, orgId: string): void {
    this.stmt('DELETE FROM ws_run_checkpoints WHERE request_id = ? AND org_id = ?').run(requestId, orgId);
  }

  countPendingApprovalsForRun(orgId: string, runId: string): number {
    const r = this.stmt(
      "SELECT COUNT(*) AS cnt FROM ws_pending_approvals WHERE org_id = ? AND run_id = ? AND status = 'pending'",
    ).get(orgId, runId) as { cnt?: number } | undefined;
    return Number(r?.cnt ?? 0);
  }

  // --- Persisted AG-UI Run Events (Replayable Audit Stream) ---
  appendRunEvent(event: {
    orgId: string;
    channelId: string;
    runId: string;
    eventType: string;
    payload: unknown;
    createdAt?: string;
  }): number {
    const info = this.stmt(
      `INSERT INTO ws_run_events (org_id, channel_id, run_id, event_type, payload_json, created_at)
       VALUES (?, ?, ?, ?, ?, ?)`,
    ).run(
      event.orgId,
      event.channelId,
      event.runId,
      event.eventType,
      JSON.stringify(event.payload ?? {}),
      event.createdAt ?? new Date().toISOString(),
    );
    return Number(info.lastInsertRowid ?? 0);
  }

  listRunEvents(
    orgId: string,
    filter: { channelId?: string; runId?: string; afterSeq?: number; limit?: number },
  ): Array<{ seq: number; orgId: string; channelId: string; runId: string; eventType: string; payload: unknown; createdAt: string }> {
    const clauses = ['org_id = ?'];
    const params: Array<string | number> = [orgId];
    if (filter.channelId) {
      clauses.push('channel_id = ?');
      params.push(filter.channelId);
    }
    if (filter.runId) {
      clauses.push('run_id = ?');
      params.push(filter.runId);
    }
    if (typeof filter.afterSeq === 'number' && Number.isFinite(filter.afterSeq)) {
      clauses.push('seq > ?');
      params.push(filter.afterSeq);
    }
    const limit = Math.min(Math.max(1, filter.limit ?? 200), 1000);
    const rows = this.stmt(
      `SELECT * FROM ws_run_events WHERE ${clauses.join(' AND ')} ORDER BY seq ASC LIMIT ?`,
    ).all(...params, limit) as Record<string, unknown>[];
    return rows.map((r) => ({
      seq: Number(r.seq),
      orgId: String(r.org_id),
      channelId: String(r.channel_id),
      runId: String(r.run_id),
      eventType: String(r.event_type),
      payload: JSON.parse(String(r.payload_json ?? '{}')),
      createdAt: String(r.created_at),
    }));
  }

  // --- Persisted SIEM Push Dead Letter Queue ---
  enqueueSiemDlq(entry: {
    id: string;
    orgId: string;
    payload: unknown;
    attempts: number;
    lastError?: string;
    nextRetryAt: string;
    createdAt?: string;
  }): void {
    this.stmt(
      `INSERT OR REPLACE INTO ws_siem_dlq (id, org_id, payload_json, attempts, last_error, next_retry_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      entry.id,
      entry.orgId,
      JSON.stringify(entry.payload),
      entry.attempts,
      entry.lastError ?? null,
      entry.nextRetryAt,
      entry.createdAt ?? new Date().toISOString(),
    );
  }

  listSiemDlq(
    orgId: string,
    dueBeforeIso?: string,
    limit = 100,
  ): Array<{ id: string; orgId: string; payload: unknown; attempts: number; lastError?: string; nextRetryAt: string; createdAt: string }> {
    const rows = (
      dueBeforeIso
        ? this.stmt(
            'SELECT * FROM ws_siem_dlq WHERE org_id = ? AND next_retry_at <= ? ORDER BY next_retry_at ASC LIMIT ?',
          ).all(orgId, dueBeforeIso, limit)
        : this.stmt('SELECT * FROM ws_siem_dlq WHERE org_id = ? ORDER BY created_at ASC LIMIT ?').all(orgId, limit)
    ) as Record<string, unknown>[];
    return rows.map((r) => ({
      id: String(r.id),
      orgId: String(r.org_id),
      payload: JSON.parse(String(r.payload_json ?? '{}')),
      attempts: Number(r.attempts ?? 0),
      lastError: r.last_error ? String(r.last_error) : undefined,
      nextRetryAt: String(r.next_retry_at),
      createdAt: String(r.created_at),
    }));
  }

  countSiemDlq(orgId: string): number {
    const row = this.stmt('SELECT COUNT(*) AS cnt FROM ws_siem_dlq WHERE org_id = ?').get(orgId) as { cnt?: number } | undefined;
    return Number(row?.cnt ?? 0);
  }

  deleteSiemDlq(orgId: string, id: string): void {
    this.stmt('DELETE FROM ws_siem_dlq WHERE org_id = ? AND id = ?').run(orgId, id);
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
    this.stmt(
      `INSERT OR REPLACE INTO ws_channel_guardrails (channel_id, org_id, armed, trigger_uri, armed_at)
       VALUES (?, ?, ?, ?, ?)`,
    ).run(state.channelId, state.orgId, state.armed ? 1 : 0, state.triggerUri ?? null, state.armedAt);
  }

  getChannelGuardrail(channelId: string, orgId?: string): ChannelGuardrailState | undefined {
    const r = (
      orgId
        ? this.stmt('SELECT * FROM ws_channel_guardrails WHERE channel_id = ? AND org_id = ?').get(channelId, orgId)
        : this.stmt('SELECT * FROM ws_channel_guardrails WHERE channel_id = ?').get(channelId)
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
    const rows = this.stmt('SELECT * FROM ws_channel_guardrails WHERE org_id = ?').all(orgId) as Record<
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
    this.stmt(
      `INSERT OR REPLACE INTO ws_checkpoints
       (id, org_id, bot_id, scope_key, rel_path, existed_before, previous_content, trashed_path, reverted_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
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
        ? this.stmt('SELECT * FROM ws_checkpoints WHERE id = ? AND org_id = ?').get(id, orgId)
        : this.stmt('SELECT * FROM ws_checkpoints WHERE id = ?').get(id)
    ) as Record<string, unknown> | undefined;
    return r ? this.mapCheckpoint(r) : undefined;
  }

  listCheckpoints(orgId: string, limit = 50): PersistedCheckpoint[] {
    const rows = this.stmt('SELECT * FROM ws_checkpoints WHERE org_id = ? ORDER BY created_at DESC LIMIT ?').all(
      orgId,
      limit,
    ) as Record<string, unknown>[];
    return rows.map((r) => this.mapCheckpoint(r));
  }

  /**
   * Lightweight checkpoint metadata listing omitting potentially large `previous_content` blobs
   * for `/state` snapshots.
   */
  listCheckpointsSummary(orgId: string, limit = 40): PersistedCheckpoint[] {
    const rows = this.stmt(
      `SELECT id, org_id, bot_id, scope_key, rel_path, existed_before, trashed_path, reverted_at, created_at
       FROM ws_checkpoints WHERE org_id = ? ORDER BY created_at DESC LIMIT ?`,
    ).all(orgId, limit) as Record<string, unknown>[];
    return rows.map((r) => this.mapCheckpoint(r));
  }

  markCheckpointReverted(id: string, revertedAt: string): void {
    this.stmt('UPDATE ws_checkpoints SET reverted_at = ? WHERE id = ?').run(revertedAt, id);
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
    const created = this.transaction(() => {
      const last = this.stmt('SELECT event_hash FROM ws_audit_events WHERE org_id = ? ORDER BY seq DESC LIMIT 1').get(
        ev.orgId,
      ) as { event_hash?: string } | undefined;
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

      const info = this.stmt(
        `INSERT INTO ws_audit_events
         (id, org_id, channel_id, bot_id, actor_id, initiator_kind, credential_kind, guardrail_triggered,
          capability, decision, receipt_id, checkpoint_id, summary, prev_hash, event_hash, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      ).run(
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

      const seq = Number(info.lastInsertRowid);
      const cached = this.auditChainCache.get(ev.orgId);
      if (cached && cached.valid && cached.headHash === prevHash) {
        this.auditChainCache.set(ev.orgId, {
          valid: true,
          checked: cached.checked + 1,
          lastSeq: seq,
          headHash: eventHash,
          verifiedAtMs: cached.verifiedAtMs,
        });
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
      } satisfies AuditEvent;
    });
    try {
      this.onAuditEvent?.(created);
    } catch {
      // Non-blocking SIEM forwarder hook must never break audit ledger commit
    }
    return created;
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
    const rows = this.stmt('SELECT * FROM ws_audit_events WHERE org_id = ? ORDER BY seq DESC LIMIT ?').all(
      orgId,
      limit,
    ) as Record<string, unknown>[];
    return rows.map((r) => this.mapAuditRow(r));
  }

  private buildAuditFilterSql(
    orgId: string,
    filters: {
      actorId?: string;
      botId?: string;
      channelId?: string;
      capability?: string;
      decision?: string;
      initiatorKind?: string;
      guardrailOnly?: boolean;
      q?: string;
      from?: string;
      to?: string;
      beforeSeq?: number;
      afterSeq?: number;
    },
  ): { where: string; params: Array<string | number> } {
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
    if (filters.capability) {
      clauses.push('capability = ?');
      params.push(filters.capability);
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
    if (filters.from && filters.from.trim()) {
      clauses.push('created_at >= ?');
      params.push(filters.from.trim());
    }
    if (filters.to && filters.to.trim()) {
      clauses.push('created_at <= ?');
      params.push(filters.to.trim());
    }
    if (filters.q && filters.q.trim()) {
      clauses.push('(summary LIKE ? OR capability LIKE ? OR actor_id LIKE ? OR receipt_id LIKE ?)');
      const pat = `%${filters.q.trim()}%`;
      params.push(pat, pat, pat, pat);
    }
    if (filters.beforeSeq && Number.isFinite(filters.beforeSeq)) {
      clauses.push('seq < ?');
      params.push(filters.beforeSeq);
    }
    if (filters.afterSeq && Number.isFinite(filters.afterSeq)) {
      clauses.push('seq > ?');
      params.push(filters.afterSeq);
    }
    return { where: clauses.join(' AND '), params };
  }

  queryAuditEvents(
    orgId: string,
    filters: {
      actorId?: string;
      botId?: string;
      channelId?: string;
      capability?: string;
      decision?: string;
      initiatorKind?: string;
      guardrailOnly?: boolean;
      q?: string;
      from?: string;
      to?: string;
      beforeSeq?: number;
      afterSeq?: number;
      order?: 'asc' | 'desc';
      limit?: number;
    } = {},
  ): { events: AuditEvent[]; hasMore: boolean; nextBeforeSeq?: number } {
    const { where, params } = this.buildAuditFilterSql(orgId, filters);
    const limit = Math.max(1, Math.min(500, Math.floor(filters.limit ?? 50)));
    const orderDir = filters.order === 'asc' ? 'ASC' : 'DESC';
    params.push(limit + 1);
    const rows = this.db
      .prepare(`SELECT * FROM ws_audit_events WHERE ${where} ORDER BY seq ${orderDir} LIMIT ?`)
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
   * Streams matching audit events in O(1) memory via SQLite cursor iteration with zero truncation.
   * Used by compliance exports (CSV, OCSF, CEF, JSON) so 100k+ row ledgers export completely.
   */
  streamAuditEvents(
    orgId: string,
    filters: {
      actorId?: string;
      botId?: string;
      channelId?: string;
      capability?: string;
      decision?: string;
      initiatorKind?: string;
      guardrailOnly?: boolean;
      q?: string;
      from?: string;
      to?: string;
      beforeSeq?: number;
      afterSeq?: number;
      order?: 'asc' | 'desc';
      limit?: number;
    },
    onBatch: (batch: AuditEvent[]) => void,
    batchSize = 500,
  ): number {
    const { where, params } = this.buildAuditFilterSql(orgId, filters);
    const orderDir = filters.order === 'desc' ? 'DESC' : 'ASC';
    const limitClause =
      filters.limit && Number.isFinite(filters.limit) && filters.limit > 0 ? ' LIMIT ?' : '';
    if (limitClause) params.push(Math.floor(filters.limit!));
    const statement = this.db.prepare(`SELECT * FROM ws_audit_events WHERE ${where} ORDER BY seq ${orderDir}${limitClause}`);
    let batch: AuditEvent[] = [];
    let total = 0;
    for (const raw of statement.iterate(...params)) {
      batch.push(this.mapAuditRow(raw as Record<string, unknown>));
      total += 1;
      if (batch.length >= batchSize) {
        onBatch(batch);
        batch = [];
      }
    }
    if (batch.length > 0) {
      onBatch(batch);
    }
    return total;
  }

  async streamAuditEventsAsync(
    orgId: string,
    filters: Parameters<WorkforceStore['streamAuditEvents']>[1],
    onBatch: (batch: AuditEvent[]) => Promise<boolean | void> | boolean | void,
    batchSize = 500,
  ): Promise<number> {
    const { where, params } = this.buildAuditFilterSql(orgId, filters);
    const orderDir = filters.order === 'desc' ? 'DESC' : 'ASC';
    const limitClause =
      filters.limit && Number.isFinite(filters.limit) && filters.limit > 0 ? ' LIMIT ?' : '';
    if (limitClause) params.push(Math.floor(filters.limit!));
    const statement = this.db.prepare(`SELECT * FROM ws_audit_events WHERE ${where} ORDER BY seq ${orderDir}${limitClause}`);
    let batch: AuditEvent[] = [];
    let total = 0;
    for (const raw of statement.iterate(...params)) {
      batch.push(this.mapAuditRow(raw as Record<string, unknown>));
      total += 1;
      if (batch.length >= batchSize) {
        const cont = await onBatch(batch);
        batch = [];
        if (cont === false) return total;
      }
    }
    if (batch.length > 0) {
      await onBatch(batch);
    }
    return total;
  }

  /**
   * Fast O(1) audit chain summary using the cached cryptographic verification state.
   * Re-verifies whenever row count, max sequence, or head event_hash diverges, or cache is older than 60s.
   */
  getAuditChainSummary(orgId: string): { valid: boolean; checked: number } {
    const head = this.stmt(
      `SELECT COUNT(*) as cnt,
              COALESCE(MAX(seq), 0) as max_seq,
              COALESCE((SELECT event_hash FROM ws_audit_events WHERE org_id = ? ORDER BY seq DESC LIMIT 1), 'GENESIS') as head_hash
       FROM ws_audit_events WHERE org_id = ?`,
    ).get(orgId, orgId) as { cnt: number; max_seq: number; head_hash: string } | undefined;
    const count = Number(head?.cnt ?? 0);
    const maxSeq = Number(head?.max_seq ?? 0);
    const headHash = String(head?.head_hash ?? 'GENESIS');
    const cached = this.auditChainCache.get(orgId);
    if (
      cached &&
      cached.checked === count &&
      cached.lastSeq === maxSeq &&
      cached.headHash === headHash &&
      Date.now() - cached.verifiedAtMs < 60_000
    ) {
      return { valid: cached.valid, checked: cached.checked };
    }
    return this.verifyAuditChain(orgId);
  }

  /**
   * Full cryptographic hash-chain verification streamed in O(1) memory via SQLite `.iterate()`.
   */
  verifyAuditChain(orgId: string): { valid: boolean; checked: number } {
    const stmt = this.db.prepare('SELECT * FROM ws_audit_events WHERE org_id = ? ORDER BY seq ASC');
    let expectedPrev = 'GENESIS';
    let lastSeq = 0;
    let count = 0;
    let valid = true;
    for (const raw of stmt.iterate(orgId)) {
      const r = raw as Record<string, unknown>;
      count += 1;
      lastSeq = Number(r.seq);
      if (valid) {
        if (String(r.prev_hash) !== expectedPrev) {
          valid = false;
        } else {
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
            valid = false;
          } else {
            expectedPrev = computed;
          }
        }
      }
    }
    this.auditChainCache.set(orgId, {
      valid,
      checked: count,
      lastSeq,
      headHash: expectedPrev,
      verifiedAtMs: Date.now(),
    });
    return { valid, checked: count };
  }

  // --- Persisted Routines ---
  saveRoutine(r: PersistedRoutineRecord): void {
    this.stmt(
      `INSERT OR REPLACE INTO ws_routines
       (id, org_id, name, bot_id, channel_id, owner_user_id, trigger_kind, interval_ms, cron_expression, timezone, webhook_secret,
        prompt, enabled, max_daily_usd, mode, until_criteria, goal_completed_at, only_if_json, thread_routing,
        last_run_at, next_run_at, last_status, last_error, run_count, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      r.id,
      r.orgId,
      r.name,
      r.botId,
      r.channelId,
      r.ownerUserId,
      r.triggerKind,
      r.intervalMs ?? null,
      r.cronExpression ?? null,
      r.timezone ?? null,
      r.webhookSecret ?? null,
      r.prompt,
      r.enabled ? 1 : 0,
      r.maxDailyUsd,
      r.mode ?? 'act',
      r.untilCriteria ?? null,
      r.goalCompletedAt ?? null,
      r.onlyIf ? JSON.stringify(r.onlyIf) : null,
      r.threadRouting ?? 'same_thread',
      r.lastRunAt ?? null,
      r.nextRunAt ?? null,
      r.lastStatus ?? null,
      r.lastError ?? null,
      r.runCount ?? 0,
      r.createdAt,
    );
  }

  listRoutines(orgId: string): PersistedRoutineRecord[] {
    const rows = this.stmt('SELECT * FROM ws_routines WHERE org_id = ? ORDER BY created_at ASC').all(orgId) as Record<
      string,
      unknown
    >[];
    return rows.map((r) => {
      let onlyIf: RoutineOnlyIfRule | undefined;
      if (r.only_if_json) {
        try {
          onlyIf = JSON.parse(String(r.only_if_json)) as RoutineOnlyIfRule;
        } catch {
          onlyIf = undefined;
        }
      }
      const rawMode = r.mode ? String(r.mode) : 'act';
      const rawRouting = r.thread_routing ? String(r.thread_routing) : 'same_thread';
      return {
        id: String(r.id),
        orgId: String(r.org_id),
        name: String(r.name),
        botId: String(r.bot_id),
        channelId: String(r.channel_id),
        ownerUserId: String(r.owner_user_id),
        triggerKind: String(r.trigger_kind) as 'interval' | 'cron' | 'webhook',
        intervalMs: r.interval_ms !== null && r.interval_ms !== undefined ? Number(r.interval_ms) : undefined,
        cronExpression: r.cron_expression ? String(r.cron_expression) : undefined,
        timezone: r.timezone ? String(r.timezone) : undefined,
        webhookSecret: r.webhook_secret ? String(r.webhook_secret) : undefined,
        prompt: String(r.prompt),
        enabled: Number(r.enabled) === 1,
        maxDailyUsd: Number(r.max_daily_usd),
        mode: rawMode === 'notify_only' ? 'notify_only' : 'act',
        untilCriteria: r.until_criteria ? String(r.until_criteria) : undefined,
        goalCompletedAt: r.goal_completed_at ? String(r.goal_completed_at) : undefined,
        onlyIf,
        threadRouting:
          rawRouting === 'new_per_run' || rawRouting === 'per_event_key' ? rawRouting : 'same_thread',
        lastRunAt: r.last_run_at ? String(r.last_run_at) : undefined,
        nextRunAt: r.next_run_at ? String(r.next_run_at) : undefined,
        lastStatus:
          r.last_status === 'ok' ||
          r.last_status === 'error' ||
          r.last_status === 'blocked' ||
          r.last_status === 'skipped'
            ? r.last_status
            : undefined,
        lastError: r.last_error ? String(r.last_error) : undefined,
        runCount: r.run_count !== null && r.run_count !== undefined ? Number(r.run_count) : 0,
        createdAt: String(r.created_at),
      };
    });
  }

  deleteRoutine(orgId: string, routineId: string): void {
    this.stmt('DELETE FROM ws_routines WHERE org_id = ? AND id = ?').run(orgId, routineId);
  }

  // --- Generic Persisted Org KV State (connectors, IdPs, SCIM, budgets, org freeze) ---
  saveKvState(orgId: string, namespace: string, value: unknown): void {
    this.stmt(
      `INSERT OR REPLACE INTO ws_kv_state (org_id, namespace, value_json, updated_at)
       VALUES (?, ?, ?, ?)`,
    ).run(orgId, namespace, JSON.stringify(value), new Date().toISOString());
  }

  getKvState<T>(orgId: string, namespace: string): T | undefined {
    const row = this.stmt('SELECT value_json FROM ws_kv_state WHERE org_id = ? AND namespace = ?').get(
      orgId,
      namespace,
    ) as { value_json?: string } | undefined;
    if (!row?.value_json) return undefined;
    try {
      return JSON.parse(row.value_json) as T;
    } catch {
      return undefined;
    }
  }

  listKvState(orgId: string): Record<string, unknown> {
    const rows = this.stmt('SELECT namespace, value_json FROM ws_kv_state WHERE org_id = ?').all(orgId) as Array<{
      namespace: string;
      value_json: string;
    }>;
    const out: Record<string, unknown> = {};
    for (const r of rows) {
      try {
        out[String(r.namespace)] = JSON.parse(String(r.value_json));
      } catch {
        // skip corrupted row
      }
    }
    return out;
  }

  exportSnapshot(orgId: string): WorkforceBackupSnapshot {
    const passwordRows = this.stmt(
      'SELECT id, password_hash FROM ws_users WHERE org_id = ? AND password_hash IS NOT NULL',
    ).all(orgId) as Array<{ id: string; password_hash: string }>;
    const userPasswordHashes: Record<string, string> = {};
    for (const pr of passwordRows) {
      if (pr.password_hash) userPasswordHashes[String(pr.id)] = String(pr.password_hash);
    }

    const auditEvents: AuditEvent[] = [];
    this.streamAuditEvents(orgId, { order: 'asc' }, (batch) => {
      auditEvents.push(...batch);
    });

    const allCheckpoints = (
      this.stmt('SELECT * FROM ws_checkpoints WHERE org_id = ? ORDER BY created_at ASC').all(orgId) as Record<
        string,
        unknown
      >[]
    ).map((r) => this.mapCheckpoint(r));

    const userWatchtowerPrefs = (
      this.stmt('SELECT user_id, global_visibility FROM ws_user_watchtower_prefs WHERE org_id = ?').all(orgId) as Array<{
        user_id: string;
        global_visibility: string;
      }>
    )
      .filter(
        (r) =>
          r.global_visibility === 'none' ||
          r.global_visibility === 'metadata' ||
          r.global_visibility === 'read' ||
          r.global_visibility === 'read_reply',
      )
      .map((r) => ({
        userId: String(r.user_id),
        globalVisibility: String(r.global_visibility) as WatchtowerVisibility,
      }));

    const artifacts = (
      this.stmt('SELECT * FROM ws_artifacts WHERE org_id = ? ORDER BY updated_at DESC').all(orgId) as Record<
        string,
        unknown
      >[]
    ).map((r) => this.mapArtifact(r));
    const artifactVersions: ArtifactVersion[] = [];
    const artifactComments: ArtifactComment[] = [];
    for (const art of artifacts) {
      artifactVersions.push(...this.listArtifactVersions(art.id));
      artifactComments.push(...this.listArtifactComments(art.id));
    }

    const allTaskRows = this.stmt('SELECT * FROM ws_tasks WHERE org_id = ? ORDER BY updated_at DESC').all(orgId) as Record<
      string,
      unknown
    >[];
    const allTasks: WorkforceTask[] = [];
    if (allTaskRows.length > 0) {
      const stepsByTask = new Map<string, WorkforceTaskStep[]>();
      const taskIds = allTaskRows.map((r) => String(r.id));
      for (let i = 0; i < taskIds.length; i += 400) {
        const chunk = taskIds.slice(i, i + 400);
        const placeholders = chunk.map(() => '?').join(', ');
        const stepRows = this.db
          .prepare(`SELECT * FROM ws_task_steps WHERE task_id IN (${placeholders}) ORDER BY order_index ASC`)
          .all(...chunk) as Record<string, unknown>[];
        for (const sr of stepRows) {
          const step = this.mapTaskStep(sr);
          const list = stepsByTask.get(step.taskId);
          if (list) list.push(step);
          else stepsByTask.set(step.taskId, [step]);
        }
      }
      for (const r of allTaskRows) {
        allTasks.push(this.mapTask(r, stepsByTask.get(String(r.id)) ?? []));
      }
    }

    const allSubagentRuns = (
      this.stmt('SELECT * FROM ws_subagent_runs WHERE org_id = ? ORDER BY started_at DESC').all(orgId) as Record<
        string,
        unknown
      >[]
    ).map((r) => this.mapSubagentRun(r));

    return {
      orgId,
      exportedAt: new Date().toISOString(),
      users: this.listUsers(orgId),
      userPasswordHashes,
      groups: this.listGroups(orgId),
      bots: this.listBots(orgId),
      shares: this.listBotShares(orgId),
      channels: this.listAllChannels(orgId),
      channelGuardrails: this.listChannelGuardrails(orgId),
      messages: (
        this.stmt('SELECT * FROM ws_messages WHERE org_id = ? ORDER BY created_at ASC').all(orgId) as Record<
          string,
          unknown
        >[]
      ).map((r) => {
        const attachments = this.parseAttachmentsJson(r.attachments_json);
        return {
          id: String(r.id),
          orgId: String(r.org_id),
          channelId: String(r.channel_id),
          authorId: String(r.author_id),
          authorType: String(r.author_type) as ChannelMessage['authorType'],
          authorName: String(r.author_name),
          content: String(r.content),
          ...(attachments ? { attachments } : {}),
          runId: r.run_id ? String(r.run_id) : undefined,
          createdAt: String(r.created_at),
        };
      }),
      attachments: this.listAttachmentsByOrg(orgId),
      pendingApprovals: this.listPendingApprovals(orgId),
      memories: this.listMemories(orgId),
      checkpoints: allCheckpoints,
      auditEvents,
      routines: this.listRoutines(orgId),
      modelEndpoints: this.listModelEndpoints(orgId),
      vaultSecrets: this.listVaultSecrets(orgId),
      messagingBridges: this.listMessagingBridges(orgId),
      kvState: this.listKvState(orgId),
      tasks: allTasks,
      subagentRuns: allSubagentRuns,
      humanDecisions: this.listHumanDecisions(orgId),
      userWatchtowerPrefs,
      artifacts,
      artifactVersions,
      artifactComments,
      computerTakeoverRequests: this.listComputerTakeoverRequests(orgId),
      skills: this.listSkills(orgId),
      browserLogins: this.listBrowserLogins(orgId),
    };
  }

  importSnapshot(snap: WorkforceBackupSnapshot): void {
    const assertSameOrg = (recordOrgId: string | undefined, kind: string): void => {
      if (recordOrgId !== snap.orgId) {
        throw new Error(
          `BACKUP_ORG_MISMATCH: Snapshot ${kind} record orgId "${String(recordOrgId)}" does not match snapshot orgId "${snap.orgId}".`,
        );
      }
    };
    this.transaction(() => {
      for (const u of snap.users) {
        assertSameOrg(u.orgId, 'user');
        this.upsertUser(u);
        const hash = snap.userPasswordHashes?.[u.id];
        if (hash) this.setUserPasswordHash(u.id, hash);
      }
      for (const g of snap.groups ?? []) {
        assertSameOrg(g.orgId, 'group');
        this.saveGroup(g);
      }
      for (const b of snap.bots) {
        assertSameOrg(b.orgId, 'bot');
        this.saveBot(b);
      }
      for (const s of snap.shares) {
        assertSameOrg(s.orgId, 'bot_share');
        this.saveBotShare(s);
      }
      for (const c of snap.channels) {
        assertSameOrg(c.orgId, 'channel');
        this.saveChannel(c);
      }
      for (const gr of snap.channelGuardrails ?? []) {
        assertSameOrg(gr.orgId, 'channel_guardrail');
        this.setChannelGuardrail(gr);
      }
      for (const att of snap.attachments ?? []) {
        assertSameOrg(att.orgId, 'attachment');
        this.saveAttachment(att);
      }
      for (const m of snap.messages) {
        assertSameOrg(m.orgId, 'message');
        this.stmt(
          `INSERT OR IGNORE INTO ws_messages (id, org_id, channel_id, author_id, author_type, author_name, content, attachments_json, run_id, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        ).run(
          m.id,
          m.orgId,
          m.channelId,
          m.authorId,
          m.authorType,
          m.authorName,
          m.content,
          m.attachments && m.attachments.length > 0 ? JSON.stringify(m.attachments) : null,
          m.runId ?? null,
          m.createdAt,
        );
      }
      for (const ap of snap.pendingApprovals ?? []) {
        assertSameOrg(ap.orgId, 'pending_approval');
        this.savePendingApproval(ap);
      }
      for (const mem of snap.memories) {
        assertSameOrg(mem.orgId, 'memory');
        this.saveMemory(mem);
      }
      for (const cp of snap.checkpoints ?? []) {
        assertSameOrg(cp.orgId, 'checkpoint');
        this.saveCheckpoint(cp);
      }
      if (snap.auditEvents && snap.auditEvents.length > 0) {
        // Restore complete hash-chained audit ledger atomically so chain integrity verifies intact
        this.stmt('DELETE FROM ws_audit_events WHERE org_id = ?').run(snap.orgId);
        const ordered = [...snap.auditEvents].sort((a, b) => a.seq - b.seq);
        const ins = this.stmt(
          `INSERT INTO ws_audit_events
           (id, org_id, channel_id, bot_id, actor_id, initiator_kind, credential_kind, guardrail_triggered,
            capability, decision, receipt_id, checkpoint_id, summary, prev_hash, event_hash, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        );
        for (const ev of ordered) {
          assertSameOrg(ev.orgId, 'audit_event');
          ins.run(
            ev.id,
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
            ev.prevHash,
            ev.eventHash,
            ev.createdAt,
          );
        }
        this.auditChainCache.delete(snap.orgId);
      }
      for (const r of snap.routines ?? []) {
        assertSameOrg(r.orgId, 'routine');
        this.saveRoutine(r);
      }
      for (const ep of snap.modelEndpoints ?? []) {
        assertSameOrg(ep.orgId, 'model_endpoint');
        this.stmt(
          `INSERT OR REPLACE INTO ws_model_endpoints (
            id, org_id, label, provider, model, base_url, secret_name,
            sovereign_vpc_only, cost_in, cost_out, is_default, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        ).run(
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
      for (const sec of snap.vaultSecrets ?? []) {
        assertSameOrg(sec.orgId, 'vault_secret');
        this.saveVaultSecret(sec);
      }
      for (const br of snap.messagingBridges ?? []) {
        assertSameOrg(br.orgId, 'messaging_bridge');
        this.saveMessagingBridge(br);
      }
      if (snap.kvState) {
        for (const [namespace, val] of Object.entries(snap.kvState)) {
          this.saveKvState(snap.orgId, namespace, val);
        }
      }
      for (const task of snap.tasks ?? []) {
        assertSameOrg(task.orgId, 'task');
        this.saveTask(task);
      }
      for (const sa of snap.subagentRuns ?? []) {
        assertSameOrg(sa.orgId, 'subagent_run');
        this.saveSubagentRun(sa);
      }
      for (const hd of snap.humanDecisions ?? []) {
        assertSameOrg(hd.orgId, 'human_decision');
        this.saveHumanDecision(hd);
      }
      for (const pref of snap.userWatchtowerPrefs ?? []) {
        this.setUserWatchtowerVisibility(snap.orgId, pref.userId, pref.globalVisibility);
      }
      const importedArtifactIds = new Set<string>();
      for (const art of snap.artifacts ?? []) {
        assertSameOrg(art.orgId, 'artifact');
        importedArtifactIds.add(art.id);
        this.saveArtifact(art);
      }
      for (const ver of snap.artifactVersions ?? []) {
        if (!importedArtifactIds.has(ver.artifactId) && !this.getArtifact(ver.artifactId, snap.orgId)) {
          throw new Error(
            `BACKUP_ORG_MISMATCH: Snapshot artifact_version references unknown or cross-org artifact "${ver.artifactId}".`,
          );
        }
        this.stmt(
          `INSERT OR REPLACE INTO ws_artifact_versions
           (id, artifact_id, version, content, change_note, created_by_id, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)`,
        ).run(ver.id, ver.artifactId, ver.version, ver.content, ver.changeNote ?? null, ver.createdById, ver.createdAt);
      }
      for (const cm of snap.artifactComments ?? []) {
        assertSameOrg(cm.orgId, 'artifact_comment');
        this.stmt(
          `INSERT OR REPLACE INTO ws_artifact_comments
           (id, artifact_id, org_id, author_user_id, author_name, content, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)`,
        ).run(cm.id, cm.artifactId, cm.orgId, cm.authorUserId, cm.authorName, cm.content, cm.createdAt);
      }
      for (const req of snap.computerTakeoverRequests ?? []) {
        assertSameOrg(req.orgId, 'computer_takeover_request');
        this.saveComputerTakeoverRequest(req);
      }
      for (const skill of snap.skills ?? []) {
        assertSameOrg(skill.orgId, 'skill');
        this.saveSkill(skill);
      }
      for (const bl of snap.browserLogins ?? []) {
        assertSameOrg(bl.orgId, 'browser_login');
        this.saveBrowserLogin(bl);
      }
    });
  }

  // --- Encrypted Vault Secrets (envelope-only, never plaintext) ---
  saveVaultSecret(record: SecretRecord): void {
    this.stmt(
      `INSERT OR REPLACE INTO ws_vault_secrets (org_id, name, allow_targets_json, envelope_json, created_at)
       VALUES (?, ?, ?, ?, ?)`,
    ).run(
      record.orgId,
      record.name,
      JSON.stringify(record.allowTargets),
      JSON.stringify(record.envelope),
      record.createdAt,
    );
  }

  listVaultSecrets(orgId: string): SecretRecord[] {
    const rows = this.stmt('SELECT * FROM ws_vault_secrets WHERE org_id = ? ORDER BY created_at ASC').all(
      orgId,
    ) as Record<string, unknown>[];
    return rows.map((r) => ({
      orgId: String(r.org_id),
      name: String(r.name),
      allowTargets: JSON.parse(String(r.allow_targets_json)) as string[],
      envelope: JSON.parse(String(r.envelope_json)) as SecretRecord['envelope'],
      createdAt: String(r.created_at),
    }));
  }

  deleteVaultSecret(orgId: string, name: string): void {
    this.stmt('DELETE FROM ws_vault_secrets WHERE org_id = ? AND name = ?').run(orgId, name);
  }

  // --- Persisted BYOM Model Endpoints (references encrypted vault secret_name) ---
  saveModelEndpoint(ep: PersistedModelEndpoint): void {
    this.transaction(() => {
      if (ep.isDefault) {
        this.stmt('UPDATE ws_model_endpoints SET is_default = 0 WHERE org_id = ?').run(ep.orgId);
      }
      this.stmt(
        `INSERT OR REPLACE INTO ws_model_endpoints (
          id, org_id, label, provider, model, base_url, secret_name,
          sovereign_vpc_only, cost_in, cost_out, is_default, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      ).run(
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
    });
  }

  listModelEndpoints(orgId: string): PersistedModelEndpoint[] {
    const rows = this.stmt(
      'SELECT * FROM ws_model_endpoints WHERE org_id = ? ORDER BY is_default DESC, created_at ASC',
    ).all(orgId) as Record<string, unknown>[];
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
    this.transaction(() => {
      this.stmt('UPDATE ws_model_endpoints SET is_default = 0 WHERE org_id = ?').run(orgId);
      this.stmt('UPDATE ws_model_endpoints SET is_default = 1 WHERE org_id = ? AND id = ?').run(orgId, endpointId);
    });
  }

  deleteModelEndpoint(orgId: string, endpointId: string): void {
    this.stmt('DELETE FROM ws_model_endpoints WHERE org_id = ? AND id = ?').run(orgId, endpointId);
  }

  // --- Persisted Enterprise Messaging Bridges (Slack / Microsoft Teams) ---
  saveMessagingBridge(bridge: MessagingBridgeConfig): void {
    this.stmt(
      `INSERT OR REPLACE INTO ws_messaging_bridges (
        id, org_id, provider, name, bot_id, target_channel_id, mode, enabled,
        external_sender_policy, external_channel_allowlist_json, app_id, tenant_id,
        bot_token_secret_name, signing_secret_name, app_token_secret_name, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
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
        ? this.stmt('SELECT * FROM ws_messaging_bridges WHERE id = ? AND org_id = ?').get(id, orgId)
        : this.stmt('SELECT * FROM ws_messaging_bridges WHERE id = ?').get(id)
    ) as Record<string, unknown> | undefined;
    return row ? this.mapBridge(row) : undefined;
  }

  listMessagingBridges(orgId: string): MessagingBridgeConfig[] {
    const rows = this.stmt('SELECT * FROM ws_messaging_bridges WHERE org_id = ? ORDER BY created_at ASC').all(
      orgId,
    ) as Record<string, unknown>[];
    return rows.map((r) => this.mapBridge(r));
  }

  deleteMessagingBridge(orgId: string, id: string): void {
    this.stmt('DELETE FROM ws_messaging_bridges WHERE org_id = ? AND id = ?').run(orgId, id);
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

  // --- Workspace Lifecycle Archives (Searchable & Recoverable) ---
  saveWorkspaceArchive(record: WorkspaceArchiveRecord, searchText: string): void {
    this.stmt(
      `INSERT OR REPLACE INTO ws_workspace_archives
       (id, org_id, bot_id, bot_name, scope_key, channel_id, owner_user_id, file_count, total_bytes, compressed_bytes, files_json, search_text, archive_path, last_activity_at, archived_at, archived_by, reason, restored_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      record.id,
      record.orgId,
      record.botId,
      record.botName,
      record.scopeKey,
      record.channelId ?? null,
      record.ownerUserId ?? null,
      record.fileCount,
      record.totalBytes,
      record.compressedBytes,
      JSON.stringify(record.files),
      searchText,
      record.archivePath,
      record.lastActivityAt,
      record.archivedAt,
      record.archivedBy,
      record.reason,
      record.restoredAt ?? null,
    );
  }

  getWorkspaceArchive(id: string, orgId: string): WorkspaceArchiveRecord | undefined {
    const r = this.stmt('SELECT * FROM ws_workspace_archives WHERE id = ? AND org_id = ?').get(
      id,
      orgId,
    ) as Record<string, unknown> | undefined;
    return r ? this.mapWorkspaceArchive(r) : undefined;
  }

  searchWorkspaceArchives(
    orgId: string,
    filters?: { q?: string; botId?: string; scopeKey?: string; limit?: number },
  ): WorkspaceArchiveRecord[] {
    const where: string[] = ['org_id = ?'];
    const params: Array<string | number> = [orgId];
    if (filters?.botId) {
      where.push('bot_id = ?');
      params.push(filters.botId);
    }
    if (filters?.scopeKey) {
      where.push('scope_key = ?');
      params.push(filters.scopeKey);
    }
    if (filters?.q && filters.q.trim()) {
      const needle = `%${filters.q.trim().toLowerCase()}%`;
      where.push('(lower(search_text) LIKE ? OR lower(bot_name) LIKE ? OR lower(scope_key) LIKE ? OR lower(files_json) LIKE ?)');
      params.push(needle, needle, needle, needle);
    }
    const limit = Math.max(1, Math.min(200, filters?.limit ?? 50));
    params.push(limit);
    const rows = this.db
      .prepare(`SELECT * FROM ws_workspace_archives WHERE ${where.join(' AND ')} ORDER BY archived_at DESC LIMIT ?`)
      .all(...params) as Record<string, unknown>[];
    return rows.map((r) => this.mapWorkspaceArchive(r));
  }

  markWorkspaceArchiveRestored(id: string, orgId: string, restoredAt: string): void {
    this.stmt('UPDATE ws_workspace_archives SET restored_at = ? WHERE id = ? AND org_id = ?').run(restoredAt, id, orgId);
  }

  deleteWorkspaceArchive(id: string, orgId: string): boolean {
    const res = this.stmt('DELETE FROM ws_workspace_archives WHERE id = ? AND org_id = ?').run(id, orgId);
    return Number(res.changes ?? 0) > 0;
  }

  private mapWorkspaceArchive(r: Record<string, unknown>): WorkspaceArchiveRecord {
    return {
      id: String(r.id),
      orgId: String(r.org_id),
      botId: String(r.bot_id),
      botName: String(r.bot_name),
      scopeKey: String(r.scope_key),
      channelId: r.channel_id ? String(r.channel_id) : undefined,
      ownerUserId: r.owner_user_id ? String(r.owner_user_id) : undefined,
      fileCount: Number(r.file_count ?? 0),
      totalBytes: Number(r.total_bytes ?? 0),
      compressedBytes: Number(r.compressed_bytes ?? 0),
      files: JSON.parse(String(r.files_json ?? '[]')) as ArchivedWorkspaceFile[],
      archivePath: String(r.archive_path),
      lastActivityAt: String(r.last_activity_at),
      archivedAt: String(r.archived_at),
      archivedBy: String(r.archived_by),
      reason: String(r.reason) === 'manual' ? 'manual' : 'retention_policy',
      restoredAt: r.restored_at ? String(r.restored_at) : undefined,
    };
  }

  savePushSubscription(sub: {
    id: string;
    orgId: string;
    userId: string;
    endpoint: string;
    p256dh: string;
    auth: string;
    userAgent?: string;
    createdAt?: string;
  }): void {
    const createdAt = sub.createdAt ?? new Date().toISOString();
    this.stmt(
      `INSERT INTO ws_push_subscriptions (id, org_id, user_id, endpoint, p256dh, auth, user_agent, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(endpoint) DO UPDATE SET
         org_id = excluded.org_id,
         user_id = excluded.user_id,
         p256dh = excluded.p256dh,
         auth = excluded.auth,
         user_agent = excluded.user_agent`,
    ).run(sub.id, sub.orgId, sub.userId, sub.endpoint, sub.p256dh, sub.auth, sub.userAgent ?? null, createdAt);
  }

  listPushSubscriptions(
    orgId: string,
    userIds?: string[],
  ): Array<{
    id: string;
    orgId: string;
    userId: string;
    endpoint: string;
    p256dh: string;
    auth: string;
    userAgent?: string;
    createdAt: string;
  }> {
    const rows = this.stmt('SELECT * FROM ws_push_subscriptions WHERE org_id = ? ORDER BY created_at DESC').all(
      orgId,
    ) as Record<string, unknown>[];
    const allow = userIds && userIds.length > 0 ? new Set(userIds) : undefined;
    return rows
      .filter((r) => !allow || allow.has(String(r.user_id)))
      .map((r) => ({
        id: String(r.id),
        orgId: String(r.org_id),
        userId: String(r.user_id),
        endpoint: String(r.endpoint),
        p256dh: String(r.p256dh),
        auth: String(r.auth),
        userAgent: r.user_agent ? String(r.user_agent) : undefined,
        createdAt: String(r.created_at),
      }));
  }

  deletePushSubscription(endpoint: string, orgId?: string, userId?: string): boolean {
    const res =
      orgId && userId
        ? this.stmt('DELETE FROM ws_push_subscriptions WHERE endpoint = ? AND org_id = ? AND user_id = ?').run(
            endpoint,
            orgId,
            userId,
          )
        : orgId
          ? this.stmt('DELETE FROM ws_push_subscriptions WHERE endpoint = ? AND org_id = ?').run(endpoint, orgId)
          : userId
            ? this.stmt('DELETE FROM ws_push_subscriptions WHERE endpoint = ? AND user_id = ?').run(endpoint, userId)
            : this.stmt('DELETE FROM ws_push_subscriptions WHERE endpoint = ?').run(endpoint);
    return Number(res.changes ?? 0) > 0;
  }

  // =========================================================================
  // Wave 5: Tasks, Task Steps, Subagents, Human Decisions & Visibility Prefs
  // =========================================================================

  saveTask(task: WorkforceTask): void {
    this.transaction(() => {
      this.stmt(
        `INSERT OR REPLACE INTO ws_tasks
         (id, org_id, title, objective, status, lead_bot_id, channel_id, created_by_user_id, plan_summary,
          plan_approved_by_user_id, plan_approved_at, guardrail_triggered, estimated_usd, created_at, updated_at, completed_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      ).run(
        task.id,
        task.orgId,
        task.title,
        task.objective,
        task.status,
        task.leadBotId,
        task.channelId,
        task.createdByUserId,
        task.planSummary ?? null,
        task.planApprovedByUserId ?? null,
        task.planApprovedAt ?? null,
        task.guardrailTriggered ? 1 : 0,
        task.estimatedUsd ?? 0,
        task.createdAt,
        task.updatedAt,
        task.completedAt ?? null,
      );
      this.stmt('DELETE FROM ws_task_steps WHERE task_id = ?').run(task.id);
      for (const step of task.steps) {
        this.stmt(
          `INSERT INTO ws_task_steps
           (id, task_id, order_index, title, description, assignee_type, assignee_label, status,
            subagent_run_id, workspace_path, summary, started_at, completed_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        ).run(
          step.id,
          task.id,
          step.orderIndex,
          step.title,
          step.description ?? null,
          step.assigneeType,
          step.assigneeLabel,
          step.status,
          step.subagentRunId ?? null,
          step.workspacePath ?? null,
          step.summary ?? null,
          step.startedAt ?? null,
          step.completedAt ?? null,
        );
      }
    });
  }

  private mapTaskStep(r: Record<string, unknown>): WorkforceTaskStep {
    return {
      id: String(r.id),
      taskId: String(r.task_id),
      orderIndex: Number(r.order_index),
      title: String(r.title),
      description: r.description ? String(r.description) : undefined,
      assigneeType: (String(r.assignee_type) === 'subagent' ? 'subagent' : 'lead') as WorkforceTaskStep['assigneeType'],
      assigneeLabel: String(r.assignee_label),
      status: String(r.status) as WorkforceTaskStep['status'],
      subagentRunId: r.subagent_run_id ? String(r.subagent_run_id) : undefined,
      workspacePath: r.workspace_path ? String(r.workspace_path) : undefined,
      summary: r.summary ? String(r.summary) : undefined,
      startedAt: r.started_at ? String(r.started_at) : undefined,
      completedAt: r.completed_at ? String(r.completed_at) : undefined,
    };
  }

  private listTaskSteps(taskId: string): WorkforceTaskStep[] {
    const rows = this.stmt('SELECT * FROM ws_task_steps WHERE task_id = ? ORDER BY order_index ASC').all(taskId) as Record<
      string,
      unknown
    >[];
    return rows.map((r) => this.mapTaskStep(r));
  }

  private mapTask(r: Record<string, unknown>, preloadedSteps?: WorkforceTaskStep[]): WorkforceTask {
    const id = String(r.id);
    return {
      id,
      orgId: String(r.org_id),
      title: String(r.title),
      objective: String(r.objective),
      status: String(r.status) as WorkforceTask['status'],
      leadBotId: String(r.lead_bot_id),
      channelId: String(r.channel_id),
      createdByUserId: String(r.created_by_user_id),
      planSummary: r.plan_summary ? String(r.plan_summary) : undefined,
      planApprovedByUserId: r.plan_approved_by_user_id ? String(r.plan_approved_by_user_id) : undefined,
      planApprovedAt: r.plan_approved_at ? String(r.plan_approved_at) : undefined,
      guardrailTriggered: Number(r.guardrail_triggered ?? 0) === 1,
      estimatedUsd: Number(r.estimated_usd ?? 0),
      steps: preloadedSteps ?? this.listTaskSteps(id),
      createdAt: String(r.created_at),
      updatedAt: String(r.updated_at),
      completedAt: r.completed_at ? String(r.completed_at) : undefined,
    };
  }

  getTask(taskId: string, orgId?: string): WorkforceTask | undefined {
    const row = (
      orgId
        ? this.stmt('SELECT * FROM ws_tasks WHERE id = ? AND org_id = ?').get(taskId, orgId)
        : this.stmt('SELECT * FROM ws_tasks WHERE id = ?').get(taskId)
    ) as Record<string, unknown> | undefined;
    return row ? this.mapTask(row) : undefined;
  }

  getTaskByChannel(channelId: string, orgId?: string): WorkforceTask | undefined {
    const row = (
      orgId
        ? this.stmt('SELECT * FROM ws_tasks WHERE channel_id = ? AND org_id = ? ORDER BY created_at DESC LIMIT 1').get(
            channelId,
            orgId,
          )
        : this.stmt('SELECT * FROM ws_tasks WHERE channel_id = ? ORDER BY created_at DESC LIMIT 1').get(channelId)
    ) as Record<string, unknown> | undefined;
    return row ? this.mapTask(row) : undefined;
  }

  listTasks(orgId: string, limit = 200): WorkforceTask[] {
    const rows = this.stmt('SELECT * FROM ws_tasks WHERE org_id = ? ORDER BY updated_at DESC LIMIT ?').all(
      orgId,
      Math.max(1, Math.min(500, limit)),
    ) as Record<string, unknown>[];
    if (rows.length === 0) return [];
    const taskIds = rows.map((r) => String(r.id));
    const placeholders = taskIds.map(() => '?').join(', ');
    const stepRows = this.db
      .prepare(`SELECT * FROM ws_task_steps WHERE task_id IN (${placeholders}) ORDER BY order_index ASC`)
      .all(...taskIds) as Record<string, unknown>[];
    const stepsByTask = new Map<string, WorkforceTaskStep[]>();
    for (const sr of stepRows) {
      const step = this.mapTaskStep(sr);
      const list = stepsByTask.get(step.taskId);
      if (list) list.push(step);
      else stepsByTask.set(step.taskId, [step]);
    }
    return rows.map((r) => this.mapTask(r, stepsByTask.get(String(r.id)) ?? []));
  }

  saveSubagentRun(run: SubagentRunRecord): void {
    this.stmt(
      `INSERT OR REPLACE INTO ws_subagent_runs
       (id, org_id, task_id, task_step_id, parent_run_id, parent_bot_id, channel_id, actor_user_id,
        name, role, objective, status, workspace_path, isolation_mode,
        allowed_capabilities_json, blocked_capabilities_json, grant_ids_json,
        grants_revoked, guardrail_triggered, revision_count, review_verdict,
        output_summary, logs_json, started_at, completed_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      run.id,
      run.orgId,
      run.taskId ?? null,
      run.taskStepId ?? null,
      run.parentRunId,
      run.parentBotId,
      run.channelId,
      run.actorUserId,
      run.name,
      run.role,
      run.objective,
      run.status,
      run.workspacePath,
      run.isolationMode,
      JSON.stringify(run.allowedCapabilities),
      JSON.stringify(run.blockedCapabilities),
      JSON.stringify(run.grantIds),
      run.grantsRevoked ? 1 : 0,
      run.guardrailTriggered ? 1 : 0,
      run.revisionCount ?? 0,
      run.reviewVerdict ?? null,
      run.outputSummary ?? null,
      JSON.stringify(run.logs ?? []),
      run.startedAt,
      run.completedAt ?? null,
    );
  }

  private mapSubagentRun(r: Record<string, unknown>): SubagentRunRecord {
    return {
      id: String(r.id),
      orgId: String(r.org_id),
      taskId: r.task_id ? String(r.task_id) : undefined,
      taskStepId: r.task_step_id ? String(r.task_step_id) : undefined,
      parentRunId: String(r.parent_run_id),
      parentBotId: String(r.parent_bot_id),
      channelId: String(r.channel_id),
      actorUserId: String(r.actor_user_id),
      name: String(r.name),
      role: String(r.role) === 'reviewer' ? 'reviewer' : 'worker',
      objective: String(r.objective),
      status: String(r.status) as SubagentRunRecord['status'],
      workspacePath: String(r.workspace_path),
      isolationMode: String(r.isolation_mode) === 'git_worktree' ? 'git_worktree' : 'isolated_dir',
      allowedCapabilities: JSON.parse(String(r.allowed_capabilities_json ?? '[]')) as string[],
      blockedCapabilities: JSON.parse(String(r.blocked_capabilities_json ?? '[]')) as string[],
      grantIds: JSON.parse(String(r.grant_ids_json ?? '[]')) as string[],
      grantsRevoked: Number(r.grants_revoked ?? 0) === 1,
      guardrailTriggered: Number(r.guardrail_triggered ?? 0) === 1,
      revisionCount: Number(r.revision_count ?? 0),
      reviewVerdict:
        r.review_verdict === 'PASS' || r.review_verdict === 'REVISE' ? r.review_verdict : undefined,
      outputSummary: r.output_summary ? String(r.output_summary) : undefined,
      logs: JSON.parse(String(r.logs_json ?? '[]')) as SubagentRunRecord['logs'],
      startedAt: String(r.started_at),
      completedAt: r.completed_at ? String(r.completed_at) : undefined,
    };
  }

  getSubagentRun(id: string, orgId?: string): SubagentRunRecord | undefined {
    const row = (
      orgId
        ? this.stmt('SELECT * FROM ws_subagent_runs WHERE id = ? AND org_id = ?').get(id, orgId)
        : this.stmt('SELECT * FROM ws_subagent_runs WHERE id = ?').get(id)
    ) as Record<string, unknown> | undefined;
    return row ? this.mapSubagentRun(row) : undefined;
  }

  listSubagentRuns(orgId: string, filter?: { channelId?: string; taskId?: string; limit?: number }): SubagentRunRecord[] {
    const limit = Math.max(1, Math.min(500, filter?.limit ?? 200));
    let rows: Record<string, unknown>[];
    if (filter?.taskId) {
      rows = this.stmt('SELECT * FROM ws_subagent_runs WHERE org_id = ? AND task_id = ? ORDER BY started_at ASC LIMIT ?').all(
        orgId,
        filter.taskId,
        limit,
      ) as Record<string, unknown>[];
    } else if (filter?.channelId) {
      rows = this.stmt(
        'SELECT * FROM ws_subagent_runs WHERE org_id = ? AND channel_id = ? ORDER BY started_at DESC LIMIT ?',
      ).all(orgId, filter.channelId, limit) as Record<string, unknown>[];
    } else {
      rows = this.stmt('SELECT * FROM ws_subagent_runs WHERE org_id = ? ORDER BY started_at DESC LIMIT ?').all(
        orgId,
        limit,
      ) as Record<string, unknown>[];
    }
    return rows.map((r) => this.mapSubagentRun(r));
  }

  saveHumanDecision(decision: HumanDecision): void {
    this.stmt(
      `INSERT OR REPLACE INTO ws_human_decisions
       (id, org_id, channel_id, task_id, run_id, bot_id, actor_user_id, title, question, reason,
        options_json, allow_freeform, status, selected_option_id, freeform_text, resolved_by_user_id, resolved_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      decision.id,
      decision.orgId,
      decision.channelId,
      decision.taskId ?? null,
      decision.runId ?? null,
      decision.botId,
      decision.actorUserId,
      decision.title,
      decision.question,
      decision.reason ?? null,
      JSON.stringify(decision.options ?? []),
      decision.allowFreeform ? 1 : 0,
      decision.status,
      decision.selectedOptionId ?? null,
      decision.freeformText ?? null,
      decision.resolvedByUserId ?? null,
      decision.resolvedAt ?? null,
      decision.createdAt,
    );
  }

  private mapHumanDecision(r: Record<string, unknown>): HumanDecision {
    return {
      id: String(r.id),
      orgId: String(r.org_id),
      channelId: String(r.channel_id),
      taskId: r.task_id ? String(r.task_id) : undefined,
      runId: r.run_id ? String(r.run_id) : undefined,
      botId: String(r.bot_id),
      actorUserId: String(r.actor_user_id),
      title: String(r.title),
      question: String(r.question),
      reason: r.reason ? String(r.reason) : undefined,
      options: JSON.parse(String(r.options_json ?? '[]')) as HumanDecision['options'],
      allowFreeform: Number(r.allow_freeform ?? 1) === 1,
      status: String(r.status) as HumanDecision['status'],
      selectedOptionId: r.selected_option_id ? String(r.selected_option_id) : undefined,
      freeformText: r.freeform_text ? String(r.freeform_text) : undefined,
      resolvedByUserId: r.resolved_by_user_id ? String(r.resolved_by_user_id) : undefined,
      resolvedAt: r.resolved_at ? String(r.resolved_at) : undefined,
      createdAt: String(r.created_at),
    };
  }

  getHumanDecision(id: string, orgId?: string): HumanDecision | undefined {
    const row = (
      orgId
        ? this.stmt('SELECT * FROM ws_human_decisions WHERE id = ? AND org_id = ?').get(id, orgId)
        : this.stmt('SELECT * FROM ws_human_decisions WHERE id = ?').get(id)
    ) as Record<string, unknown> | undefined;
    return row ? this.mapHumanDecision(row) : undefined;
  }

  listHumanDecisions(orgId: string, filter?: { channelId?: string; status?: HumanDecision['status'] }): HumanDecision[] {
    let rows: Record<string, unknown>[];
    if (filter?.channelId && filter?.status) {
      rows = this.stmt(
        'SELECT * FROM ws_human_decisions WHERE org_id = ? AND channel_id = ? AND status = ? ORDER BY created_at DESC',
      ).all(orgId, filter.channelId, filter.status) as Record<string, unknown>[];
    } else if (filter?.channelId) {
      rows = this.stmt('SELECT * FROM ws_human_decisions WHERE org_id = ? AND channel_id = ? ORDER BY created_at DESC').all(
        orgId,
        filter.channelId,
      ) as Record<string, unknown>[];
    } else if (filter?.status) {
      rows = this.stmt('SELECT * FROM ws_human_decisions WHERE org_id = ? AND status = ? ORDER BY created_at DESC').all(
        orgId,
        filter.status,
      ) as Record<string, unknown>[];
    } else {
      rows = this.stmt('SELECT * FROM ws_human_decisions WHERE org_id = ? ORDER BY created_at DESC LIMIT 200').all(
        orgId,
      ) as Record<string, unknown>[];
    }
    return rows.map((r) => this.mapHumanDecision(r));
  }

  getUserWatchtowerVisibility(orgId: string, userId: string): WatchtowerVisibility {
    const row = this.stmt(
      'SELECT global_visibility FROM ws_user_watchtower_prefs WHERE org_id = ? AND user_id = ?',
    ).get(orgId, userId) as { global_visibility?: string } | undefined;
    const raw = row?.global_visibility;
    if (raw === 'none' || raw === 'metadata' || raw === 'read' || raw === 'read_reply') return raw;
    return 'none';
  }

  setUserWatchtowerVisibility(orgId: string, userId: string, visibility: WatchtowerVisibility): void {
    this.stmt(
      `INSERT INTO ws_user_watchtower_prefs (org_id, user_id, global_visibility, updated_at)
       VALUES (?, ?, ?, ?)
       ON CONFLICT(org_id, user_id) DO UPDATE SET
         global_visibility = excluded.global_visibility,
         updated_at = excluded.updated_at`,
    ).run(orgId, userId, visibility, new Date().toISOString());
  }

  // =========================================================================
  // Wave 6: Artifacts, Versions, Comments & Proactive Computer Takeovers
  // =========================================================================

  saveArtifact(artifact: WorkforceArtifact, versionRecord?: ArtifactVersion): void {
    this.transaction(() => {
      this.stmt(
        `INSERT OR REPLACE INTO ws_artifacts
         (id, org_id, channel_id, task_id, bot_id, created_by_user_id, title, kind, mime_type,
          summary, current_version, content, guardrail_triggered, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      ).run(
        artifact.id,
        artifact.orgId,
        artifact.channelId,
        artifact.taskId ?? null,
        artifact.botId,
        artifact.createdByUserId,
        artifact.title,
        artifact.kind,
        artifact.mimeType,
        artifact.summary ?? null,
        artifact.currentVersion,
        artifact.content,
        artifact.guardrailTriggered ? 1 : 0,
        artifact.createdAt,
        artifact.updatedAt,
      );
      if (versionRecord) {
        this.stmt(
          `INSERT OR REPLACE INTO ws_artifact_versions
           (id, artifact_id, version, content, change_note, created_by_id, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)`,
        ).run(
          versionRecord.id,
          versionRecord.artifactId,
          versionRecord.version,
          versionRecord.content,
          versionRecord.changeNote ?? null,
          versionRecord.createdById,
          versionRecord.createdAt,
        );
      }
    });
  }

  private mapArtifact(r: Record<string, unknown>): WorkforceArtifact {
    return {
      id: String(r.id),
      orgId: String(r.org_id),
      channelId: String(r.channel_id),
      taskId: r.task_id ? String(r.task_id) : undefined,
      botId: String(r.bot_id),
      createdByUserId: String(r.created_by_user_id),
      title: String(r.title),
      kind: String(r.kind) as WorkforceArtifact['kind'],
      mimeType: String(r.mime_type),
      summary: r.summary ? String(r.summary) : undefined,
      currentVersion: Number(r.current_version ?? 1),
      content: String(r.content),
      guardrailTriggered: Number(r.guardrail_triggered ?? 0) === 1,
      createdAt: String(r.created_at),
      updatedAt: String(r.updated_at),
    };
  }

  getArtifact(id: string, orgId?: string): WorkforceArtifact | undefined {
    const row = (
      orgId
        ? this.stmt('SELECT * FROM ws_artifacts WHERE id = ? AND org_id = ?').get(id, orgId)
        : this.stmt('SELECT * FROM ws_artifacts WHERE id = ?').get(id)
    ) as Record<string, unknown> | undefined;
    return row ? this.mapArtifact(row) : undefined;
  }

  listArtifacts(orgId: string, filter?: { channelId?: string; kind?: string; limit?: number }): WorkforceArtifact[] {
    const limit = Math.max(1, Math.min(500, filter?.limit ?? 200));
    const clauses = ['org_id = ?'];
    const params: Array<string | number> = [orgId];
    if (filter?.channelId) {
      clauses.push('channel_id = ?');
      params.push(filter.channelId);
    }
    if (filter?.kind) {
      clauses.push('kind = ?');
      params.push(filter.kind);
    }
    params.push(limit);
    const rows = this.stmt(
      `SELECT * FROM ws_artifacts WHERE ${clauses.join(' AND ')} ORDER BY updated_at DESC LIMIT ?`,
    ).all(...params) as Record<string, unknown>[];
    return rows.map((r) => this.mapArtifact(r));
  }

  listArtifactVersions(artifactId: string): ArtifactVersion[] {
    const rows = this.stmt('SELECT * FROM ws_artifact_versions WHERE artifact_id = ? ORDER BY version DESC').all(
      artifactId,
    ) as Record<string, unknown>[];
    return rows.map((r) => ({
      id: String(r.id),
      artifactId: String(r.artifact_id),
      version: Number(r.version),
      content: String(r.content),
      changeNote: r.change_note ? String(r.change_note) : undefined,
      createdById: String(r.created_by_id),
      createdAt: String(r.created_at),
    }));
  }

  saveArtifactComment(comment: ArtifactComment): void {
    this.stmt(
      `INSERT INTO ws_artifact_comments (id, artifact_id, org_id, author_user_id, author_name, content, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      comment.id,
      comment.artifactId,
      comment.orgId,
      comment.authorUserId,
      comment.authorName,
      comment.content,
      comment.createdAt,
    );
  }

  listArtifactComments(artifactId: string): ArtifactComment[] {
    const rows = this.stmt('SELECT * FROM ws_artifact_comments WHERE artifact_id = ? ORDER BY created_at ASC').all(
      artifactId,
    ) as Record<string, unknown>[];
    return rows.map((r) => ({
      id: String(r.id),
      artifactId: String(r.artifact_id),
      orgId: String(r.org_id),
      authorUserId: String(r.author_user_id),
      authorName: String(r.author_name),
      content: String(r.content),
      createdAt: String(r.created_at),
    }));
  }

  saveComputerTakeoverRequest(req: ComputerTakeoverRequest): void {
    this.stmt(
      `INSERT OR REPLACE INTO ws_computer_takeover_requests
       (id, org_id, channel_id, bot_id, scope_key, actor_user_id, reason, url, status, resolved_by_user_id, resolved_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      req.id,
      req.orgId,
      req.channelId,
      req.botId,
      req.scopeKey,
      req.actorUserId,
      req.reason,
      req.url ?? null,
      req.status,
      req.resolvedByUserId ?? null,
      req.resolvedAt ?? null,
      req.createdAt,
    );
  }

  private mapTakeoverRequest(r: Record<string, unknown>): ComputerTakeoverRequest {
    return {
      id: String(r.id),
      orgId: String(r.org_id),
      channelId: String(r.channel_id),
      botId: String(r.bot_id),
      scopeKey: String(r.scope_key),
      actorUserId: String(r.actor_user_id),
      reason: String(r.reason),
      url: r.url ? String(r.url) : undefined,
      status: String(r.status) as ComputerTakeoverRequest['status'],
      resolvedByUserId: r.resolved_by_user_id ? String(r.resolved_by_user_id) : undefined,
      resolvedAt: r.resolved_at ? String(r.resolved_at) : undefined,
      createdAt: String(r.created_at),
    };
  }

  getComputerTakeoverRequest(id: string, orgId?: string): ComputerTakeoverRequest | undefined {
    const row = (
      orgId
        ? this.stmt('SELECT * FROM ws_computer_takeover_requests WHERE id = ? AND org_id = ?').get(id, orgId)
        : this.stmt('SELECT * FROM ws_computer_takeover_requests WHERE id = ?').get(id)
    ) as Record<string, unknown> | undefined;
    return row ? this.mapTakeoverRequest(row) : undefined;
  }

  listComputerTakeoverRequests(
    orgId: string,
    filter?: { channelId?: string; status?: ComputerTakeoverRequest['status'] },
  ): ComputerTakeoverRequest[] {
    let rows: Record<string, unknown>[];
    if (filter?.channelId && filter?.status) {
      rows = this.stmt(
        'SELECT * FROM ws_computer_takeover_requests WHERE org_id = ? AND channel_id = ? AND status = ? ORDER BY created_at DESC',
      ).all(orgId, filter.channelId, filter.status) as Record<string, unknown>[];
    } else if (filter?.status) {
      rows = this.stmt(
        'SELECT * FROM ws_computer_takeover_requests WHERE org_id = ? AND status = ? ORDER BY created_at DESC',
      ).all(orgId, filter.status) as Record<string, unknown>[];
    } else if (filter?.channelId) {
      rows = this.stmt(
        'SELECT * FROM ws_computer_takeover_requests WHERE org_id = ? AND channel_id = ? ORDER BY created_at DESC',
      ).all(orgId, filter.channelId) as Record<string, unknown>[];
    } else {
      rows = this.stmt(
        'SELECT * FROM ws_computer_takeover_requests WHERE org_id = ? ORDER BY created_at DESC LIMIT 200',
      ).all(orgId) as Record<string, unknown>[];
    }
    return rows.map((r) => this.mapTakeoverRequest(r));
  }

  // =========================================================================
  // Wave 7: Skills Registry & Zero-Exposure Browser Login Vault
  // =========================================================================

  saveSkill(skill: WorkforceSkill): void {
    this.stmt(
      `INSERT OR REPLACE INTO ws_skills
       (id, org_id, slug, name, description, scope, owner_user_id, bot_id, instructions, status, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      skill.id,
      skill.orgId,
      skill.slug,
      skill.name,
      skill.description,
      skill.scope,
      skill.ownerUserId,
      skill.botId ?? null,
      skill.instructions,
      skill.status,
      skill.createdAt,
      skill.updatedAt,
    );
  }

  private mapSkill(r: Record<string, unknown>): WorkforceSkill {
    return {
      id: String(r.id),
      orgId: String(r.org_id),
      slug: String(r.slug),
      name: String(r.name),
      description: String(r.description),
      scope: String(r.scope) as WorkforceSkill['scope'],
      ownerUserId: String(r.owner_user_id),
      botId: r.bot_id ? String(r.bot_id) : undefined,
      instructions: String(r.instructions),
      status: String(r.status) as WorkforceSkill['status'],
      createdAt: String(r.created_at),
      updatedAt: String(r.updated_at),
    };
  }

  getSkill(id: string, orgId?: string): WorkforceSkill | undefined {
    const row = (
      orgId
        ? this.stmt('SELECT * FROM ws_skills WHERE id = ? AND org_id = ?').get(id, orgId)
        : this.stmt('SELECT * FROM ws_skills WHERE id = ?').get(id)
    ) as Record<string, unknown> | undefined;
    return row ? this.mapSkill(row) : undefined;
  }

  getSkillBySlug(orgId: string, slug: string): WorkforceSkill | undefined {
    const row = this.stmt('SELECT * FROM ws_skills WHERE org_id = ? AND slug = ?').get(orgId, slug) as
      | Record<string, unknown>
      | undefined;
    return row ? this.mapSkill(row) : undefined;
  }

  listSkills(orgId: string): WorkforceSkill[] {
    const rows = this.stmt('SELECT * FROM ws_skills WHERE org_id = ? ORDER BY slug ASC').all(orgId) as Record<
      string,
      unknown
    >[];
    return rows.map((r) => this.mapSkill(r));
  }

  deleteSkill(orgId: string, id: string): boolean {
    const info = this.stmt('DELETE FROM ws_skills WHERE org_id = ? AND id = ?').run(orgId, id);
    return Number(info.changes) > 0;
  }

  saveBrowserLogin(entry: BrowserLoginEntry): void {
    this.stmt(
      `INSERT OR REPLACE INTO ws_browser_logins
       (id, org_id, owner_user_id, bot_id, label, hostname, username, secret_ref, username_selector, password_selector, submit_selector, created_at, last_used_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      entry.id,
      entry.orgId,
      entry.ownerUserId,
      entry.botId ?? null,
      entry.label,
      entry.hostname,
      entry.username,
      entry.secretRef,
      entry.usernameSelector,
      entry.passwordSelector,
      entry.submitSelector ?? null,
      entry.createdAt,
      entry.lastUsedAt ?? null,
    );
  }

  private mapBrowserLogin(r: Record<string, unknown>): BrowserLoginEntry {
    return {
      id: String(r.id),
      orgId: String(r.org_id),
      ownerUserId: String(r.owner_user_id),
      botId: r.bot_id ? String(r.bot_id) : undefined,
      label: String(r.label),
      hostname: String(r.hostname),
      username: String(r.username),
      secretRef: String(r.secret_ref),
      usernameSelector: String(r.username_selector),
      passwordSelector: String(r.password_selector),
      submitSelector: r.submit_selector ? String(r.submit_selector) : undefined,
      createdAt: String(r.created_at),
      lastUsedAt: r.last_used_at ? String(r.last_used_at) : undefined,
    };
  }

  getBrowserLogin(id: string, orgId?: string): BrowserLoginEntry | undefined {
    const row = (
      orgId
        ? this.stmt('SELECT * FROM ws_browser_logins WHERE id = ? AND org_id = ?').get(id, orgId)
        : this.stmt('SELECT * FROM ws_browser_logins WHERE id = ?').get(id)
    ) as Record<string, unknown> | undefined;
    return row ? this.mapBrowserLogin(row) : undefined;
  }

  listBrowserLogins(orgId: string): BrowserLoginEntry[] {
    const rows = this.stmt('SELECT * FROM ws_browser_logins WHERE org_id = ? ORDER BY created_at DESC').all(
      orgId,
    ) as Record<string, unknown>[];
    return rows.map((r) => this.mapBrowserLogin(r));
  }

  deleteBrowserLogin(orgId: string, id: string): boolean {
    const info = this.stmt('DELETE FROM ws_browser_logins WHERE org_id = ? AND id = ?').run(orgId, id);
    return Number(info.changes) > 0;
  }
}



