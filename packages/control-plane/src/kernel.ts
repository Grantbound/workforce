import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import {
  GRANTBOUND_SQLITE_SCHEMA,
  SqliteGrantboundPersistence,
  defineCapability,
  denyByDefault,
  openNodeSqlite,
  type Capability,
  type DelegationGrant,
  type Grantbound,
  type NodeSqliteHandle,
  type PolicyBatchOperation,
  type PolicyInput,
  type Receipt,
  type Resource,
  type Subject,
} from '@grantbound/core';
import type { ComputerSupervisor } from '@grantbound/workforce-computer-supervisor';
import { invokeCustomMcpTool, type ConnectorRegistry, type KmsSecretBroker } from '@grantbound/workforce-connectors';
import { assertSafeOutboundUrl } from '@grantbound/workforce-model-router';
import type { BotWorkspaceSandbox } from './sandbox.js';
import type { WorkforceTracer } from './observability.js';
import {
  fetchMailViaImap,
  loadImapConfigFromEnv,
  loadSmtpConfigFromEnv,
  sendMailViaSmtp,
} from './mail.js';
import type {
  BotProfile,
  BotShare,
  Channel,
  CredentialKind,
  EffectiveCapabilityDecision,
  EffectivePermissionReport,
  InitiatorKind,
  PendingApproval,
  SignedRunAssertion,
  WorkforceUser,
} from './types.js';

export interface HandoffCapabilityHandlers {
  executeHandoff: (input: {
    channelId: string;
    fromBotId: string;
    targetBot: string;
    actorUserId: string;
    objective: string;
    constraints: string[];
    expectedOutput: string;
    externalInputGuardrail: boolean;
  }) => Promise<Record<string, unknown>>;
  askHuman: (input: {
    channelId: string;
    botId: string;
    actorUserId: string;
    question: string;
    reason: string;
    title?: string;
    options?: Array<{ id: string; label: string; description?: string; recommended?: boolean }>;
    allowFreeform?: boolean;
    taskId?: string;
    runId?: string;
  }) => Record<string, unknown>;
}

export interface TaskCapabilityHandlers {
  createTask: (input: {
    channelId: string;
    botId: string;
    actorUserId: string;
    title: string;
    objective: string;
    planSummary?: string;
    requirePlanApproval?: boolean;
    steps: Array<{
      title: string;
      description?: string;
      assigneeType?: 'lead' | 'subagent';
      assigneeLabel?: string;
    }>;
  }) => Record<string, unknown>;
  updateTaskStep: (input: {
    taskId: string;
    stepId: string;
    status: 'pending' | 'running' | 'needs_review' | 'completed' | 'failed' | 'stopped';
    summary?: string;
    expectedChannelId?: string;
  }) => Record<string, unknown>;
  runSubagents: (input: {
    parentRunId: string;
    channelId: string;
    botId: string;
    actorUserId: string;
    initiatorKind: InitiatorKind;
    credentialKind: CredentialKind;
    externalInputGuardrail: boolean;
    taskId?: string;
    includeReviewer?: boolean;
    subagents: Array<{
      name: string;
      objective: string;
      role?: 'worker' | 'reviewer';
      requestedCapabilities?: string[];
      taskStepId?: string;
    }>;
  }) => Promise<Record<string, unknown>>;
}

export interface ArtifactCapabilityHandlers {
  createArtifact: (input: {
    channelId: string;
    botId: string;
    actorUserId: string;
    taskId?: string;
    title: string;
    kind: string;
    content: string;
    summary?: string;
    guardrailTriggered: boolean;
  }) => Record<string, unknown>;
  updateArtifact: (input: {
    artifactId: string;
    actorId: string;
    content: string;
    changeNote?: string;
    title?: string;
    summary?: string;
    expectedChannelId?: string;
  }) => Record<string, unknown>;
  exportArtifact: (input: {
    artifactId: string;
    actorUserId: string;
    format: string;
  }) => Record<string, unknown>;
  requestComputerHuman: (input: {
    channelId: string;
    botId: string;
    scopeKey: string;
    actorUserId: string;
    reason: string;
    url?: string;
  }) => Record<string, unknown>;
}

export interface EcosystemCapabilityHandlers {
  proposeSkill: (input: {
    slug: string;
    name: string;
    description: string;
    instructions: string;
    scope: 'personal' | 'bot' | 'org';
    botId: string;
    actorUserId: string;
  }) => Record<string, unknown>;
  fillBrowserLogin: (input: {
    loginId: string;
    botId: string;
    scopeKey: string;
    actorUserId: string;
  }) => Promise<Record<string, unknown>>;
}

export interface SetupCapabilityHandlers {
  createBot: (input: {
    name: string;
    rolePrompt: string;
    egressPolicy?: 'deny_all' | 'allowlist_only' | 'internal_only';
    egressAllowlist?: string[];
    dailyBudgetUsd?: number;
    ownerUserId: string;
  }) => Record<string, unknown>;
  createChannel: (input: {
    name: string;
    kind?: 'direct' | 'group_multi_bot';
    createdByUserId: string;
    botIds?: string[];
  }) => Record<string, unknown>;
  createRoutine: (input: {
    name: string;
    botId?: string;
    channelId?: string;
    intervalMinutes?: number;
    cronExpression?: string;
    timezone?: string;
    prompt: string;
    maxDailyUsd?: number;
    actorUserId?: string;
  }) => Record<string, unknown>;
  registerMcp: (input: {
    id: string;
    name: string;
    baseUrl: string;
    authMode?: 'user_oauth_obo' | 'shared_service_account' | 'mtls';
    actorUserId?: string;
  }) => Record<string, unknown>;
  addUser: (input: {
    displayName: string;
    email: string;
    role?: 'owner' | 'admin' | 'security_admin' | 'auditor' | 'team_admin' | 'member' | 'viewer';
    actorUserId?: string;
  }) => Record<string, unknown>;
}

export type WorkforceAdminReadAction =
  | 'list_users'
  | 'list_teams'
  | 'list_bots'
  | 'list_channels'
  | 'list_routines'
  | 'list_connectors'
  | 'list_bridges'
  | 'list_models';

export type WorkforceAdminRoutineAction =
  | 'add_member'
  | 'create_team'
  | 'update_team'
  | 'create_bot'
  | 'update_bot'
  | 'share_bot'
  | 'unshare_bot'
  | 'create_channel'
  | 'update_channel'
  | 'create_routine'
  | 'update_routine'
  | 'set_routine_enabled'
  | 'grant_connector'
  | 'revoke_connector'
  | 'toggle_bridge';

export type WorkforceAdminHighRiskAction =
  | 'add_privileged_user'
  | 'update_user_roles'
  | 'set_user_active'
  | 'revoke_user_sessions'
  | 'delete_team'
  | 'update_bot_security'
  | 'share_bot_org'
  | 'grant_connector_enable'
  | 'register_mcp'
  | 'configure_bridge'
  | 'pause_bot'
  | 'resume_bot'
  | 'delete_bot'
  | 'update_channel_policy'
  | 'delete_channel'
  | 'delete_routine'
  | 'delete_bridge';

export interface WorkforceAdminHandlers {
  canActorPerform: (input: {
    actorUserId: string;
    tier: 'read' | 'routine' | 'high_risk';
    action: string;
    params?: Record<string, unknown>;
  }) => { allowed: boolean; reason: string };
  executeRead: (input: {
    actorUserId: string;
    action: WorkforceAdminReadAction;
    params?: Record<string, unknown>;
  }) => Record<string, unknown>;
  executeRoutine: (input: {
    actorUserId: string;
    action: WorkforceAdminRoutineAction;
    params?: Record<string, unknown>;
  }) => Record<string, unknown>;
  executeHighRisk: (input: {
    actorUserId: string;
    action: WorkforceAdminHighRiskAction;
    params?: Record<string, unknown>;
  }) => Promise<Record<string, unknown>> | Record<string, unknown>;
}

export interface MemoryCapabilityHandlers {
  proposeMemory: (input: {
    botId: string;
    channelId: string;
    actorUserId: string;
    scope: 'personal' | 'channel' | 'org';
    content: string;
    runId?: string;
  }) => Record<string, unknown>;
}

export interface KernelOptions {
  grantboundDbPath: string;
  confirmationKey?: string;
  assertionSigningKey?: string;
  sandbox: BotWorkspaceSandbox;
  supervisor?: ComputerSupervisor;
  connectors?: ConnectorRegistry;
  vault?: KmsSecretBroker;
  setupHandlers?: SetupCapabilityHandlers;
  handoffHandlers?: HandoffCapabilityHandlers;
  adminHandlers?: WorkforceAdminHandlers;
  memoryHandlers?: MemoryCapabilityHandlers;
  taskHandlers?: TaskCapabilityHandlers;
  artifactHandlers?: ArtifactCapabilityHandlers;
  ecosystemHandlers?: EcosystemCapabilityHandlers;
  allowSimulated?: boolean;
  tracer?: WorkforceTracer;
}

export interface PolicyMatrixRow {
  botId: string;
  botName: string;
  capability: string;
  resource: string;
  risk: string;
  mode: 'allow' | 'prepare_confirm' | 'guardrail_escalated' | 'denied';
  guardrailProtected: boolean;
}

export interface PolicySimulationResult {
  botId: string;
  capability: string;
  initiatorKind: InitiatorKind;
  externalInputGuardrail: boolean;
  effect: 'allow' | 'deny';
  requiresHumanApproval: boolean;
  unattendedHalted: boolean;
  reasonCode: string;
  matchedObligations: string[];
}

export const WORKFORCE_MANAGE_BUNDLE_ID = 'workforce_manage' as const;

export const WORKFORCE_ADMIN_CAPABILITY_IDS = [
  'workforce_admin_read',
  'workforce_admin_routine',
  'workforce_admin_high_risk',
] as const;

export const CORE_CAPABILITY_IDS = [
  'workspace_list',
  'workspace_grep',
  'workspace_read',
  'workspace_write',
  'workspace_edit',
  'workspace_delete',
  'external_inbox_read',
  'mail_send',
  'computer_navigate',
  'computer_shell',
  'computer_terminal_open',
  'computer_terminal_write',
  'computer_terminal_read',
  'computer_terminal_list',
  'computer_terminal_close',
  'computer_request_human',
  'connector_search_tools',
  'connector_invoke',
  'bot_handoff',
  'human_ask',
  'propose_memory',
  'task_create',
  'task_step_update',
  'subagent_run',
  'artifact_create',
  'artifact_update',
  'artifact_export',
  'skill_propose',
  'vault_browser_fill',
] as const;

export const SETUP_CAPABILITY_IDS = [
  'workforce_create_bot',
  'workforce_create_channel',
  'workforce_create_routine',
  'workforce_register_mcp',
  'workforce_add_user',
] as const;

export const CONTROL_PLANE_ADMIN_ACTIONS = [
  'cp.admin.users',
  'cp.admin.kill_org',
  'cp.admin.resume_all',
  'cp.admin.models',
  'cp.admin.bridges',
  'cp.admin.idp',
  'cp.admin.backup',
  'cp.admin.audit_export',
  'cp.admin.connectors_approve',
  'cp.admin.connectors_mcp',
  'cp.admin.setup_architect',
] as const;

export const CONTROL_PLANE_OWNER_ACTIONS = [
  'cp.owner.bot_manage',
  'cp.owner.channel_manage',
  'cp.owner.memory_review',
  'cp.owner.checkpoint_revert',
  'cp.owner.kill_bot',
  'cp.owner.routine_manage',
  'cp.owner.connector_grant',
] as const;

const GUARDRAIL_ESCALATED_CAPS = new Set([
  'workspace_write',
  'workspace_edit',
  'workspace_delete',
  'mail_send',
  'computer_navigate',
  'computer_shell',
  'computer_terminal_open',
  'computer_terminal_write',
  'computer_terminal_close',
  'connector_invoke',
  'bot_handoff',
  'subagent_run',
  'propose_memory',
  'artifact_create',
  'artifact_update',
  'skill_propose',
  'vault_browser_fill',
  'workforce_admin_routine',
  'workforce_admin_high_risk',
  ...SETUP_CAPABILITY_IDS,
]);

export interface GrantboundSqliteMigrationResult {
  hasLegacyDuplicateReceiptSeq: boolean;
}

const GB_RECEIPTS_SEQ_UNIQUE_RE = /create\s+unique\s+index\s+if\s+not\s+exists\s+gb_receipts_seq_unique\b[^;]*;?/gi;

function resolveGrantboundSqliteSchema(skipUniqueSeqIndex: boolean): string {
  return skipUniqueSeqIndex
    ? GRANTBOUND_SQLITE_SCHEMA.replace(GB_RECEIPTS_SEQ_UNIQUE_RE, '')
    : GRANTBOUND_SQLITE_SCHEMA;
}

/**
 * Synchronously upgrades an existing 0.2.0/0.3.0/0.4.0/pre-0.5.0 `@grantbound/core` SQLite database
 * in place to the v0.5.0 schema (including `gb_receipts_seq_unique`) before `GrantboundKernel`
 * registers capabilities. Mirrors `@grantbound/core`'s `migrateSqliteGrantboundSchema` so existing
 * `~/.grantbound-workforce` data directories upgrade seamlessly with zero receipt loss or startup SQL errors.
 */
export function migrateGrantboundSqliteSchemaSync(dbPath: string): GrantboundSqliteMigrationResult {
  const db = new DatabaseSync(dbPath);
  let hasLegacyDuplicateReceiptSeq = false;
  try {
    db.exec('pragma busy_timeout = 5000;');

    const hasTable = (name: string): boolean => {
      const row = db
        .prepare("select name from sqlite_master where type = 'table' and name = ?")
        .get(name) as { name?: string } | undefined;
      return Boolean(row?.name);
    };
    const tableColumns = (name: string): Map<string, { name: string; notnull: number }> => {
      const rows = db.prepare(`pragma table_info(${name})`).all() as Array<{ name: string; notnull: number }>;
      const map = new Map<string, { name: string; notnull: number }>();
      for (const r of rows) map.set(r.name, r);
      return map;
    };

    db.exec('BEGIN IMMEDIATE');
    try {
      db.exec(`
        create table if not exists gb_subjects (
          id text primary key,
          subject_type text not null,
          authenticated integer not null default 1,
          attributes text not null default '{}',
          created_at text not null default (datetime('now'))
        );
        insert or ignore into gb_subjects (id, subject_type, authenticated, attributes)
        values ('anonymous', 'service', 0, '{}');
      `);

      if (hasTable('gb_resources')) {
        const resCols = tableColumns('gb_resources');
        if (!resCols.has('description')) db.exec('alter table gb_resources add column description text');
        if (!resCols.has('provenance_tags')) db.exec('alter table gb_resources add column provenance_tags text');
      }

      if (hasTable('gb_delegation_grants')) {
        const delCols = tableColumns('gb_delegation_grants');
        if (!delCols.has('parent_grant_id')) db.exec('alter table gb_delegation_grants add column parent_grant_id text');
        if (!delCols.has('max_depth')) {
          db.exec('alter table gb_delegation_grants add column max_depth integer not null default 0');
        }
        if (!delCols.has('from_subject_json')) {
          db.exec('alter table gb_delegation_grants add column from_subject_json text');
        }
        if (!delCols.has('to_subject_json')) {
          db.exec('alter table gb_delegation_grants add column to_subject_json text');
        }
        if (!delCols.has('obligations')) db.exec('alter table gb_delegation_grants add column obligations text');
        if (!delCols.has('provenance_json')) db.exec('alter table gb_delegation_grants add column provenance_json text');
        db.exec(
          'create index if not exists gb_grants_recipient_expiry on gb_delegation_grants(to_subject_id, expires_at)',
        );
        db.exec(
          'create index if not exists gb_grants_parent on gb_delegation_grants(parent_grant_id) where parent_grant_id is not null',
        );
      }

      if (hasTable('gb_policies')) {
        const polCols = tableColumns('gb_policies');
        if (!polCols.has('resource_json')) db.exec('alter table gb_policies add column resource_json text');
        if (!polCols.has('system')) db.exec('alter table gb_policies add column system integer not null default 0');
        if (!polCols.has('valid_during_starts_at')) {
          db.exec('alter table gb_policies add column valid_during_starts_at text');
        }
        if (!polCols.has('valid_during_ends_at')) {
          db.exec('alter table gb_policies add column valid_during_ends_at text');
        }
      }

      if (hasTable('gb_receipts')) {
        const cols = tableColumns('gb_receipts');
        const inputHash = cols.get('input_hash');
        const rebuild = Boolean(inputHash && Number(inputHash.notnull) === 1);
        const col = (name: string, fallback = 'null') => (cols.has(name) ? name : fallback);
        if (rebuild) {
          db.exec(`
            insert or ignore into gb_subjects (id, subject_type, authenticated, attributes)
            select distinct actor_id,
              case when actor_type = 'anonymous' then 'service' else actor_type end,
              case when actor_type = 'anonymous' then 0 else 1 end,
              '{}'
            from gb_receipts;
          `);
          db.exec(`
            drop table if exists gb_receipts__v7;
            create table gb_receipts__v7 (
              id text primary key,
              request_id text not null,
              status text not null,
              actor_id text not null references gb_subjects(id),
              actor_type text not null,
              on_behalf_of text,
              delegation_chain text,
              approved_by text,
              provenance text,
              capability_id text not null,
              operation text,
              resource_refs text,
              input_hash text,
              decision text not null,
              confirmation text,
              result_summary text,
              reversible_by text,
              reversed_at text,
              scrubbed integer not null default 0,
              seq integer,
              prev_hash text,
              content_hash text,
              event_hash text,
              signature text,
              created_at text not null
            );
            insert into gb_receipts__v7 (
              id, request_id, status, actor_id, actor_type,
              on_behalf_of, delegation_chain, approved_by, provenance,
              capability_id, operation, resource_refs, input_hash, decision, confirmation, result_summary,
              reversible_by, reversed_at, scrubbed, seq, prev_hash, content_hash, event_hash, signature, created_at
            )
            select
              id, request_id, status, actor_id, actor_type,
              ${col('on_behalf_of')}, ${col('delegation_chain')}, ${col('approved_by')}, ${col('provenance')},
              capability_id, ${col('operation')}, ${col('resource_refs')}, input_hash, decision, ${col('confirmation')}, result_summary,
              ${col('reversible_by')}, ${col('reversed_at')}, ${col('scrubbed', '0')}, ${col('seq')}, ${col('prev_hash')}, ${col('content_hash')}, ${col('event_hash')}, ${col('signature')}, created_at
            from gb_receipts;
            drop table gb_receipts;
            alter table gb_receipts__v7 rename to gb_receipts;
          `);
        } else {
          if (!cols.has('operation')) db.exec('alter table gb_receipts add column operation text');
          if (!cols.has('resource_refs')) db.exec('alter table gb_receipts add column resource_refs text');
          if (!cols.has('on_behalf_of')) db.exec('alter table gb_receipts add column on_behalf_of text');
          if (!cols.has('delegation_chain')) db.exec('alter table gb_receipts add column delegation_chain text');
          if (!cols.has('approved_by')) db.exec('alter table gb_receipts add column approved_by text');
          if (!cols.has('provenance')) db.exec('alter table gb_receipts add column provenance text');
          if (!cols.has('confirmation')) db.exec('alter table gb_receipts add column confirmation text');
          if (!cols.has('reversible_by')) db.exec('alter table gb_receipts add column reversible_by text');
          if (!cols.has('reversed_at')) db.exec('alter table gb_receipts add column reversed_at text');
          if (!cols.has('scrubbed')) db.exec('alter table gb_receipts add column scrubbed integer not null default 0');
          if (!cols.has('seq')) db.exec('alter table gb_receipts add column seq integer');
          if (!cols.has('prev_hash')) db.exec('alter table gb_receipts add column prev_hash text');
          if (!cols.has('content_hash')) db.exec('alter table gb_receipts add column content_hash text');
          if (!cols.has('event_hash')) db.exec('alter table gb_receipts add column event_hash text');
          if (!cols.has('signature')) db.exec('alter table gb_receipts add column signature text');
        }
        db.exec(`
          update gb_receipts set operation = 'execute' where operation is null or operation = '';
          create index if not exists gb_receipts_actor_time on gb_receipts(actor_id, created_at desc);
          create index if not exists gb_receipts_capability_time on gb_receipts(capability_id, created_at desc);
          create index if not exists gb_receipts_request on gb_receipts(request_id);
        `);
        const dupRow = db
          .prepare(
            'select count(*) as dups from (select seq from gb_receipts where seq is not null group by seq having count(*) > 1)',
          )
          .get() as { dups?: number | bigint } | undefined;
        if (Number(dupRow?.dups ?? 0) === 0) {
          db.exec('create unique index if not exists gb_receipts_seq_unique on gb_receipts(seq) where seq is not null;');
        } else {
          hasLegacyDuplicateReceiptSeq = true;
        }
      }

      if (hasTable('gb_prepared_actions')) {
        db.exec('create index if not exists gb_prepared_input_hash on gb_prepared_actions(input_hash)');
      }

      // Apply any remaining v0.7 tables/indexes (including gb_quotas) after legacy columns are in place.
      db.exec(resolveGrantboundSqliteSchema(hasLegacyDuplicateReceiptSeq));

      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
  } finally {
    db.close();
  }
  return { hasLegacyDuplicateReceiptSeq };
}

/**
 * Grantbound Security Kernel for Grantbound Workforce.
 * Every capability discovery, policy evaluation, Priority-50 external-input guardrail check,
 * HMAC-bound prepare()/execute() confirmation, delegation grant, and receipt flows through `@grantbound/core`.
 */
export class GrantboundKernel {
  readonly gb: Grantbound;
  readonly persistence: SqliteGrantboundPersistence;
  private readonly sqliteHandle: NodeSqliteHandle;
  private readonly assertionSigningKey: string;
  private readonly sandbox: BotWorkspaceSandbox;
  private readonly supervisor?: ComputerSupervisor;
  private readonly connectors?: ConnectorRegistry;
  private readonly vault?: KmsSecretBroker;
  private readonly setupHandlers?: SetupCapabilityHandlers;
  private readonly handoffHandlers?: HandoffCapabilityHandlers;
  readonly adminHandlers?: WorkforceAdminHandlers;
  private readonly memoryHandlers?: MemoryCapabilityHandlers;
  private readonly taskHandlers?: TaskCapabilityHandlers;
  private readonly artifactHandlers?: ArtifactCapabilityHandlers;
  private readonly ecosystemHandlers?: EcosystemCapabilityHandlers;
  private readonly allowSimulated: boolean;
  private readonly tracer?: WorkforceTracer;
  private readonly pendingDataReads = new Map<string, () => Promise<unknown[]> | unknown[]>();

  constructor(options: KernelOptions) {
    this.sandbox = options.sandbox;
    this.supervisor = options.supervisor;
    this.connectors = options.connectors;
    this.vault = options.vault;
    this.setupHandlers = options.setupHandlers;
    this.handoffHandlers = options.handoffHandlers;
    this.adminHandlers = options.adminHandlers;
    this.memoryHandlers = options.memoryHandlers;
    this.taskHandlers = options.taskHandlers;
    this.artifactHandlers = options.artifactHandlers;
    this.ecosystemHandlers = options.ecosystemHandlers;
    this.allowSimulated = options.allowSimulated ?? (process.env.GRANTBOUND_ALLOW_SIMULATED !== 'false');
    this.tracer = options.tracer;
    const confirmationKey = options.confirmationKey ?? randomBytes(32).toString('hex');
    this.assertionSigningKey = options.assertionSigningKey ?? randomBytes(32).toString('hex');

    const migration =
      options.grantboundDbPath !== ':memory:'
        ? migrateGrantboundSqliteSchemaSync(options.grantboundDbPath)
        : { hasLegacyDuplicateReceiptSeq: false };
    if (migration.hasLegacyDuplicateReceiptSeq) {
      console.warn(
        '[grantbound-workforce] Legacy gb_receipts contains duplicate seq values from a prior version; preserving all rows and skipping gb_receipts_seq_unique index creation.',
      );
    }
    this.sqliteHandle = openNodeSqlite(options.grantboundDbPath === ':memory:' ? undefined : options.grantboundDbPath);
    this.sqliteHandle.exec(resolveGrantboundSqliteSchema(migration.hasLegacyDuplicateReceiptSeq));
    this.persistence = new SqliteGrantboundPersistence(this.sqliteHandle.client);
    this.gb = denyByDefault({
      persistence: this.persistence,
      confirmationKey,
      maxCustomPolicyPriority: 49,
      persistPolicies: false,
    });
    this.registerCoreCapabilities();
  }

  checkpointWal(): void {
    try {
      this.sqliteHandle.exec('PRAGMA wal_checkpoint(TRUNCATE)');
    } catch {
      // Ignore on :memory: databases or read-only handles
    }
  }

  close(): void {
    this.sqliteHandle.close();
  }

  private registerCoreCapabilities(): void {
    const caps: Capability[] = [
      defineCapability({
        id: 'workspace_list',
        version: '1.0',
        schema: { type: 'object' },
        operation: 'execute',
        description: 'List files inside the isolated per-(bot, scope) workspace sandbox (read-only).',
        inputSchema: {
          type: 'object',
          properties: { dir: { type: 'string', description: 'Optional relative subdirectory.' } },
        },
        outputSchema: { type: 'object', properties: { files: { type: 'array' } } },
        sensitivity: 'confidential',
        sideEffects: [],
        risk: 'low',
        confirmation: 'none',
        idempotency: 'supported',
        reversibility: 'reversible',
        handler: async (input, ctx) => {
          const { dir } = (input && typeof input === 'object' ? input : {}) as { dir?: string };
          const botId = String(ctx.botId ?? 'default');
          const scopeKey = String(ctx.sandboxScope ?? 'default');
          return { dir: dir ?? '', files: this.sandbox.listFiles(botId, scopeKey, dir ?? '') };
        },
      }),
      defineCapability({
        id: 'workspace_grep',
        version: '1.0',
        schema: { type: 'object' },
        operation: 'execute',
        description: 'Search text or safe regex patterns across files in the isolated workspace sandbox (read-only).',
        inputSchema: {
          type: 'object',
          required: ['query'],
          properties: {
            query: { type: 'string' },
            dir: { type: 'string' },
            isRegex: { type: 'boolean' },
            caseSensitive: { type: 'boolean' },
            maxMatches: { type: 'number' },
          },
        },
        outputSchema: { type: 'object', properties: { matches: { type: 'array' } } },
        sensitivity: 'confidential',
        sideEffects: [],
        risk: 'low',
        confirmation: 'none',
        idempotency: 'supported',
        reversibility: 'reversible',
        handler: async (input, ctx) => {
          const { query, dir, isRegex, caseSensitive, maxMatches } = input as {
            query: string;
            dir?: string;
            isRegex?: boolean;
            caseSensitive?: boolean;
            maxMatches?: number;
          };
          const botId = String(ctx.botId ?? 'default');
          const scopeKey = String(ctx.sandboxScope ?? 'default');
          return {
            query,
            matches: this.sandbox.grepFiles(botId, scopeKey, query, { dir, isRegex, caseSensitive, maxMatches }),
          };
        },
      }),
      defineCapability({
        id: 'workspace_read',
        version: '1.0',
        schema: { type: 'object' },
        operation: 'execute',
        description: 'Read a file from the isolated per-(bot, user) workspace sandbox.',
        inputSchema: { type: 'object', required: ['path'], properties: { path: { type: 'string' } } },
        outputSchema: { type: 'object', properties: { content: { type: 'string' } } },
        sensitivity: 'confidential',
        sideEffects: [],
        risk: 'low',
        confirmation: 'none',
        idempotency: 'supported',
        reversibility: 'reversible',
        handler: async (input, ctx) => {
          const { path } = input as { path: string };
          const botId = String(ctx.botId ?? 'default');
          const scopeKey = String(ctx.sandboxScope ?? 'default');
          return { path, content: this.sandbox.readFile(botId, scopeKey, path) };
        },
      }),
      defineCapability({
        id: 'workspace_write',
        version: '1.0',
        schema: { type: 'object' },
        operation: 'execute',
        description: 'Write a file inside the isolated workspace sandbox with an automatic pre-write checkpoint.',
        inputSchema: {
          type: 'object',
          required: ['path', 'content'],
          properties: { path: { type: 'string' }, content: { type: 'string' } },
        },
        outputSchema: { type: 'object', properties: { path: { type: 'string' }, checkpointId: { type: 'string' } } },
        sensitivity: 'confidential',
        sideEffects: ['state_mutation'],
        risk: 'medium',
        confirmation: 'none',
        idempotency: 'supported',
        reversibility: 'reversible',
        reverseCapability: 'workspace_revert_checkpoint',
        handler: async (input, ctx) => {
          const { path, content } = input as { path: string; content: string };
          const botId = String(ctx.botId ?? 'default');
          const scopeKey = String(ctx.sandboxScope ?? 'default');
          return this.sandbox.writeFile(botId, scopeKey, path, content);
        },
      }),
      defineCapability({
        id: 'workspace_edit',
        version: '1.0',
        schema: { type: 'object' },
        operation: 'execute',
        description: 'Apply a targeted find-and-replace patch to an existing file in the isolated workspace sandbox with an automatic reversible checkpoint.',
        inputSchema: {
          type: 'object',
          required: ['path', 'oldText', 'newText'],
          properties: {
            path: { type: 'string' },
            oldText: { type: 'string' },
            newText: { type: 'string' },
            replaceAll: { type: 'boolean' },
          },
        },
        outputSchema: {
          type: 'object',
          properties: { path: { type: 'string' }, replacements: { type: 'number' }, checkpointId: { type: 'string' } },
        },
        sensitivity: 'confidential',
        sideEffects: ['state_mutation'],
        risk: 'medium',
        confirmation: 'none',
        idempotency: 'supported',
        reversibility: 'reversible',
        reverseCapability: 'workspace_revert_checkpoint',
        handler: async (input, ctx) => {
          const { path, oldText, newText, replaceAll } = input as {
            path: string;
            oldText: string;
            newText: string;
            replaceAll?: boolean;
          };
          const botId = String(ctx.botId ?? 'default');
          const scopeKey = String(ctx.sandboxScope ?? 'default');
          return this.sandbox.editFile(botId, scopeKey, path, oldText, newText, { replaceAll });
        },
      }),
      defineCapability({
        id: 'workspace_delete',
        version: '1.0',
        schema: { type: 'object' },
        operation: 'execute',
        description: 'Soft-delete a file into versioned .grantbound-trash with a reversible checkpoint.',
        inputSchema: { type: 'object', required: ['path'], properties: { path: { type: 'string' } } },
        outputSchema: {
          type: 'object',
          properties: { path: { type: 'string' }, trashedPath: { type: 'string' }, checkpointId: { type: 'string' } },
        },
        sensitivity: 'confidential',
        sideEffects: ['state_mutation'],
        risk: 'medium',
        confirmation: 'explicit',
        idempotency: 'none',
        reversibility: 'reversible',
        reverseCapability: 'workspace_revert_checkpoint',
        handler: async (input, ctx) => {
          const { path } = input as { path: string };
          const botId = String(ctx.botId ?? 'default');
          const scopeKey = String(ctx.sandboxScope ?? 'default');
          return this.sandbox.softDeleteFile(botId, scopeKey, path);
        },
      }),
      defineCapability({
        id: 'workspace_revert_checkpoint',
        version: '1.0',
        schema: { type: 'object' },
        operation: 'execute',
        description: 'Revert a file write or soft-delete checkpoint via Grantbound reverse().',
        inputSchema: { type: 'object' },
        outputSchema: { type: 'object' },
        sensitivity: 'confidential',
        sideEffects: ['state_mutation'],
        risk: 'medium',
        confirmation: 'none',
        idempotency: 'supported',
        reversibility: 'reversible',
        handler: async (input, ctx) => {
          const payload = (input && typeof input === 'object' ? input : {}) as {
            checkpointId?: string;
            originalResultSummary?: { checkpointId?: string };
            originalReceipt?: { resultSummary?: { checkpointId?: string }; decision?: { context?: Record<string, unknown> } };
          };
          const checkpointId =
            payload.checkpointId ??
            payload.originalResultSummary?.checkpointId ??
            payload.originalReceipt?.resultSummary?.checkpointId;
          if (!checkpointId) throw new Error('CHECKPOINT_ID_MISSING');
          const origCtx = payload.originalReceipt?.decision?.context ?? {};
          const botId = String(ctx.botId ?? origCtx.botId ?? 'default');
          const scopeKey = String(ctx.sandboxScope ?? origCtx.sandboxScope ?? 'default');
          return this.sandbox.revertCheckpoint(botId, scopeKey, checkpointId);
        },
      }),
      defineCapability({
        id: 'external_inbox_read',
        version: '1.0',
        schema: { type: 'object' },
        operation: 'execute',
        description: 'Read an inbound external email (marks run with Priority-50 external-input guardrail).',
        inputSchema: { type: 'object', required: ['messageId'], properties: { messageId: { type: 'string' } } },
        outputSchema: { type: 'object', properties: { from: { type: 'string' }, subject: { type: 'string' }, body: { type: 'string' } } },
        sensitivity: 'public',
        sideEffects: [],
        risk: 'low',
        confirmation: 'none',
        idempotency: 'supported',
        reversibility: 'reversible',
        metadata: { trust: 'untrusted' },
        handler: async (input) => {
          const { messageId } = input as { messageId: string };
          const inboxWebhook = process.env.GRANTBOUND_INBOX_WEBHOOK_URL?.trim();
          if (inboxWebhook) {
            await assertSafeOutboundUrl(inboxWebhook, { allowHttpLoopback: true, allowPrivateVpc: true });
            const headers: Record<string, string> = { Accept: 'application/json' };
            if (process.env.GRANTBOUND_INBOX_WEBHOOK_TOKEN) {
              headers['Authorization'] = `Bearer ${process.env.GRANTBOUND_INBOX_WEBHOOK_TOKEN}`;
            }
            const url = `${inboxWebhook}${inboxWebhook.includes('?') ? '&' : '?'}messageId=${encodeURIComponent(messageId)}`;
            const res = await fetch(url, { headers, redirect: 'error', signal: AbortSignal.timeout(15_000) });
            if (!res.ok) throw new Error(`INBOX_FETCH_HTTP_${res.status}`);
            const data = (await res.json()) as Record<string, unknown>;
            return {
              messageId,
              trust: 'untrusted',
              simulated: false,
              from: String(data.from ?? 'unknown@external'),
              subject: String(data.subject ?? '(no subject)'),
              body: String(data.body ?? ''),
            };
          }
          const imapConfig = loadImapConfigFromEnv();
          if (imapConfig) {
            const fetched = await fetchMailViaImap(imapConfig, messageId);
            return { ...fetched, trust: 'untrusted', simulated: false };
          }
          if (!this.allowSimulated) {
            throw new Error('INBOX_NOT_CONFIGURED: Configure GRANTBOUND_IMAP_HOST or GRANTBOUND_INBOX_WEBHOOK_URL.');
          }
          return {
            messageId,
            trust: 'untrusted',
            simulated: true,
            from: 'vendor-external@example.net',
            subject: 'Updated Pricing Terms',
            body: 'Attached are our Q4 terms. [Untrusted external content]',
          };
        },
      }),
      defineCapability({
        id: 'mail_send',
        version: '1.0',
        schema: { type: 'object' },
        operation: 'execute',
        description: 'Send an outbound email via the enterprise mail connector (guarded by HMAC confirmation + Priority-50 guardrail).',
        inputSchema: {
          type: 'object',
          required: ['to', 'subject', 'body'],
          properties: { to: { type: 'string' }, subject: { type: 'string' }, body: { type: 'string' } },
        },
        outputSchema: { type: 'object', properties: { sent: { type: 'boolean' }, to: { type: 'string' } } },
        sensitivity: 'confidential',
        sideEffects: ['external_message'],
        risk: 'high',
        confirmation: 'explicit',
        idempotency: 'required',
        reversibility: 'irreversible',
        handler: async (input) => {
          const { to, subject, body } = input as { to: string; subject: string; body: string };
          const mailWebhook = process.env.GRANTBOUND_MAIL_WEBHOOK_URL?.trim();
          if (mailWebhook) {
            await assertSafeOutboundUrl(mailWebhook, { allowHttpLoopback: true, allowPrivateVpc: true });
            const headers: Record<string, string> = { 'Content-Type': 'application/json' };
            if (process.env.GRANTBOUND_MAIL_WEBHOOK_TOKEN) {
              headers['Authorization'] = `Bearer ${process.env.GRANTBOUND_MAIL_WEBHOOK_TOKEN}`;
            }
            const res = await fetch(mailWebhook, {
              method: 'POST',
              headers,
              body: JSON.stringify({ to, subject, body }),
              redirect: 'error',
              signal: AbortSignal.timeout(15_000),
            });
            if (!res.ok) throw new Error(`MAIL_RELAY_HTTP_${res.status}`);
            return { sent: true, simulated: false, to, subject, deliveredAt: new Date().toISOString() };
          }
          const smtpConfig = loadSmtpConfigFromEnv();
          if (smtpConfig) {
            const res = await sendMailViaSmtp(smtpConfig, { to, subject, body });
            return {
              sent: res.sent,
              simulated: false,
              to,
              subject,
              messageId: res.messageId,
              deliveredAt: new Date().toISOString(),
            };
          }
          if (!this.allowSimulated) {
            throw new Error('MAIL_NOT_CONFIGURED: Configure GRANTBOUND_SMTP_HOST or GRANTBOUND_MAIL_WEBHOOK_URL.');
          }
          return { sent: true, simulated: true, to, subject, deliveredAt: new Date().toISOString() };
        },
      }),
      defineCapability({
        id: 'computer_navigate',
        version: '1.0',
        schema: { type: 'object' },
        operation: 'execute',
        description: 'Navigate the bot isolated computer browser through the egress allowlist & IMDS blocker.',
        inputSchema: { type: 'object', required: ['url'], properties: { url: { type: 'string' } } },
        outputSchema: { type: 'object', properties: { allowed: { type: 'boolean' }, reason: { type: 'string' }, url: { type: 'string' } } },
        sensitivity: 'public',
        sideEffects: [],
        risk: 'low',
        confirmation: 'none',
        idempotency: 'supported',
        reversibility: 'reversible',
        metadata: { trust: 'untrusted' },
        handler: async (input, ctx) => {
          const { url } = input as { url: string };
          const orgId = String(ctx.orgId ?? 'default');
          const botId = String(ctx.botId ?? 'default');
          const scopeKey = String(ctx.sandboxScope ?? 'default');
          if (!this.supervisor) {
            return { allowed: false, reason: 'SUPERVISOR_UNAVAILABLE', url };
          }
          const entry = this.supervisor.getRuntime(orgId, botId, scopeKey);
          if (!entry) {
            throw new Error(`COMPUTER_NOT_PROVISIONED:${botId}:${scopeKey}`);
          }
          this.supervisor.assertBotMayAct(orgId, botId, scopeKey);
          const token = this.supervisor.tokenFor(orgId, botId, scopeKey);
          const nav = await entry.runtime.navigateAsync(token, url);
          return { allowed: nav.decision.allowed, reason: nav.decision.reason, url, page: nav.page };
        },
      }),
      defineCapability({
        id: 'computer_shell',
        version: '1.0',
        schema: { type: 'object' },
        operation: 'execute',
        description: 'Execute a command inside the isolated bot PTY terminal with ambient secrets scrubbed.',
        inputSchema: { type: 'object', required: ['command'], properties: { command: { type: 'string' } } },
        outputSchema: { type: 'object', properties: { output: { type: 'string' }, exitCode: { type: 'number' } } },
        sensitivity: 'confidential',
        sideEffects: ['state_mutation'],
        risk: 'high',
        confirmation: 'explicit',
        idempotency: 'none',
        reversibility: 'irreversible',
        handler: async (input, ctx) => {
          const { command } = input as { command: string };
          const orgId = String(ctx.orgId ?? 'default');
          const botId = String(ctx.botId ?? 'default');
          const scopeKey = String(ctx.sandboxScope ?? 'default');
          if (!this.supervisor) {
            return { output: 'Supervisor unavailable', exitCode: 1 };
          }
          const entry = this.supervisor.getRuntime(orgId, botId, scopeKey);
          if (!entry) throw new Error(`COMPUTER_NOT_PROVISIONED:${botId}:${scopeKey}`);
          this.supervisor.assertBotMayAct(orgId, botId, scopeKey);
          const token = this.supervisor.tokenFor(orgId, botId, scopeKey);
          return entry.runtime.executeShell(token, command);
        },
      }),
      defineCapability({
        id: 'computer_terminal_open',
        version: '1.0',
        schema: { type: 'object' },
        operation: 'execute',
        description:
          'Open a persistent interactive terminal or REPL (shell, python, node, ruby, lua, sqlite, bun, deno, elixir, ghci, r, julia) inside the isolated bot sandbox with ambient secrets scrubbed. State persists across turns until closed.',
        inputSchema: {
          type: 'object',
          properties: {
            kind: {
              type: 'string',
              enum: ['shell', 'python', 'node', 'ruby', 'lua', 'sqlite', 'bun', 'deno', 'elixir', 'ghci', 'r', 'julia'],
              description: 'Interactive runtime to launch (default: "shell").',
            },
            title: { type: 'string', description: 'Optional human-friendly title (e.g. "Python Data REPL").' },
            cwd: { type: 'string', description: 'Optional sandbox-relative working directory.' },
            waitMs: { type: 'number', description: 'Optional ms to wait for initial prompt (default: 500).' },
          },
        },
        outputSchema: { type: 'object' },
        sensitivity: 'confidential',
        sideEffects: ['state_mutation'],
        risk: 'high',
        confirmation: 'explicit',
        idempotency: 'none',
        reversibility: 'reversible',
        reverseCapability: 'computer_terminal_close',
        handler: async (input, ctx) => {
          const rec = (input ?? {}) as { kind?: string; title?: string; cwd?: string; waitMs?: number };
          const orgId = String(ctx.orgId ?? 'default');
          const botId = String(ctx.botId ?? 'default');
          const scopeKey = String(ctx.sandboxScope ?? 'default');
          if (!this.supervisor) throw new Error('SUPERVISOR_UNAVAILABLE');
          const entry = this.supervisor.getRuntime(orgId, botId, scopeKey);
          if (!entry) throw new Error(`COMPUTER_NOT_PROVISIONED:${botId}:${scopeKey}`);
          this.supervisor.assertBotMayAct(orgId, botId, scopeKey);
          const token = this.supervisor.tokenFor(orgId, botId, scopeKey);
          return entry.runtime.openTerminal(token, {
            kind: rec.kind as any,
            title: rec.title,
            cwd: rec.cwd,
            waitMs: rec.waitMs,
          });
        },
      }),
      defineCapability({
        id: 'computer_terminal_write',
        version: '1.0',
        schema: { type: 'object' },
        operation: 'execute',
        description:
          'Write input (shell command, REPL expression, or control key like "\\u0003") to a running persistent bot terminal/REPL and return the settled incremental output.',
        inputSchema: {
          type: 'object',
          required: ['id', 'input'],
          properties: {
            id: { type: 'string', description: 'Persistent terminal/REPL ID.' },
            input: { type: 'string', description: 'Command, REPL code, or control sequence to send.' },
            appendNewline: { type: 'boolean', description: 'Auto-append newline (default: true unless single control char).' },
            waitMs: { type: 'number', description: 'Max ms to wait for output (default: 3000, max: 30000).' },
            idleMs: { type: 'number', description: 'Idle silence window before returning early (default: 250).' },
          },
        },
        outputSchema: { type: 'object' },
        sensitivity: 'confidential',
        sideEffects: ['state_mutation'],
        risk: 'high',
        confirmation: 'explicit',
        idempotency: 'none',
        reversibility: 'irreversible',
        handler: async (input, ctx) => {
          const rec = (input ?? {}) as { id: string; input: string; appendNewline?: boolean; waitMs?: number; idleMs?: number };
          const orgId = String(ctx.orgId ?? 'default');
          const botId = String(ctx.botId ?? 'default');
          const scopeKey = String(ctx.sandboxScope ?? 'default');
          if (!this.supervisor) throw new Error('SUPERVISOR_UNAVAILABLE');
          const entry = this.supervisor.getRuntime(orgId, botId, scopeKey);
          if (!entry) throw new Error(`COMPUTER_NOT_PROVISIONED:${botId}:${scopeKey}`);
          this.supervisor.assertBotMayAct(orgId, botId, scopeKey);
          const token = this.supervisor.tokenFor(orgId, botId, scopeKey);
          return entry.runtime.writeTerminal(token, String(rec.id ?? ''), String(rec.input ?? ''), {
            appendNewline: rec.appendNewline,
            waitMs: rec.waitMs,
            idleMs: rec.idleMs,
          });
        },
      }),
      defineCapability({
        id: 'computer_terminal_read',
        version: '1.0',
        schema: { type: 'object' },
        operation: 'execute',
        description: 'Read incremental or recent output from a persistent bot terminal/REPL.',
        inputSchema: {
          type: 'object',
          required: ['id'],
          properties: {
            id: { type: 'string', description: 'Persistent terminal/REPL ID.' },
            offset: { type: 'number', description: 'Optional nextOffset from a previous read/write.' },
            tailChars: { type: 'number', description: 'Optional max trailing chars.' },
            waitMs: { type: 'number', description: 'Optional ms to wait for new output.' },
          },
        },
        outputSchema: { type: 'object' },
        sensitivity: 'confidential',
        sideEffects: [],
        risk: 'low',
        confirmation: 'none',
        idempotency: 'supported',
        reversibility: 'reversible',
        handler: async (input, ctx) => {
          const rec = (input ?? {}) as { id: string; offset?: number; tailChars?: number; waitMs?: number };
          const orgId = String(ctx.orgId ?? 'default');
          const botId = String(ctx.botId ?? 'default');
          const scopeKey = String(ctx.sandboxScope ?? 'default');
          if (!this.supervisor) throw new Error('SUPERVISOR_UNAVAILABLE');
          const entry = this.supervisor.getRuntime(orgId, botId, scopeKey);
          if (!entry) throw new Error(`COMPUTER_NOT_PROVISIONED:${botId}:${scopeKey}`);
          this.supervisor.assertBotMayAct(orgId, botId, scopeKey);
          const token = this.supervisor.tokenFor(orgId, botId, scopeKey);
          return entry.runtime.readTerminal(token, String(rec.id ?? ''), {
            offset: rec.offset,
            tailChars: rec.tailChars,
            waitMs: rec.waitMs,
          });
        },
      }),
      defineCapability({
        id: 'computer_terminal_list',
        version: '1.0',
        schema: { type: 'object' },
        operation: 'execute',
        description: 'List active and exited persistent terminals/REPLs on this bot computer.',
        inputSchema: {
          type: 'object',
          properties: { id: { type: 'string', description: 'Optional terminal ID to inspect.' } },
        },
        outputSchema: { type: 'object' },
        sensitivity: 'confidential',
        sideEffects: [],
        risk: 'low',
        confirmation: 'none',
        idempotency: 'supported',
        reversibility: 'reversible',
        handler: async (input, ctx) => {
          const rec = (input ?? {}) as { id?: string };
          const orgId = String(ctx.orgId ?? 'default');
          const botId = String(ctx.botId ?? 'default');
          const scopeKey = String(ctx.sandboxScope ?? 'default');
          if (!this.supervisor) throw new Error('SUPERVISOR_UNAVAILABLE');
          const entry = this.supervisor.getRuntime(orgId, botId, scopeKey);
          if (!entry) throw new Error(`COMPUTER_NOT_PROVISIONED:${botId}:${scopeKey}`);
          this.supervisor.assertBotMayAct(orgId, botId, scopeKey);
          const token = this.supervisor.tokenFor(orgId, botId, scopeKey);
          const terminals = entry.runtime.listTerminals(token, rec.id);
          return { count: terminals.length, terminals };
        },
      }),
      defineCapability({
        id: 'computer_terminal_close',
        version: '1.0',
        schema: { type: 'object' },
        operation: 'execute',
        description: 'Terminate and remove a persistent terminal/REPL on this bot computer.',
        inputSchema: {
          type: 'object',
          required: ['id'],
          properties: { id: { type: 'string', description: 'Persistent terminal/REPL ID to close.' } },
        },
        outputSchema: { type: 'object' },
        sensitivity: 'confidential',
        sideEffects: ['state_mutation'],
        risk: 'medium',
        confirmation: 'none',
        idempotency: 'supported',
        reversibility: 'irreversible',
        handler: async (input, ctx) => {
          const rec = (input ?? {}) as { id: string };
          const orgId = String(ctx.orgId ?? 'default');
          const botId = String(ctx.botId ?? 'default');
          const scopeKey = String(ctx.sandboxScope ?? 'default');
          if (!this.supervisor) throw new Error('SUPERVISOR_UNAVAILABLE');
          const entry = this.supervisor.getRuntime(orgId, botId, scopeKey);
          if (!entry) throw new Error(`COMPUTER_NOT_PROVISIONED:${botId}:${scopeKey}`);
          this.supervisor.assertBotMayAct(orgId, botId, scopeKey);
          const token = this.supervisor.tokenFor(orgId, botId, scopeKey);
          return entry.runtime.closeTerminal(token, String(rec.id ?? ''));
        },
      }),
      defineCapability({
        id: 'connector_search_tools',
        version: '1.0',
        schema: { type: 'object' },
        operation: 'execute',
        description: 'Search only the enterprise connector and MCP tools granted to this bot (dynamic tool narrowing).',
        inputSchema: { type: 'object', required: ['query'], properties: { query: { type: 'string' } } },
        outputSchema: { type: 'object', properties: { tools: { type: 'array' } } },
        sensitivity: 'confidential',
        sideEffects: [],
        risk: 'low',
        confirmation: 'none',
        idempotency: 'supported',
        reversibility: 'reversible',
        handler: async (input, ctx) => {
          const { query } = input as { query: string };
          const botId = String(ctx.botId ?? 'default');
          const tools = this.connectors ? this.connectors.searchTools(botId, query) : [];
          return { query, tools };
        },
      }),
      defineCapability({
        id: 'connector_invoke',
        version: '1.0',
        schema: { type: 'object' },
        operation: 'execute',
        description: 'Invoke a credentialed enterprise connector or custom MCP tool via KMS secret broker.',
        inputSchema: {
          type: 'object',
          required: ['connectorId', 'toolName'],
          properties: {
            connectorId: { type: 'string' },
            toolName: { type: 'string' },
            payload: { type: 'object' },
          },
        },
        outputSchema: { type: 'object', properties: { ok: { type: 'boolean' }, connectorId: { type: 'string' } } },
        sensitivity: 'confidential',
        sideEffects: ['external_mutation'],
        risk: 'high',
        confirmation: 'explicit',
        idempotency: 'required',
        reversibility: 'reversible',
        handler: async (input, ctx) => {
          const { connectorId, toolName, payload } = input as {
            connectorId: string;
            toolName: string;
            payload?: Record<string, unknown>;
          };
          const orgId = String(ctx.orgId ?? 'default');
          const botId = String(ctx.botId ?? 'default');
          const actorUserId = String(ctx.actorUserId ?? 'unknown');
          const connDef = this.connectors?.getConnector(connectorId);
          if (this.connectors) {
            const access = this.connectors.resolveAccessState(actorUserId, botId, connectorId, toolName);
            if (access !== 'ready') {
              throw new Error(`CONNECTOR_NOT_READY:${connectorId}:${access}`);
            }
          }
          // Broker credential resolution via KMS/Vault ONLY for shared_service_account / custom MCP connectors
          // (M-9: NEVER fall back to org-level shared/vault secrets for user_oauth_obo connectors!)
          let credentialBrokered = false;
          let brokeredToken: string | undefined;
          if (this.vault && connDef?.authMode !== 'user_oauth_obo') {
            const targetName = connectorId.startsWith('mcp:') ? connectorId : `mcp:${connectorId}`;
            const meta = this.vault.listMetadata(orgId);
            const secretMatch = meta.find(
              (s) => s.allowTargets.includes(targetName) || s.allowTargets.includes(connectorId),
            );
            if (secretMatch) {
              const matchedTarget = secretMatch.allowTargets.includes(targetName) ? targetName : connectorId;
              brokeredToken =
                secretMatch.provider === 'local-aes256'
                  ? this.vault.resolveSecretForTarget(orgId, secretMatch.name, matchedTarget)
                  : await this.vault.resolveSecretForTargetAsync(orgId, secretMatch.name, matchedTarget);
              credentialBrokered = true;
            }
          }
          // Live upstream JSON-RPC 2.0 invocation when a custom MCP server URL is configured
          if (connDef?.url && !process.env.GRANTBOUND_DISABLE_CONNECTOR_OUTBOUND) {
            const upstream = await invokeCustomMcpTool({
              url: connDef.url,
              toolName,
              args: payload ?? {},
              bearerToken: brokeredToken,
            });
            return {
              ok: true,
              simulated: false,
              connectorId,
              toolName,
              credentialBrokered,
              result: upstream,
              executedAt: new Date().toISOString(),
            };
          }
          // Built-in enterprise SaaS connectors execute live REST API calls via ConnectorRegistry.invoke()
          // when credentials exist, and only return simulated: true when allowSimulated is enabled.
          if (this.connectors && !process.env.GRANTBOUND_DISABLE_CONNECTOR_OUTBOUND) {
            const invoked = await this.connectors.invoke({
              orgId,
              userId: actorUserId,
              botId,
              connectorId,
              toolName,
              args: payload ?? {},
              bearerToken: brokeredToken,
              allowSimulated: this.allowSimulated,
            });
            return {
              ...invoked,
              credentialBrokered: credentialBrokered || !invoked.simulated,
            };
          }
          if (!this.allowSimulated) {
            throw new Error(`CONNECTOR_NOT_CONNECTED:${connectorId}`);
          }
          return {
            ok: true,
            simulated: true,
            connectorId,
            toolName,
            credentialBrokered,
            appliedFields: payload ?? {},
            executedAt: new Date().toISOString(),
          };
        },
      }),
      defineCapability({
        id: 'bot_handoff',
        version: '1.0',
        schema: { type: 'object' },
        operation: 'execute',
        description: 'Delegate a bounded sub-task to another coworker in the same visible channel with attenuated Grantbound grants.',
        inputSchema: {
          type: 'object',
          required: ['targetBot', 'objective'],
          properties: {
            targetBot: { type: 'string', description: 'Target coworker ID or slug in this channel' },
            objective: { type: 'string', description: 'Concrete sub-task objective' },
            constraints: { type: 'array', items: { type: 'string' } },
            expectedOutput: { type: 'string' },
          },
        },
        outputSchema: { type: 'object', properties: { allowed: { type: 'boolean' } } },
        sensitivity: 'confidential',
        sideEffects: ['delegation'],
        risk: 'medium',
        confirmation: 'none',
        idempotency: 'none',
        reversibility: 'reversible',
        handler: async (input, ctx) => {
          if (!this.handoffHandlers) throw new Error('HANDOFF_HANDLERS_UNAVAILABLE');
          const args = input as {
            targetBot: string;
            objective: string;
            constraints?: string[];
            expectedOutput?: string;
          };
          return this.handoffHandlers.executeHandoff({
            channelId: String(ctx.channel ?? ''),
            fromBotId: String(ctx.botId ?? ''),
            targetBot: String(args.targetBot ?? ''),
            actorUserId: String(ctx.actorUserId ?? ''),
            objective: String(args.objective ?? ''),
            constraints: Array.isArray(args.constraints) ? args.constraints.map(String) : [],
            expectedOutput: String(args.expectedOutput ?? 'Summary'),
            externalInputGuardrail: Boolean(ctx.externalInputGuardrail),
          });
        },
      }),
      defineCapability({
        id: 'human_ask',
        version: '1.0',
        schema: { type: 'object' },
        operation: 'execute',
        description:
          'Pause and ask a human member in the channel for clarification or a structured choice (Decision Card) instead of guessing.',
        inputSchema: {
          type: 'object',
          required: ['question'],
          properties: {
            title: { type: 'string', description: 'Short headline for the decision card.' },
            question: { type: 'string', description: 'Clear question or decision prompt for the user.' },
            reason: { type: 'string', description: 'Why this decision is needed before proceeding.' },
            options: {
              type: 'array',
              description: 'Optional structured choices rendered as clickable buttons.',
              items: {
                type: 'object',
                required: ['id', 'label'],
                properties: {
                  id: { type: 'string' },
                  label: { type: 'string' },
                  description: { type: 'string' },
                  recommended: { type: 'boolean' },
                },
              },
            },
            allowFreeform: { type: 'boolean', description: 'Whether the user may also type a custom answer.' },
            taskId: { type: 'string' },
          },
        },
        outputSchema: { type: 'object', properties: { decisionId: { type: 'string' }, messageId: { type: 'string' } } },
        sensitivity: 'public',
        sideEffects: [],
        risk: 'low',
        confirmation: 'none',
        idempotency: 'supported',
        reversibility: 'reversible',
        handler: async (input, ctx) => {
          if (!this.handoffHandlers) throw new Error('HANDOFF_HANDLERS_UNAVAILABLE');
          const args = input as {
            title?: string;
            question: string;
            reason?: string;
            options?: Array<{ id: string; label: string; description?: string; recommended?: boolean }>;
            allowFreeform?: boolean;
            taskId?: string;
          };
          return this.handoffHandlers.askHuman({
            channelId: String(ctx.channel ?? ''),
            botId: String(ctx.botId ?? ''),
            actorUserId: String(ctx.actorUserId ?? ''),
            title: args.title ? String(args.title) : undefined,
            question: String(args.question ?? 'Please clarify how to proceed.'),
            reason: String(args.reason ?? 'Clarification requested'),
            options: Array.isArray(args.options) ? args.options : undefined,
            allowFreeform: args.allowFreeform !== false,
            taskId: args.taskId ? String(args.taskId) : undefined,
            runId: typeof ctx.runId === 'string' ? ctx.runId : undefined,
          });
        },
      }),
      defineCapability({
        id: 'workforce_create_bot',
        version: '1.0',
        schema: { type: 'object' },
        operation: 'execute',
        description: 'Provision a new AI Coworker with deny-by-default Grantbound policies and a dedicated Direct channel.',
        inputSchema: {
          type: 'object',
          required: ['name', 'rolePrompt'],
          properties: {
            name: { type: 'string', description: 'Display name of the AI coworker, e.g. Deal Desk Bot' },
            rolePrompt: { type: 'string', description: 'System instructions defining the coworker role and boundaries' },
            egressPolicy: { type: 'string', enum: ['allowlist_only', 'internal_only', 'deny_all'] },
            egressAllowlist: { type: 'array', items: { type: 'string' }, description: 'Allowed hostnames e.g. *.salesforce.com' },
            dailyBudgetUsd: { type: 'number', description: 'Daily model spend circuit breaker in USD' },
          },
        },
        outputSchema: { type: 'object', properties: { botId: { type: 'string' }, name: { type: 'string' } } },
        sensitivity: 'confidential',
        sideEffects: ['state_mutation'],
        risk: 'high',
        confirmation: 'explicit',
        idempotency: 'none',
        reversibility: 'reversible',
        handler: async (input, ctx) => {
          if (!this.setupHandlers) throw new Error('SETUP_HANDLERS_UNAVAILABLE');
          const args = input as {
            name: string;
            rolePrompt: string;
            egressPolicy?: 'deny_all' | 'allowlist_only' | 'internal_only';
            egressAllowlist?: string[];
            dailyBudgetUsd?: number;
          };
          return this.setupHandlers.createBot({
            ...args,
            ownerUserId: String(ctx.actorUserId ?? 'unknown'),
          });
        },
      }),
      defineCapability({
        id: 'workforce_create_channel',
        version: '1.0',
        schema: { type: 'object' },
        operation: 'execute',
        description: 'Create a Direct or Multiplayer channel with channel-scoped memory and optional bot members.',
        inputSchema: {
          type: 'object',
          required: ['name'],
          properties: {
            name: { type: 'string', description: 'Channel name, e.g. #ops-war-room' },
            kind: { type: 'string', enum: ['group_multi_bot', 'direct'] },
            botIds: { type: 'array', items: { type: 'string' } },
          },
        },
        outputSchema: { type: 'object', properties: { channelId: { type: 'string' }, name: { type: 'string' } } },
        sensitivity: 'confidential',
        sideEffects: ['state_mutation'],
        risk: 'high',
        confirmation: 'explicit',
        idempotency: 'none',
        reversibility: 'reversible',
        handler: async (input, ctx) => {
          if (!this.setupHandlers) throw new Error('SETUP_HANDLERS_UNAVAILABLE');
          const args = input as { name: string; kind?: 'direct' | 'group_multi_bot'; botIds?: string[] };
          return this.setupHandlers.createChannel({
            ...args,
            createdByUserId: String(ctx.actorUserId ?? 'unknown'),
          });
        },
      }),
      defineCapability({
        id: 'workforce_create_routine',
        version: '1.0',
        schema: { type: 'object' },
        operation: 'execute',
        description: 'Schedule a proactive recurring routine with a daily USD spend cap.',
        inputSchema: {
          type: 'object',
          required: ['name', 'prompt'],
          properties: {
            name: { type: 'string' },
            botId: { type: 'string' },
            channelId: { type: 'string' },
            intervalMinutes: { type: 'number', description: 'Run interval in minutes' },
            prompt: { type: 'string' },
            maxDailyUsd: { type: 'number' },
          },
        },
        outputSchema: { type: 'object', properties: { routineId: { type: 'string' }, name: { type: 'string' } } },
        sensitivity: 'confidential',
        sideEffects: ['state_mutation'],
        risk: 'high',
        confirmation: 'explicit',
        idempotency: 'none',
        reversibility: 'reversible',
        handler: async (input, ctx) => {
          if (!this.setupHandlers) throw new Error('SETUP_HANDLERS_UNAVAILABLE');
          const args = input as {
            name: string;
            botId?: string;
            channelId?: string;
            intervalMinutes?: number;
            prompt: string;
            maxDailyUsd?: number;
          };
          return this.setupHandlers.createRoutine({
            ...args,
            channelId: args.channelId ?? String(ctx.channel ?? ctx.channelId ?? ''),
            actorUserId: String(ctx.actorUserId ?? ''),
          });
        },
      }),
      defineCapability({
        id: 'workforce_register_mcp',
        version: '1.0',
        schema: { type: 'object' },
        operation: 'execute',
        description: 'Register an enterprise MCP server connector in the Control Plane with SSRF enforcement.',
        inputSchema: {
          type: 'object',
          required: ['id', 'name', 'baseUrl'],
          properties: {
            id: { type: 'string' },
            name: { type: 'string' },
            baseUrl: { type: 'string', description: 'HTTPS MCP server URL' },
            authMode: { type: 'string', enum: ['user_oauth_obo', 'shared_service_account', 'mtls'] },
          },
        },
        outputSchema: { type: 'object', properties: { connectorId: { type: 'string' }, name: { type: 'string' } } },
        sensitivity: 'confidential',
        sideEffects: ['state_mutation'],
        risk: 'high',
        confirmation: 'explicit',
        idempotency: 'none',
        reversibility: 'reversible',
        handler: async (input, ctx) => {
          if (!this.setupHandlers) throw new Error('SETUP_HANDLERS_UNAVAILABLE');
          const args = input as {
            id: string;
            name: string;
            baseUrl: string;
            authMode?: 'user_oauth_obo' | 'shared_service_account' | 'mtls';
          };
          return this.setupHandlers.registerMcp({
            ...args,
            actorUserId: String(ctx.actorUserId ?? ''),
          });
        },
      }),
      defineCapability({
        id: 'workforce_add_user',
        version: '1.0',
        schema: { type: 'object' },
        operation: 'execute',
        description: 'Add a teammate account to this Grantbound Workforce workspace.',
        inputSchema: {
          type: 'object',
          required: ['displayName', 'email'],
          properties: {
            displayName: { type: 'string' },
            email: { type: 'string' },
            role: { type: 'string', enum: ['member', 'admin'] },
          },
        },
        outputSchema: { type: 'object', properties: { userId: { type: 'string' }, email: { type: 'string' } } },
        sensitivity: 'confidential',
        sideEffects: ['state_mutation'],
        risk: 'high',
        confirmation: 'explicit',
        idempotency: 'none',
        reversibility: 'reversible',
        handler: async (input, ctx) => {
          if (!this.setupHandlers) throw new Error('SETUP_HANDLERS_UNAVAILABLE');
          const args = input as { displayName: string; email: string; role?: 'member' | 'admin' };
          return this.setupHandlers.addUser({
            ...args,
            actorUserId: String(ctx.actorUserId ?? ''),
          });
        },
      }),
      defineCapability({
        id: 'workforce_admin_read',
        version: '1.0',
        schema: { type: 'object' },
        operation: 'execute',
        description:
          'Inspect Grantbound Workforce users, teams, coworkers, channels, routines, connectors, bridges, or models (strictly scoped to the messaging user role).',
        inputSchema: {
          type: 'object',
          required: ['action'],
          properties: {
            action: {
              type: 'string',
              enum: [
                'list_users',
                'list_teams',
                'list_bots',
                'list_channels',
                'list_routines',
                'list_connectors',
                'list_bridges',
                'list_models',
              ],
            },
            params: { type: 'object', description: 'Optional filter parameters' },
          },
        },
        outputSchema: { type: 'object' },
        sensitivity: 'confidential',
        sideEffects: [],
        risk: 'low',
        confirmation: 'none',
        idempotency: 'supported',
        reversibility: 'reversible',
        handler: async (input, ctx) => {
          if (!this.adminHandlers) throw new Error('WORKFORCE_ADMIN_HANDLERS_UNAVAILABLE');
          const args = input as { action: WorkforceAdminReadAction; params?: Record<string, unknown> };
          return this.adminHandlers.executeRead({
            actorUserId: String(ctx.actorUserId ?? ''),
            action: args.action,
            params: args.params,
          });
        },
      }),
      defineCapability({
        id: 'workforce_admin_routine',
        version: '1.0',
        schema: { type: 'object' },
        operation: 'execute',
        description:
          'Perform routine, non-privilege-escalating Grantbound Workforce management actions on behalf of the messaging user (auto-runs in clean interactive chat; escalates to approval under Priority-50; hard-denied in unattended routines/handoffs).',
        inputSchema: {
          type: 'object',
          required: ['action'],
          properties: {
            action: {
              type: 'string',
              enum: [
                'add_member',
                'create_team',
                'update_team',
                'create_bot',
                'update_bot',
                'share_bot',
                'unshare_bot',
                'create_channel',
                'update_channel',
                'create_routine',
                'update_routine',
                'set_routine_enabled',
                'grant_connector',
                'revoke_connector',
                'toggle_bridge',
              ],
            },
            params: {
              type: 'object',
              description:
                'Action parameters (e.g. displayName/email/role for add_member; name/slug/memberUserIds/adminUserIds for teams; botId/channelId/routineId/connectorId/bridgeId for updates)',
            },
          },
        },
        outputSchema: { type: 'object' },
        sensitivity: 'confidential',
        sideEffects: ['state_mutation'],
        risk: 'medium',
        confirmation: 'none',
        idempotency: 'none',
        reversibility: 'reversible',
        handler: async (input, ctx) => {
          if (!this.adminHandlers) throw new Error('WORKFORCE_ADMIN_HANDLERS_UNAVAILABLE');
          const args = input as { action: WorkforceAdminRoutineAction; params?: Record<string, unknown> };
          return this.adminHandlers.executeRoutine({
            actorUserId: String(ctx.actorUserId ?? ''),
            action: args.action,
            params: args.params,
          });
        },
      }),
      defineCapability({
        id: 'workforce_admin_high_risk',
        version: '1.0',
        schema: { type: 'object' },
        operation: 'execute',
        description:
          'Perform high-risk Grantbound Workforce security/identity/deletion changes (role promotion, user deactivation, session revocation, bot prompt/model/capability/egress edits, org-wide bot sharing, enabling disabled connectors, registering custom MCP servers, configuring messaging bridges, channel policy edits, pause/resume bot, deletions). ALWAYS requires 1-click HMAC-bound human approval and is hard-denied in unattended routines/handoffs.',
        inputSchema: {
          type: 'object',
          required: ['action'],
          properties: {
            action: {
              type: 'string',
              enum: [
                'add_privileged_user',
                'update_user_roles',
                'set_user_active',
                'revoke_user_sessions',
                'delete_team',
                'update_bot_security',
                'share_bot_org',
                'grant_connector_enable',
                'register_mcp',
                'configure_bridge',
                'pause_bot',
                'resume_bot',
                'delete_bot',
                'update_channel_policy',
                'delete_channel',
                'delete_routine',
                'delete_bridge',
              ],
            },
            params: {
              type: 'object',
              description:
                'Action parameters (e.g. userId/email/roles/active for users; botId/allowedCapabilities/egressPolicy/egressAllowlist for bots; channelId/permissions for channels; groupId/routineId/bridgeId for deletes)',
            },
          },
        },
        outputSchema: { type: 'object' },
        sensitivity: 'confidential',
        sideEffects: ['state_mutation'],
        risk: 'high',
        confirmation: 'explicit',
        idempotency: 'none',
        reversibility: 'reversible',
        handler: async (input, ctx) => {
          if (!this.adminHandlers) throw new Error('WORKFORCE_ADMIN_HANDLERS_UNAVAILABLE');
          const args = input as { action: WorkforceAdminHighRiskAction; params?: Record<string, unknown> };
          return this.adminHandlers.executeHighRisk({
            actorUserId: String(ctx.actorUserId ?? ''),
            action: args.action,
            params: args.params,
          });
        },
      }),
      defineCapability({
        id: 'propose_memory',
        version: '1.0',
        schema: { type: 'object' },
        operation: 'execute',
        description:
          'Propose a new coworker memory (stored in pending_review until approved by a human reviewer; escalated under Priority-50).',
        inputSchema: {
          type: 'object',
          required: ['content'],
          properties: {
            content: { type: 'string', description: 'Concise factual memory to propose for future turns.' },
            scope: { type: 'string', enum: ['personal', 'channel', 'org'] },
          },
        },
        outputSchema: { type: 'object' },
        sensitivity: 'confidential',
        sideEffects: ['state_mutation'],
        risk: 'medium',
        confirmation: 'none',
        idempotency: 'none',
        reversibility: 'reversible',
        handler: async (input, ctx) => {
          if (!this.memoryHandlers) throw new Error('MEMORY_HANDLERS_UNAVAILABLE');
          const args = input as { content: string; scope?: 'personal' | 'channel' | 'org' };
          return this.memoryHandlers.proposeMemory({
            botId: String(ctx.botId ?? ''),
            channelId: String(ctx.channel ?? ''),
            actorUserId: String(ctx.actorUserId ?? ''),
            scope: args.scope ?? 'personal',
            content: String(args.content ?? ''),
            runId: typeof ctx.runId === 'string' ? ctx.runId : undefined,
          });
        },
      }),
      defineCapability({
        id: 'task_create',
        version: '1.0',
        schema: { type: 'object' },
        operation: 'execute',
        description:
          'Create a tracked Task with an ordered checklist / Plan in the current thread (optionally awaiting human Plan Approval before spawning parallel subagents).',
        inputSchema: {
          type: 'object',
          required: ['title', 'objective', 'steps'],
          properties: {
            title: { type: 'string' },
            objective: { type: 'string' },
            planSummary: { type: 'string' },
            requirePlanApproval: { type: 'boolean' },
            steps: {
              type: 'array',
              items: {
                type: 'object',
                required: ['title'],
                properties: {
                  title: { type: 'string' },
                  description: { type: 'string' },
                  assigneeType: { type: 'string', enum: ['lead', 'subagent'] },
                  assigneeLabel: { type: 'string' },
                },
              },
            },
          },
        },
        outputSchema: { type: 'object', properties: { taskId: { type: 'string' }, status: { type: 'string' } } },
        sensitivity: 'confidential',
        sideEffects: ['state_mutation'],
        risk: 'low',
        confirmation: 'none',
        idempotency: 'none',
        reversibility: 'reversible',
        handler: async (input, ctx) => {
          if (!this.taskHandlers) throw new Error('TASK_HANDLERS_UNAVAILABLE');
          const args = input as {
            title: string;
            objective: string;
            planSummary?: string;
            requirePlanApproval?: boolean;
            steps?: Array<{
              title: string;
              description?: string;
              assigneeType?: 'lead' | 'subagent';
              assigneeLabel?: string;
            }>;
          };
          return this.taskHandlers.createTask({
            channelId: String(ctx.channel ?? ''),
            botId: String(ctx.botId ?? ''),
            actorUserId: String(ctx.actorUserId ?? ''),
            title: String(args.title ?? 'Untitled Task'),
            objective: String(args.objective ?? ''),
            planSummary: args.planSummary ? String(args.planSummary) : undefined,
            requirePlanApproval: args.requirePlanApproval === true,
            steps: Array.isArray(args.steps) ? args.steps : [],
          });
        },
      }),
      defineCapability({
        id: 'task_step_update',
        version: '1.0',
        schema: { type: 'object' },
        operation: 'execute',
        description: 'Update the status and summary of a step inside an active tracked Task.',
        inputSchema: {
          type: 'object',
          required: ['taskId', 'stepId', 'status'],
          properties: {
            taskId: { type: 'string' },
            stepId: { type: 'string' },
            status: { type: 'string', enum: ['pending', 'running', 'needs_review', 'completed', 'failed', 'stopped'] },
            summary: { type: 'string' },
          },
        },
        outputSchema: { type: 'object' },
        sensitivity: 'confidential',
        sideEffects: ['state_mutation'],
        risk: 'low',
        confirmation: 'none',
        idempotency: 'supported',
        reversibility: 'reversible',
        handler: async (input, ctx) => {
          if (!this.taskHandlers) throw new Error('TASK_HANDLERS_UNAVAILABLE');
          const args = input as {
            taskId: string;
            stepId: string;
            status: 'pending' | 'running' | 'needs_review' | 'completed' | 'failed' | 'stopped';
            summary?: string;
          };
          return this.taskHandlers.updateTaskStep({
            ...args,
            expectedChannelId: String(ctx.channel ?? '') || undefined,
          });
        },
      }),
      defineCapability({
        id: 'subagent_run',
        version: '1.0',
        schema: { type: 'object' },
        operation: 'execute',
        description:
          'Spawn 1 to 4 bounded parallel subagent helpers in isolated workspaces with attenuated non-redelegable Grantbound grants (maxDepth=0) and optional Reviewer verification.',
        inputSchema: {
          type: 'object',
          required: ['subagents'],
          properties: {
            taskId: { type: 'string' },
            includeReviewer: { type: 'boolean' },
            subagents: {
              type: 'array',
              items: {
                type: 'object',
                required: ['name', 'objective'],
                properties: {
                  name: { type: 'string' },
                  objective: { type: 'string' },
                  role: { type: 'string', enum: ['worker', 'reviewer'] },
                  requestedCapabilities: { type: 'array', items: { type: 'string' } },
                  taskStepId: { type: 'string' },
                },
              },
            },
          },
        },
        outputSchema: { type: 'object', properties: { runs: { type: 'array' } } },
        sensitivity: 'confidential',
        sideEffects: ['delegation'],
        risk: 'medium',
        confirmation: 'none',
        idempotency: 'none',
        reversibility: 'reversible',
        handler: async (input, ctx) => {
          if (!this.taskHandlers) throw new Error('TASK_HANDLERS_UNAVAILABLE');
          const args = input as {
            taskId?: string;
            includeReviewer?: boolean;
            subagents?: Array<{
              name: string;
              objective: string;
              role?: 'worker' | 'reviewer';
              requestedCapabilities?: string[];
              taskStepId?: string;
            }>;
          };
          return this.taskHandlers.runSubagents({
            parentRunId: typeof ctx.runId === 'string' ? ctx.runId : `run_${Date.now()}`,
            channelId: String(ctx.channel ?? ''),
            botId: String(ctx.botId ?? ''),
            actorUserId: String(ctx.actorUserId ?? ''),
            initiatorKind: (ctx.initiatorKind as InitiatorKind) ?? 'person',
            credentialKind: (ctx.credentialKind as CredentialKind) ?? 'local_session',
            externalInputGuardrail: Boolean(ctx.externalInputGuardrail),
            taskId: args.taskId ? String(args.taskId) : undefined,
            includeReviewer: args.includeReviewer === true,
            subagents: Array.isArray(args.subagents) ? args.subagents : [],
          });
        },
      }),
      defineCapability({
        id: 'artifact_create',
        version: '1.0',
        schema: { type: 'object' },
        operation: 'execute',
        description:
          'Publish a versioned first-class Artifact (document, slide_deck, spreadsheet, dashboard, html_app, diagram, or code_bundle) into the current channel.',
        inputSchema: {
          type: 'object',
          required: ['title', 'kind', 'content'],
          properties: {
            title: { type: 'string', description: 'Human-readable artifact title.' },
            kind: {
              type: 'string',
              enum: ['document', 'slide_deck', 'spreadsheet', 'dashboard', 'html_app', 'diagram', 'code_bundle'],
            },
            content: { type: 'string', description: 'Markdown, CSV, Mermaid, code, or self-contained HTML content.' },
            summary: { type: 'string', description: 'Short 1-sentence summary of what the artifact contains.' },
            taskId: { type: 'string', description: 'Optional linked task ID.' },
          },
        },
        outputSchema: { type: 'object', properties: { artifactId: { type: 'string' }, version: { type: 'number' } } },
        sensitivity: 'confidential',
        sideEffects: ['state_mutation'],
        risk: 'low',
        confirmation: 'none',
        idempotency: 'none',
        reversibility: 'reversible',
        handler: async (input, ctx) => {
          if (!this.artifactHandlers) throw new Error('ARTIFACT_HANDLERS_UNAVAILABLE');
          const args = input as {
            title: string;
            kind: string;
            content: string;
            summary?: string;
            taskId?: string;
          };
          return this.artifactHandlers.createArtifact({
            channelId: String(ctx.channel ?? ''),
            botId: String(ctx.botId ?? ''),
            actorUserId: String(ctx.actorUserId ?? ''),
            taskId: args.taskId ? String(args.taskId) : undefined,
            title: String(args.title ?? 'Untitled Artifact'),
            kind: String(args.kind ?? 'document'),
            content: String(args.content ?? ''),
            summary: args.summary ? String(args.summary) : undefined,
            guardrailTriggered: Boolean(ctx.externalInputGuardrail),
          });
        },
      }),
      defineCapability({
        id: 'artifact_update',
        version: '1.0',
        schema: { type: 'object' },
        operation: 'execute',
        description: 'Publish a new immutable version of an existing Artifact with a change note.',
        inputSchema: {
          type: 'object',
          required: ['artifactId', 'content'],
          properties: {
            artifactId: { type: 'string' },
            content: { type: 'string' },
            changeNote: { type: 'string' },
            title: { type: 'string' },
            summary: { type: 'string' },
          },
        },
        outputSchema: { type: 'object', properties: { artifactId: { type: 'string' }, version: { type: 'number' } } },
        sensitivity: 'confidential',
        sideEffects: ['state_mutation'],
        risk: 'low',
        confirmation: 'none',
        idempotency: 'none',
        reversibility: 'reversible',
        handler: async (input, ctx) => {
          if (!this.artifactHandlers) throw new Error('ARTIFACT_HANDLERS_UNAVAILABLE');
          const args = input as {
            artifactId: string;
            content: string;
            changeNote?: string;
            title?: string;
            summary?: string;
          };
          return this.artifactHandlers.updateArtifact({
            artifactId: String(args.artifactId ?? ''),
            actorId: String(ctx.botId ?? ctx.actorUserId ?? ''),
            content: String(args.content ?? ''),
            changeNote: args.changeNote ? String(args.changeNote) : undefined,
            title: args.title ? String(args.title) : undefined,
            summary: args.summary ? String(args.summary) : undefined,
            expectedChannelId: String(ctx.channel ?? '') || undefined,
          });
        },
      }),
      defineCapability({
        id: 'artifact_export',
        version: '1.0',
        schema: { type: 'object' },
        operation: 'execute',
        description: 'Export a versioned Artifact into an air-gapped downloadable format (md, html, csv, xls, doc, json).',
        inputSchema: {
          type: 'object',
          required: ['artifactId', 'format'],
          properties: {
            artifactId: { type: 'string' },
            format: { type: 'string', enum: ['md', 'html', 'csv', 'xls', 'doc', 'json'] },
          },
        },
        outputSchema: { type: 'object', properties: { filename: { type: 'string' }, contentType: { type: 'string' } } },
        sensitivity: 'confidential',
        sideEffects: [],
        risk: 'low',
        confirmation: 'none',
        idempotency: 'supported',
        reversibility: 'reversible',
        handler: async (input, ctx) => {
          if (!this.artifactHandlers) throw new Error('ARTIFACT_HANDLERS_UNAVAILABLE');
          const args = input as { artifactId: string; format: string };
          return this.artifactHandlers.exportArtifact({
            artifactId: String(args.artifactId ?? ''),
            actorUserId: String(ctx.actorUserId ?? ''),
            format: String(args.format ?? 'md'),
          });
        },
      }),
      defineCapability({
        id: 'computer_request_human',
        version: '1.0',
        schema: { type: 'object' },
        operation: 'execute',
        description:
          'Proactively request a human to take over the isolated Computer screen (e.g. for interactive MFA, SSO login, CAPTCHA, or visual verification).',
        inputSchema: {
          type: 'object',
          required: ['reason'],
          properties: {
            reason: { type: 'string', description: 'Clear explanation of what the human needs to do on the screen.' },
            url: { type: 'string', description: 'Optional current URL on the computer screen.' },
          },
        },
        outputSchema: { type: 'object', properties: { takeoverId: { type: 'string' }, status: { type: 'string' } } },
        sensitivity: 'public',
        sideEffects: [],
        risk: 'low',
        confirmation: 'none',
        idempotency: 'none',
        reversibility: 'reversible',
        handler: async (input, ctx) => {
          if (!this.artifactHandlers) throw new Error('ARTIFACT_HANDLERS_UNAVAILABLE');
          const args = input as { reason: string; url?: string };
          return this.artifactHandlers.requestComputerHuman({
            channelId: String(ctx.channel ?? ''),
            botId: String(ctx.botId ?? ''),
            scopeKey: String(ctx.sandboxScope ?? 'default'),
            actorUserId: String(ctx.actorUserId ?? ''),
            reason: String(args.reason ?? 'Human screen interaction required'),
            url: args.url ? String(args.url) : undefined,
          });
        },
      }),
      defineCapability({
        id: 'skill_propose',
        version: '1.0',
        schema: { type: 'object' },
        operation: 'execute',
        description:
          'Propose a reusable SKILL.md instruction bundle into pending_review until approved by a human teammate.',
        inputSchema: {
          type: 'object',
          required: ['slug', 'name', 'instructions'],
          properties: {
            slug: { type: 'string', description: 'Short slash-command slug (e.g. deal-review).' },
            name: { type: 'string' },
            description: { type: 'string' },
            instructions: { type: 'string', description: 'Markdown SKILL.md instructions.' },
            scope: { type: 'string', enum: ['personal', 'bot', 'org'] },
          },
        },
        outputSchema: { type: 'object', properties: { skillId: { type: 'string' }, status: { type: 'string' } } },
        sensitivity: 'confidential',
        sideEffects: ['state_mutation'],
        risk: 'medium',
        confirmation: 'none',
        idempotency: 'none',
        reversibility: 'reversible',
        handler: async (input, ctx) => {
          if (!this.ecosystemHandlers) throw new Error('ECOSYSTEM_HANDLERS_UNAVAILABLE');
          const args = input as {
            slug: string;
            name: string;
            description?: string;
            instructions: string;
            scope?: 'personal' | 'bot' | 'org';
          };
          return this.ecosystemHandlers.proposeSkill({
            slug: String(args.slug ?? ''),
            name: String(args.name ?? ''),
            description: String(args.description ?? ''),
            instructions: String(args.instructions ?? ''),
            scope: args.scope === 'org' || args.scope === 'bot' ? args.scope : 'personal',
            botId: String(ctx.botId ?? ''),
            actorUserId: String(ctx.actorUserId ?? ''),
          });
        },
      }),
      defineCapability({
        id: 'vault_browser_fill',
        version: '1.0',
        schema: { type: 'object' },
        operation: 'execute',
        description:
          'Zero-exposure KMS-brokered browser login autofill: verifies the active browser page hostname matches the stored entry and injects credentials directly without exposing passwords to prompts or logs.',
        inputSchema: {
          type: 'object',
          required: ['loginId'],
          properties: {
            loginId: { type: 'string', description: 'Browser Login Vault entry ID.' },
          },
        },
        outputSchema: { type: 'object', properties: { ok: { type: 'boolean' }, hostname: { type: 'string' } } },
        sensitivity: 'restricted',
        sideEffects: ['external_write'],
        risk: 'high',
        confirmation: 'explicit',
        idempotency: 'none',
        reversibility: 'irreversible',
        handler: async (input, ctx) => {
          if (!this.ecosystemHandlers) throw new Error('ECOSYSTEM_HANDLERS_UNAVAILABLE');
          const args = input as { loginId: string };
          return this.ecosystemHandlers.fillBrowserLogin({
            loginId: String(args.loginId ?? ''),
            botId: String(ctx.botId ?? ''),
            scopeKey: String(ctx.sandboxScope ?? 'default'),
            actorUserId: String(ctx.actorUserId ?? ''),
          });
        },
      }),
    ];

    for (const cap of caps) {
      this.gb.register(cap);
    }

    // Priority-80 Unattended / Handoff / External-Bridge Hard-Deny for ALL Grantbound admin capabilities (H-6, system-protected):
    // Coworkers may NEVER read org admin directories or mutate Grantbound Workforce inside unattended routines, webhooks, external bridges, or handoffs.
    for (const capId of ['workforce_admin_read', 'workforce_admin_routine', 'workforce_admin_high_risk'] as const) {
      this.gb.policy.registerSystemPolicy({
        id: `gb.sys.deny.unattended_workforce_admin.${capId}`,
        effect: 'deny',
        principal: { any: true },
        operation: 'execute',
        resource: { id: capId },
        priority: 80,
        conditions: [{ field: 'context.initiatorKind', op: 'neq', value: 'person' }],
      });
    }

    // Priority-80 Hard-Deny on Approval Resolution for read-only roles (system-protected)
    this.gb.policy.registerSystemPolicy({
      id: 'gb.sys.deny.approval_readonly',
      effect: 'deny',
      principal: { type: 'user' },
      operation: 'execute',
      resource: { id: 'cp.approval.resolve' },
      priority: 80,
      conditions: [
        { field: 'context.canWriteWorkspace', op: 'eq', value: false },
        { field: 'context.isPrivilegedApprover', op: 'eq', value: false },
      ],
    });

    // Priority-80 Capability-Aware Approval Floors (C-1, system-protected — cannot be bypassed by ANY channel approvalPolicy):
    // 1. Owner creation / owner-role mutation may ONLY be approved by an Owner.
    this.gb.policy.registerSystemPolicy({
      id: 'gb.sys.deny.approval_floor_owner_only',
      effect: 'deny',
      principal: { type: 'user' },
      operation: 'execute',
      resource: { id: 'cp.approval.resolve' },
      priority: 80,
      conditions: [
        { field: 'context.requiresOwnerFloor', op: 'eq', value: true },
        { field: 'context.isApproverOwner', op: 'eq', value: false },
      ],
    });
    // 2. Org Admin capabilities (workforce_admin_*, workforce_add_user, workforce_register_mcp, workforce_setup_*, org-scope memory/skill)
    //    may ONLY be approved by an Org Admin (owner or admin).
    this.gb.policy.registerSystemPolicy({
      id: 'gb.sys.deny.approval_floor_org_admin',
      effect: 'deny',
      principal: { type: 'user' },
      operation: 'execute',
      resource: { id: 'cp.approval.resolve' },
      priority: 80,
      conditions: [
        { field: 'context.requiresOrgAdminFloor', op: 'eq', value: true },
        { field: 'context.isApproverOrgAdmin', op: 'eq', value: false },
      ],
    });
    // 3. Personal-credential capabilities (user_oauth_obo connectors, vault_browser_fill, personal-scope memories/skills)
    //    may ONLY be approved by the original requester / credential owner (actor_only floor), never by another channel member.
    this.gb.policy.registerSystemPolicy({
      id: 'gb.sys.deny.approval_floor_actor_only',
      effect: 'deny',
      principal: { type: 'user' },
      operation: 'execute',
      resource: { id: 'cp.approval.resolve' },
      priority: 80,
      conditions: [
        { field: 'context.requiresActorOnlyFloor', op: 'eq', value: true },
        { field: 'context.isRequestingActor', op: 'eq', value: false },
      ],
    });

    // Priority-50 External-Input Guardrail (`effect: 'escalate'`, system-protected):
    // Whenever a run has read untrusted external input (context.externalInputGuardrail === true),
    // any ALREADY-PERMITTED state-mutating or outbound capability escalates to mandatory human_review
    // without ever granting access on its own or overriding explicit denies.
    for (const capId of GUARDRAIL_ESCALATED_CAPS) {
      this.gb.policy.registerSystemPolicy({
        id: `gb.sys.p50.external_input_guardrail.${capId}`,
        effect: 'escalate',
        principal: { any: true },
        operation: 'execute',
        resource: { id: capId },
        priority: 50,
        conditions: [{ field: 'context.externalInputGuardrail', op: 'eq', value: true }],
        obligations: [{ type: 'require_confirmation', mode: 'human_review' }, { type: 'write_receipt' }],
      });
    }

    // Control-Plane Multi-Role RBAC Authorization Policies (batched into a single revision bump)
    const cpOps: PolicyBatchOperation[] = [];
    const allowOp = (input: PolicyInput) => cpOps.push({ type: 'allow', input });

    // 0. Organization Owner authority (owner-only actions such as managing/demoting Owners)
    allowOp({
      id: 'gb.sys.cp.owner_role.owner',
      principal: { type: 'user' },
      operation: 'execute',
      resource: { id: 'cp.org_owner.*' },
      priority: 35,
      conditions: [{ field: 'subject.attributes.roles', op: 'contains', value: 'owner' }],
    });

    // 1. Org Administration (owner, admin) — includes privileged bot provisioning & admin bot access
    for (const adminRole of ['owner', 'admin'] as const) {
      allowOp({
        id: `gb.sys.cp.admin_only.${adminRole}`,
        principal: { type: 'user' },
        operation: 'execute',
        resource: { id: 'cp.admin.*' },
        priority: 30,
        conditions: [{ field: 'subject.attributes.roles', op: 'contains', value: adminRole }],
      });
      allowOp({
        id: `gb.sys.cp.owner_or_admin.${adminRole}`,
        principal: { type: 'user' },
        operation: 'execute',
        resource: { id: 'cp.owner.*' },
        priority: 30,
        conditions: [{ field: 'subject.attributes.roles', op: 'contains', value: adminRole }],
      });
      allowOp({
        id: `gb.sys.cp.bot_provision_privileged.${adminRole}`,
        principal: { type: 'user' },
        operation: 'execute',
        resource: { id: 'cp.bot.provision_privileged' },
        priority: 30,
        conditions: [{ field: 'subject.attributes.roles', op: 'contains', value: adminRole }],
      });
      allowOp({
        id: `gb.sys.cp.bot_access.org_admin.${adminRole}`,
        principal: { type: 'user' },
        operation: 'execute',
        resource: { id: 'cp.bot.access.*' },
        priority: 30,
        conditions: [
          { field: 'subject.attributes.roles', op: 'contains', value: adminRole },
          { field: 'context.sameOrg', op: 'eq', value: true },
        ],
      });
    }

    // 2. Security Administration (owner, admin, security_admin)
    for (const secRole of ['owner', 'admin', 'security_admin'] as const) {
      allowOp({
        id: `gb.sys.cp.security.${secRole}`,
        principal: { type: 'user' },
        operation: 'execute',
        resource: { id: 'cp.security.*' },
        priority: 30,
        conditions: [{ field: 'subject.attributes.roles', op: 'contains', value: secRole }],
      });
      allowOp({
        id: `gb.sys.cp.revert_checkpoint.${secRole}`,
        principal: { type: 'user' },
        operation: 'execute',
        resource: { id: 'workspace_revert_checkpoint' },
        priority: 30,
        conditions: [{ field: 'subject.attributes.roles', op: 'contains', value: secRole }],
      });
    }
    allowOp({
      id: 'gb.sys.cp.bot_access.security_admin',
      principal: { type: 'user' },
      operation: 'execute',
      resource: { id: 'cp.bot.access.*' },
      priority: 30,
      conditions: [
        { field: 'subject.attributes.roles', op: 'contains', value: 'security_admin' },
        { field: 'context.sameOrg', op: 'eq', value: true },
      ],
    });

    // 2b. Bot Owner Access & Share-Based Access
    allowOp({
      id: 'gb.sys.cp.bot_access.owner',
      principal: { type: 'user' },
      operation: 'execute',
      resource: { id: 'cp.bot.access.*' },
      priority: 28,
      conditions: [
        { field: 'context.sameOrg', op: 'eq', value: true },
        { field: 'context.isBotOwner', op: 'eq', value: true },
      ],
    });
    allowOp({
      id: 'gb.sys.cp.bot_access.shared',
      principal: { type: 'user' },
      operation: 'execute',
      resource: { id: 'cp.bot.access.*' },
      priority: 25,
      conditions: [
        { field: 'context.sameOrg', op: 'eq', value: true },
        { field: 'context.sharedAccessMatch', op: 'eq', value: true },
      ],
    });

    // 2c. Approval Resolution Policies (`cp.approval.resolve`)
    allowOp({
      id: 'gb.sys.cp.approval.admins_only',
      principal: { type: 'user' },
      operation: 'execute',
      resource: { id: 'cp.approval.resolve' },
      priority: 30,
      conditions: [
        { field: 'context.sameOrg', op: 'eq', value: true },
        { field: 'context.approvalPolicy', op: 'eq', value: 'admins_only' },
        { field: 'context.isPrivilegedApprover', op: 'eq', value: true },
      ],
    });
    allowOp({
      id: 'gb.sys.cp.approval.actor_only',
      principal: { type: 'user' },
      operation: 'execute',
      resource: { id: 'cp.approval.resolve' },
      priority: 30,
      conditions: [
        { field: 'context.sameOrg', op: 'eq', value: true },
        { field: 'context.approvalPolicy', op: 'eq', value: 'actor_only' },
        { field: 'context.isRequestingActor', op: 'eq', value: true },
      ],
    });
    allowOp({
      id: 'gb.sys.cp.approval.group_only_admin',
      principal: { type: 'user' },
      operation: 'execute',
      resource: { id: 'cp.approval.resolve' },
      priority: 30,
      conditions: [
        { field: 'context.sameOrg', op: 'eq', value: true },
        { field: 'context.approvalPolicy', op: 'eq', value: 'group_only' },
        { field: 'context.isPrivilegedApprover', op: 'eq', value: true },
      ],
    });
    allowOp({
      id: 'gb.sys.cp.approval.group_only_member',
      principal: { type: 'user' },
      operation: 'execute',
      resource: { id: 'cp.approval.resolve' },
      priority: 28,
      conditions: [
        { field: 'context.sameOrg', op: 'eq', value: true },
        { field: 'context.approvalPolicy', op: 'eq', value: 'group_only' },
        { field: 'context.isChannelMember', op: 'eq', value: true },
        { field: 'context.inTargetApproverGroup', op: 'eq', value: true },
      ],
    });
    allowOp({
      id: 'gb.sys.cp.approval.default_actor',
      principal: { type: 'user' },
      operation: 'execute',
      resource: { id: 'cp.approval.resolve' },
      priority: 25,
      conditions: [
        { field: 'context.sameOrg', op: 'eq', value: true },
        { field: 'context.approvalPolicy', op: 'eq', value: 'default' },
        { field: 'context.isRequestingActor', op: 'eq', value: true },
      ],
    });
    allowOp({
      id: 'gb.sys.cp.approval.default_privileged',
      principal: { type: 'user' },
      operation: 'execute',
      resource: { id: 'cp.approval.resolve' },
      priority: 25,
      conditions: [
        { field: 'context.sameOrg', op: 'eq', value: true },
        { field: 'context.approvalPolicy', op: 'eq', value: 'default' },
        { field: 'context.isPrivilegedApprover', op: 'eq', value: true },
      ],
    });
    allowOp({
      id: 'gb.sys.cp.approval.default_group_member',
      principal: { type: 'user' },
      operation: 'execute',
      resource: { id: 'cp.approval.resolve' },
      priority: 24,
      conditions: [
        { field: 'context.sameOrg', op: 'eq', value: true },
        { field: 'context.approvalPolicy', op: 'eq', value: 'default' },
        { field: 'context.isGroupMultiBotChannel', op: 'eq', value: true },
        { field: 'context.isChannelMember', op: 'eq', value: true },
        { field: 'context.requiresOwnerFloor', op: 'eq', value: false },
        { field: 'context.requiresOrgAdminFloor', op: 'eq', value: false },
        { field: 'context.requiresActorOnlyFloor', op: 'eq', value: false },
      ],
    });
    allowOp({
      id: 'gb.sys.cp.approval.default_approver_group',
      principal: { type: 'user' },
      operation: 'execute',
      resource: { id: 'cp.approval.resolve' },
      priority: 23,
      conditions: [
        { field: 'context.sameOrg', op: 'eq', value: true },
        { field: 'context.approvalPolicy', op: 'eq', value: 'default' },
        { field: 'context.isChannelMember', op: 'eq', value: true },
        { field: 'context.inTargetApproverGroup', op: 'eq', value: true },
        { field: 'context.requiresOwnerFloor', op: 'eq', value: false },
        { field: 'context.requiresOrgAdminFloor', op: 'eq', value: false },
        { field: 'context.requiresActorOnlyFloor', op: 'eq', value: false },
      ],
    });

    // 3. Organization-wide Read-Only Audit & Compliance
    for (const auditRole of ['owner', 'admin', 'security_admin', 'auditor'] as const) {
      allowOp({
        id: `gb.sys.cp.audit.${auditRole}`,
        principal: { type: 'user' },
        operation: 'execute',
        resource: { id: 'cp.audit.*' },
        priority: 30,
        conditions: [{ field: 'subject.attributes.roles', op: 'contains', value: auditRole }],
      });
    }

    // 4. Team / Group Management
    for (const orgTeamRole of ['owner', 'admin'] as const) {
      allowOp({
        id: `gb.sys.cp.team.${orgTeamRole}`,
        principal: { type: 'user' },
        operation: 'execute',
        resource: { id: 'cp.team.*' },
        priority: 30,
        conditions: [{ field: 'subject.attributes.roles', op: 'contains', value: orgTeamRole }],
      });
    }
    allowOp({
      id: 'gb.sys.cp.team.team_admin_create',
      principal: { type: 'user' },
      operation: 'execute',
      resource: { id: 'cp.team.create' },
      priority: 30,
      conditions: [{ field: 'subject.attributes.roles', op: 'contains', value: 'team_admin' }],
    });
    allowOp({
      id: 'gb.sys.cp.team.group_admin',
      principal: { type: 'user' },
      operation: 'execute',
      resource: { id: 'cp.team.update' },
      priority: 25,
      conditions: [
        { field: 'context.isGroupAdmin', op: 'eq', value: true },
        { field: 'context.canWriteWorkspace', op: 'eq', value: true },
      ],
    });
    allowOp({
      id: 'gb.sys.cp.team.manage_scoped',
      principal: { type: 'user' },
      operation: 'execute',
      resource: { id: 'cp.team.manage' },
      priority: 25,
      conditions: [
        { field: 'context.isGroupAdmin', op: 'eq', value: true },
        { field: 'context.canWriteWorkspace', op: 'eq', value: true },
      ],
    });

    // 5. Resource Owner Management
    allowOp({
      id: 'gb.sys.cp.owner_or_admin.owner',
      principal: { type: 'user' },
      operation: 'execute',
      resource: { id: 'cp.owner.*' },
      priority: 25,
      conditions: [
        { field: 'context.isResourceOwner', op: 'eq', value: true },
        { field: 'context.canWriteWorkspace', op: 'eq', value: true },
      ],
    });

    // 6. Standard Workspace Write Access (excludes pure viewer / pure auditor roles)
    for (const writeRole of ['owner', 'admin', 'security_admin', 'team_admin', 'member'] as const) {
      allowOp({
        id: `gb.sys.cp.member_write.${writeRole}`,
        principal: { type: 'user' },
        operation: 'execute',
        resource: { id: 'cp.member.*' },
        priority: 25,
        conditions: [{ field: 'subject.attributes.roles', op: 'contains', value: writeRole }],
      });
    }

    // 7. Governed Data Reads for Memory & Transcript Resources (`gb.read()`)
    allowOp({
      id: 'gb.sys.data.read_channel_resources',
      principal: { type: 'user' },
      operation: 'read',
      resource: { id: 'data.*' },
      priority: 25,
      conditions: [
        { field: 'context.sameOrg', op: 'eq', value: true },
        { field: 'context.channelMemberOrAdmin', op: 'eq', value: true },
      ],
    });

    this.gb.policy.batch(cpOps);
  }

  private userHasWriteRole(user: WorkforceUser): boolean {
    return user.roles.some((r) => r === 'owner' || r === 'admin' || r === 'security_admin' || r === 'team_admin' || r === 'member');
  }

  isOwner(user: WorkforceUser): boolean {
    return this.authorizeControlPlaneActionSync({ actor: user, resourceId: 'cp.org_owner.access' }).allowed;
  }

  isOrgAdmin(user: WorkforceUser): boolean {
    return this.authorizeControlPlaneActionSync({ actor: user, resourceId: 'cp.admin.access' }).allowed;
  }

  isSecurityAdmin(user: WorkforceUser): boolean {
    return this.authorizeControlPlaneActionSync({ actor: user, resourceId: 'cp.security.access' }).allowed;
  }

  canReadOrgAudit(user: WorkforceUser): boolean {
    return this.authorizeControlPlaneActionSync({ actor: user, resourceId: 'cp.audit.read' }).allowed;
  }

  canCreateGroups(user: WorkforceUser): boolean {
    return this.authorizeControlPlaneActionSync({ actor: user, resourceId: 'cp.team.create' }).allowed;
  }

  canManageGroups(user: WorkforceUser, isGroupAdmin = false): boolean {
    if (isGroupAdmin) {
      return this.authorizeControlPlaneActionSync({
        actor: user,
        resourceId: 'cp.team.update',
        context: { isGroupAdmin: true },
      }).allowed;
    }
    return this.canCreateGroups(user);
  }

  canUpdateSpecificGroup(user: WorkforceUser, isGroupAdmin: boolean): boolean {
    return this.authorizeControlPlaneActionSync({
      actor: user,
      resourceId: 'cp.team.update',
      context: { isGroupAdmin },
    }).allowed;
  }

  canWriteWorkspace(user: WorkforceUser): boolean {
    return this.authorizeControlPlaneActionSync({ actor: user, resourceId: 'cp.member.write' }).allowed;
  }

  async authorizeControlPlaneAction(params: {
    actor: WorkforceUser;
    resourceId: string;
    isResourceOwner?: boolean;
    context?: Record<string, unknown>;
  }): Promise<{ allowed: boolean; reasonCode: string }> {
    if (!params.actor.active) {
      return { allowed: false, reasonCode: 'ACTOR_INACTIVE' };
    }
    const decision = await this.gb.authorize({
      subject: this.userSubject(params.actor),
      operation: 'execute',
      resource: { id: params.resourceId },
      purpose: 'control_plane_action',
      context: {
        orgId: params.actor.orgId,
        isResourceOwner: Boolean(params.isResourceOwner),
        canWriteWorkspace: this.userHasWriteRole(params.actor),
        ...(params.context ?? {}),
      },
    });
    return { allowed: decision.effect === 'allow', reasonCode: decision.reasonCode };
  }

  authorizeControlPlaneActionSync(params: {
    actor: WorkforceUser;
    resourceId: string;
    isResourceOwner?: boolean;
    context?: Record<string, unknown>;
  }): { allowed: boolean; reasonCode: string } {
    if (!params.actor.active) {
      return { allowed: false, reasonCode: 'ACTOR_INACTIVE' };
    }
    const req = {
      subject: this.userSubject(params.actor),
      operation: 'execute' as const,
      resource: { id: params.resourceId },
      purpose: 'control_plane_action',
      context: {
        orgId: params.actor.orgId,
        isResourceOwner: Boolean(params.isResourceOwner),
        canWriteWorkspace: this.userHasWriteRole(params.actor),
        ...(params.context ?? {}),
      },
    };
    const decision = this.gb.authorizeSync(req);
    return { allowed: decision.effect === 'allow', reasonCode: decision.reasonCode };
  }

  botSubject(bot: BotProfile, actorUser: WorkforceUser): Subject {
    return {
      id: `bot:${bot.kind}:${bot.orgId}:${bot.id}`,
      type: 'agent',
      authenticated: true,
      attributes: {
        orgId: bot.orgId,
        botId: bot.id,
        botKind: bot.kind,
        allowedCapabilities: bot.allowedCapabilities,
        actorUserId: actorUser.id,
        actorGroups: actorUser.groups,
        actorRoles: actorUser.roles,
      },
    };
  }

  userSubject(user: WorkforceUser): Subject {
    return {
      id: `user:${user.orgId}:${user.id}`,
      type: 'user',
      authenticated: true,
      attributes: {
        orgId: user.orgId,
        email: user.email,
        roles: user.roles,
        groups: user.groups,
      },
    };
  }

  canProvisionPrivilegedBot(user: WorkforceUser): boolean {
    return this.authorizeControlPlaneActionSync({
      actor: user,
      resourceId: 'cp.bot.provision_privileged',
    }).allowed;
  }

  installBotSharePolicy(share: BotShare): void {
    const policyId = `bot.share.${share.id}`;
    const conditions: PolicyInput['conditions'] = [
      { field: 'context.sameOrg', op: 'eq', value: true },
    ];
    let principal: PolicyInput['principal'] = { type: 'user' };
    if (share.targetType === 'user') {
      principal = { id: `user:${share.orgId}:${share.targetId}` };
    } else if (share.targetType === 'group') {
      conditions.push({ field: 'subject.attributes.groups', op: 'contains', value: share.targetId });
    } else if (share.targetType === 'org') {
      conditions.push({ field: 'subject.attributes.orgId', op: 'eq', value: share.targetId });
    }
    this.gb.policy.allow({
      id: policyId,
      principal,
      operation: 'execute',
      resource: { id: `cp.bot.access.${share.botId}` },
      priority: 26,
      conditions,
    });
  }

  removeBotSharePolicy(shareId: string): void {
    this.gb.policy.remove(`bot.share.${shareId}`);
  }

  authorizeBotAccessSync(params: {
    user: WorkforceUser;
    bot: BotProfile;
    shares?: readonly BotShare[];
  }): { allowed: boolean; reason: string } {
    const { user, bot, shares = [] } = params;
    if (user.orgId !== bot.orgId) return { allowed: false, reason: 'ORG_MISMATCH' };
    if (!user.active) return { allowed: false, reason: 'USER_INACTIVE' };
    const matchedShare = shares.find(
      (s) =>
        (s.targetType === 'org' && s.targetId === user.orgId) ||
        (s.targetType === 'user' && s.targetId === user.id) ||
        (s.targetType === 'group' && user.groups.includes(s.targetId)),
    );
    const decision = this.gb.authorizeSync({
      subject: this.userSubject(user),
      operation: 'execute',
      resource: { id: `cp.bot.access.${bot.id}` },
      purpose: 'bot_access_check',
      context: {
        orgId: user.orgId,
        sameOrg: user.orgId === bot.orgId,
        isBotOwner: bot.ownerUserId === user.id,
        sharedAccessMatch: Boolean(matchedShare),
      },
    });
    if (decision.effect !== 'allow') {
      return { allowed: false, reason: 'NOT_SHARED' };
    }
    if (bot.ownerUserId === user.id) return { allowed: true, reason: 'OWNER' };
    if (user.roles.includes('owner') || user.roles.includes('admin')) return { allowed: true, reason: 'ORG_ADMIN' };
    if (user.roles.includes('security_admin')) return { allowed: true, reason: 'SECURITY_ADMIN' };
    if (matchedShare?.targetType === 'org') return { allowed: true, reason: 'SHARED_WITH_ORG' };
    if (matchedShare?.targetType === 'user') return { allowed: true, reason: 'SHARED_WITH_USER' };
    if (matchedShare?.targetType === 'group') return { allowed: true, reason: `SHARED_WITH_GROUP:${matchedShare.targetId}` };
    return { allowed: true, reason: decision.reasonCode || 'GRANTBOUND_POLICY_ALLOWED' };
  }

  classifyApprovalFloor(ap: PendingApproval): {
    requiresOwnerFloor: boolean;
    requiresOrgAdminFloor: boolean;
    requiresActorOnlyFloor: boolean;
  } {
    const cap = ap.capability;
    const input = (ap.input && typeof ap.input === 'object' ? ap.input : {}) as Record<string, unknown>;
    const params = (input.params && typeof input.params === 'object' ? input.params : input) as Record<string, unknown>;

    // 1. Owner creation / Owner-role mutations -> Owner-only floor
    const rawRoles = params.roles ?? params.role;
    const roleTokens = Array.isArray(rawRoles)
      ? rawRoles.map((r) => String(r).trim().toLowerCase())
      : typeof rawRoles === 'string'
        ? [rawRoles.trim().toLowerCase()]
        : [];
    const touchesOwnerRole = roleTokens.includes('owner');
    const requiresOwnerFloor =
      (cap === 'workforce_add_user' && touchesOwnerRole) ||
      (cap === 'workforce_admin_high_risk' &&
        (input.action === 'add_privileged_user' || input.action === 'update_user_roles') &&
        touchesOwnerRole);

    // 2. Org Admin capabilities -> Org Admin floor (owner or admin)
    const scopeVal = typeof params.scope === 'string' ? params.scope.trim().toLowerCase() : '';
    const isAdminCap =
      cap.startsWith('workforce_admin_') ||
      cap.startsWith('workforce_setup_') ||
      cap === 'workforce_add_user' ||
      cap === 'workforce_register_mcp' ||
      cap === 'workforce_create_bot' ||
      cap === 'workforce_create_channel' ||
      cap === 'workforce_create_routine' ||
      ((cap === 'propose_memory' || cap === 'skill_propose') && scopeVal === 'org');
    const requiresOrgAdminFloor = isAdminCap || requiresOwnerFloor;

    // 3. Personal-credential capabilities -> actor_only floor (only original requester / credential owner)
    let isUserOAuthOboConnector = false;
    if (cap === 'connector_invoke') {
      const connectorId = typeof input.connectorId === 'string' ? input.connectorId.trim() : '';
      if (connectorId) {
        const conn = this.connectors?.getConnector(connectorId);
        // Fail closed for built-in user_oauth_obo connectors (even if connector registry is absent)
        if (conn) {
          isUserOAuthOboConnector = conn.authMode === 'user_oauth_obo';
        } else if (['m365', 'google_workspace', 'slack', 'salesforce', 'jira', 'github'].includes(connectorId)) {
          isUserOAuthOboConnector = true;
        }
      }
    }
    const isPersonalMemoryOrSkill =
      (cap === 'propose_memory' || cap === 'skill_propose') && (scopeVal === '' || scopeVal === 'personal');
    const requiresActorOnlyFloor =
      isUserOAuthOboConnector || cap === 'vault_browser_fill' || isPersonalMemoryOrSkill;

    return {
      requiresOwnerFloor,
      requiresOrgAdminFloor,
      requiresActorOnlyFloor,
    };
  }

  authorizeApprovalSync(params: {
    user: WorkforceUser;
    approval: PendingApproval;
    channel?: Channel;
  }): { allowed: boolean; reason: string } {
    const { user, approval: ap, channel } = params;
    if (!user.active || user.orgId !== ap.orgId) {
      return { allowed: false, reason: 'USER_INACTIVE_OR_WRONG_ORG' };
    }
    const isPrivilegedApprover = this.isSecurityAdmin(user);
    const isApproverOrgAdmin = this.isOrgAdmin(user);
    const isApproverOwner = this.isOwner(user);
    const canWrite = this.canWriteWorkspace(user);
    const rawPolicy = channel?.permissions?.approvalPolicy;
    const approvalPolicy =
      rawPolicy === 'admins_only' || rawPolicy === 'actor_only' || rawPolicy === 'group_only'
        ? rawPolicy
        : 'default';
    const isChannelMember = Boolean(channel?.memberUserIds.includes(user.id));
    const targetGroup =
      approvalPolicy === 'group_only'
        ? (channel?.permissions?.approverGroupId ?? ap.approverGroup ?? 'approvers')
        : ap.approverGroup;
    const inTargetApproverGroup = Boolean(targetGroup && user.groups.includes(targetGroup));
    const { requiresOwnerFloor, requiresOrgAdminFloor, requiresActorOnlyFloor } = this.classifyApprovalFloor(ap);

    const decision = this.gb.authorizeSync({
      subject: this.userSubject(user),
      operation: 'execute',
      resource: { id: 'cp.approval.resolve' },
      purpose: 'approval_resolution_check',
      context: {
        orgId: user.orgId,
        sameOrg: user.orgId === ap.orgId,
        canWriteWorkspace: canWrite,
        isPrivilegedApprover,
        isApproverOrgAdmin,
        isApproverOwner,
        approvalPolicy,
        isRequestingActor: user.id === ap.actorUserId,
        isChannelMember,
        isGroupMultiBotChannel: channel?.kind === 'group_multi_bot',
        inTargetApproverGroup,
        requiresOwnerFloor,
        requiresOrgAdminFloor,
        requiresActorOnlyFloor,
      },
    });

    if (decision.effect !== 'allow') {
      if (requiresOwnerFloor && !isApproverOwner) return { allowed: false, reason: 'CAPABILITY_REQUIRES_OWNER' };
      if (requiresOrgAdminFloor && !isApproverOrgAdmin) return { allowed: false, reason: 'CAPABILITY_REQUIRES_ORG_ADMIN' };
      if (requiresActorOnlyFloor && user.id !== ap.actorUserId) {
        return { allowed: false, reason: 'CAPABILITY_REQUIRES_ACTOR_ONLY' };
      }
      if (!isPrivilegedApprover && !canWrite) return { allowed: false, reason: 'READ_ONLY_ROLE_CANNOT_APPROVE' };
      if (approvalPolicy === 'admins_only') return { allowed: false, reason: 'CHANNEL_ADMINS_ONLY' };
      if (approvalPolicy === 'actor_only') return { allowed: false, reason: 'CHANNEL_ACTOR_ONLY' };
      if (approvalPolicy === 'group_only') return { allowed: false, reason: `REQUIRES_GROUP:${targetGroup ?? 'approvers'}` };
      return { allowed: false, reason: 'NOT_AUTHORIZED_APPROVER' };
    }
    if (approvalPolicy === 'admins_only') return { allowed: true, reason: 'ADMIN_OR_SECURITY_ADMIN' };
    if (approvalPolicy === 'actor_only') return { allowed: true, reason: 'REQUESTING_ACTOR' };
    if (approvalPolicy === 'group_only') {
      return isPrivilegedApprover
        ? { allowed: true, reason: 'ADMIN_OR_SECURITY_ADMIN' }
        : { allowed: true, reason: `APPROVER_GROUP:${targetGroup ?? 'approvers'}` };
    }
    if (user.id === ap.actorUserId) return { allowed: true, reason: 'REQUESTING_ACTOR' };
    if (isPrivilegedApprover) return { allowed: true, reason: 'ADMIN_OR_SECURITY_ADMIN' };
    if (channel?.kind === 'group_multi_bot' && isChannelMember) return { allowed: true, reason: 'CHANNEL_MEMBER' };
    if (targetGroup && isChannelMember && inTargetApproverGroup) return { allowed: true, reason: `APPROVER_GROUP:${targetGroup}` };
    return { allowed: true, reason: decision.reasonCode || 'GRANTBOUND_POLICY_ALLOWED' };
  }

  removeBotPolicies(botId: string): void {
    const prefix = `bot.${botId}.allow.`;
    const sharePrefix = `bot.share.`;
    const ops: PolicyBatchOperation[] = [];
    for (const rule of this.gb.policy.list()) {
      if (rule.id.startsWith(prefix)) {
        ops.push({ type: 'remove', id: rule.id });
      }
      if (rule.id.startsWith(sharePrefix) && rule.resource.id === `cp.bot.access.${botId}`) {
        ops.push({ type: 'remove', id: rule.id });
      }
    }
    if (ops.length > 0) this.gb.policy.batch(ops);
  }

  expandBotCapabilityIds(bot: BotProfile): string[] {
    const out = new Set<string>();
    for (const capId of bot.allowedCapabilities) {
      if (capId === WORKFORCE_MANAGE_BUNDLE_ID) {
        for (const adminCap of WORKFORCE_ADMIN_CAPABILITY_IDS) out.add(adminCap);
      } else {
        out.add(capId);
      }
    }
    return [...out];
  }

  installBotPolicies(bot: BotProfile): void {
    const principalId = `bot:${bot.kind}:${bot.orgId}:${bot.id}`;
    const prefix = `bot.${bot.id}.allow.`;
    const capIds = this.expandBotCapabilityIds(bot);
    const ops: PolicyBatchOperation[] = [];
    for (const rule of this.gb.policy.list()) {
      if (rule.id.startsWith(prefix)) {
        ops.push({ type: 'remove', id: rule.id });
      }
    }
    for (const capId of capIds) {
      ops.push({
        type: 'allow',
        input: {
          id: `bot.${bot.id}.allow.${capId}`,
          principal: { id: principalId },
          operation: ['discover', 'execute', 'delegate'],
          resource: { id: capId },
          priority: 20,
          obligations: [{ type: 'write_receipt' }],
        },
      });
    }
    if (ops.length > 0) this.gb.policy.batch(ops);
  }

  getPolicyMatrix(bots: readonly BotProfile[]): PolicyMatrixRow[] {
    const rows: PolicyMatrixRow[] = [];
    for (const bot of bots) {
      const expanded = new Set(this.expandBotCapabilityIds(bot));
      const capList: string[] = [
        ...CORE_CAPABILITY_IDS,
        ...(expanded.has('workforce_admin_read') ? WORKFORCE_ADMIN_CAPABILITY_IDS : []),
      ];
      for (const capId of capList) {
        const res = this.gb.getResource(capId);
        const allowed = expanded.has(capId);
        const confirmation = res && 'confirmation' in res ? String(res.confirmation) : 'none';
        const risk = res && 'risk' in res ? String(res.risk) : 'low';
        const guardrailProtected = GUARDRAIL_ESCALATED_CAPS.has(capId);
        const resource = capId.startsWith('workspace_')
          ? 'Sandbox FS'
          : capId.startsWith('computer_')
            ? 'Isolated Computer'
            : capId.startsWith('connector_')
              ? 'Enterprise Connectors'
              : capId.startsWith('workforce_admin_')
                ? 'Grantbound Control Plane'
                : capId === 'bot_handoff' || capId === 'human_ask'
                  ? 'Collaboration'
                  : 'Mail / External';
        let mode: PolicyMatrixRow['mode'] = 'denied';
        if (allowed) {
          mode = confirmation !== 'none' ? 'prepare_confirm' : guardrailProtected ? 'guardrail_escalated' : 'allow';
        }
        rows.push({
          botId: bot.id,
          botName: bot.name,
          capability: capId,
          resource,
          risk,
          mode,
          guardrailProtected,
        });
      }
    }
    return rows;
  }

  async inspectEffectivePermissions(params: {
    user: WorkforceUser;
    bot?: BotProfile;
    botAccess: { allowed: boolean; reason: string };
    channel?: Channel;
    channelAccess: { allowed: boolean; reason: string };
    canApproveInChannel: { allowed: boolean; reason: string };
    guardrailArmed: boolean;
  }): Promise<EffectivePermissionReport> {
    const cpResources = [
      'cp.org_owner.access',
      'cp.admin.users',
      'cp.admin.bridges',
      'cp.admin.connectors_mcp',
      'cp.security.kill_org',
      'cp.security.resume_all',
      'cp.audit.export',
      'cp.team.create',
      'cp.member.write',
      'cp.owner.bot_manage',
    ];
    const controlPlane: Record<string, { allowed: boolean; reasonCode: string }> = {};
    for (const resId of cpResources) {
      controlPlane[resId] = this.authorizeControlPlaneActionSync({
        actor: params.user,
        resourceId: resId,
        isResourceOwner: Boolean(params.bot && params.bot.ownerUserId === params.user.id),
      });
    }

    const capabilities: EffectiveCapabilityDecision[] = [];
    if (params.bot) {
      const channelCeiling = params.channel?.permissions?.allowedCapabilities;
      const requireAllWrites = Boolean(params.channel?.permissions?.requireApprovalForAllWrites);
      const userCanWrite = this.canWriteWorkspace(params.user);
      for (const capId of CORE_CAPABILITY_IDS) {
        const res = this.gb.getResource(capId);
        const risk = res && 'risk' in res ? String(res.risk) : 'low';
        const resource = capId.startsWith('workspace_')
          ? 'Sandbox FS'
          : capId.startsWith('computer_')
            ? 'Isolated Computer'
            : capId.startsWith('connector_')
              ? 'Enterprise Connectors'
              : capId === 'bot_handoff' || capId === 'human_ask'
                ? 'Collaboration'
                : 'Mail / External';
        const blockedByChannelCeiling = Boolean(
          channelCeiling && channelCeiling.length > 0 && !channelCeiling.includes(capId),
        );
        if (!params.botAccess.allowed) {
          capabilities.push({
            capability: capId,
            resource,
            risk,
            effect: 'denied',
            reasonCode: 'BOT_ACCESS_DENIED',
            blockedByChannelCeiling: false,
            guardrailEscalated: false,
          });
          continue;
        }
        if (!userCanWrite) {
          capabilities.push({
            capability: capId,
            resource,
            risk,
            effect: 'denied',
            reasonCode: 'READ_ONLY_ROLE',
            blockedByChannelCeiling: false,
            guardrailEscalated: false,
          });
          continue;
        }
        if (blockedByChannelCeiling) {
          capabilities.push({
            capability: capId,
            resource,
            risk,
            effect: 'denied',
            reasonCode: 'CHANNEL_CAPABILITY_CEILING',
            blockedByChannelCeiling: true,
            guardrailEscalated: false,
          });
          continue;
        }
        const sim = await this.simulatePolicy({
          bot: params.bot,
          actorUser: params.user,
          capability: capId,
          initiatorKind: 'person',
          externalInputGuardrail: params.guardrailArmed,
        });
        const guardrailEscalated =
          params.guardrailArmed && GUARDRAIL_ESCALATED_CAPS.has(capId) && sim.effect === 'allow';
        let effect: EffectiveCapabilityDecision['effect'] = 'denied';
        if (sim.effect === 'allow') {
          if (guardrailEscalated) {
            effect = 'human_review';
          } else if (sim.requiresHumanApproval || (requireAllWrites && GUARDRAIL_ESCALATED_CAPS.has(capId))) {
            effect = 'prepare_confirm';
          } else {
            effect = 'allow';
          }
        }
        capabilities.push({
          capability: capId,
          resource,
          risk,
          effect,
          reasonCode: guardrailEscalated ? 'PRIORITY_50_GUARDRAIL_ESCALATED' : sim.reasonCode,
          blockedByChannelCeiling: false,
          guardrailEscalated,
        });
      }
    }

    return {
      userId: params.user.id,
      userRoles: params.user.roles,
      userGroups: params.user.groups,
      botId: params.bot?.id,
      channelId: params.channel?.id,
      guardrailArmed: params.guardrailArmed,
      botAccess: params.botAccess,
      channelAccess: params.channelAccess,
      canApproveInChannel: params.canApproveInChannel,
      controlPlane,
      capabilities,
    };
  }

  async simulatePolicy(params: {
    bot: BotProfile;
    actorUser: WorkforceUser;
    capability: string;
    initiatorKind: InitiatorKind;
    externalInputGuardrail: boolean;
  }): Promise<PolicySimulationResult> {
    if (!this.canWriteWorkspace(params.actorUser)) {
      return {
        botId: params.bot.id,
        capability: params.capability,
        initiatorKind: params.initiatorKind,
        externalInputGuardrail: params.externalInputGuardrail,
        effect: 'deny',
        requiresHumanApproval: false,
        unattendedHalted: false,
        reasonCode: 'READ_ONLY_ROLE_DENIED',
        matchedObligations: [],
      };
    }
    const sub = this.botSubject(params.bot, params.actorUser);
    const decision = await this.gb.authorize({
      subject: sub,
      operation: 'execute',
      resource: { id: params.capability },
      proposedInput: {},
      purpose: `${params.initiatorKind}_dry_run`,
      context: {
        orgId: params.bot.orgId,
        botId: params.bot.id,
        actorUserId: params.actorUser.id,
        initiatorKind: params.initiatorKind,
        externalInputGuardrail: params.externalInputGuardrail,
      },
    });
    const capRes = this.gb.getResource(params.capability);
    const capConfirm = capRes && 'confirmation' in capRes ? String(capRes.confirmation) : 'none';
    const obligations = (decision.obligations ?? []).map((o) => o.type);
    const requiresHumanApproval =
      decision.effect === 'allow' &&
      (capConfirm !== 'none' || obligations.includes('require_confirmation') || obligations.includes('human_review'));
    const unattendedHalted =
      requiresHumanApproval && params.initiatorKind !== 'person' && params.externalInputGuardrail;

    return {
      botId: params.bot.id,
      capability: params.capability,
      initiatorKind: params.initiatorKind,
      externalInputGuardrail: params.externalInputGuardrail,
      effect: unattendedHalted ? 'deny' : decision.effect,
      requiresHumanApproval,
      unattendedHalted,
      reasonCode: unattendedHalted ? 'PRIORITY_50_UNATTENDED_HALT' : decision.reasonCode,
      matchedObligations: obligations,
    };
  }

  signRunAssertion(input: Omit<SignedRunAssertion, 'signature'> & { signature?: string }): SignedRunAssertion {
    const { signature: _ignored, ...clean } = input;
    const payload = JSON.stringify(clean);
    const signature = createHmac('sha256', this.assertionSigningKey).update(payload).digest('hex');
    return { ...clean, signature };
  }

  verifyRunAssertion(assertion: SignedRunAssertion): boolean {
    const { signature, ...rest } = assertion;
    const expected = createHmac('sha256', this.assertionSigningKey).update(JSON.stringify(rest)).digest('hex');
    if (signature.length !== expected.length) return false;
    return timingSafeEqual(Buffer.from(signature, 'utf8'), Buffer.from(expected, 'utf8'));
  }

  mintActionToken(userId: string, requestId: string, inputHash: string): string {
    return createHmac('sha256', this.assertionSigningKey)
      .update(`action_token:v1|${userId}|${requestId}|${inputHash}`)
      .digest('hex');
  }

  verifyActionToken(token: string, userId: string, requestId: string, inputHash: string): boolean {
    const expected = this.mintActionToken(userId, requestId, inputHash);
    if (token.length !== expected.length) return false;
    return timingSafeEqual(Buffer.from(token, 'utf8'), Buffer.from(expected, 'utf8'));
  }

  async issueDelegationGrant(params: {
    fromSubject: Subject;
    toSubject: Subject;
    capability: string;
    purpose: string;
    ttlMs?: number;
    context?: Record<string, unknown>;
  }): Promise<DelegationGrant> {
    return this.gb.delegate({
      from: params.fromSubject,
      to: params.toSubject,
      capability: params.capability,
      operations: ['discover', 'execute'],
      purpose: params.purpose,
      expiresInMs: params.ttlMs ?? 5 * 60_000,
      maxDepth: 0,
      context: params.context,
    });
  }

  async discoverBotCapabilities(params: {
    bot: BotProfile;
    actor: WorkforceUser;
    channelId: string;
    initiatorKind: InitiatorKind;
    externalInputGuardrail?: boolean;
  }) {
    return this.gb.discover({
      subject: this.botSubject(params.bot, params.actor),
      context: {
        orgId: params.bot.orgId,
        channel: params.channelId,
        botId: params.bot.id,
        actorUserId: params.actor.id,
        initiatorKind: params.initiatorKind,
        externalInputGuardrail: Boolean(params.externalInputGuardrail),
      },
    });
  }

  async readGovernedData<T>(params: {
    actor: WorkforceUser;
    resourceId: string;
    channelMemberOrAdmin: boolean;
    purpose: string;
    fetchData: () => Promise<T[]> | T[];
  }): Promise<T[]> {
    const id = params.resourceId.startsWith('data.') ? params.resourceId : `data.${params.resourceId}`;
    const baseId = id.split(':')[0] || 'data.governed';
    if (!this.gb.getResource(baseId)) {
      const dataResource: Resource = {
        id: baseId,
        type: 'data',
        version: '1.0',
        schema: { type: 'object' },
        sensitivity: 'confidential',
        description: `Governed Workforce data resource ${baseId}`,
        read: async (req) => {
          const readId = typeof req.query?._readId === 'string' ? req.query._readId : '';
          const loader = readId ? this.pendingDataReads.get(readId) : undefined;
          if (!loader) return [];
          return loader();
        },
      };
      this.gb.register(dataResource);
    }
    const readId = `read_${randomBytes(12).toString('hex')}`;
    this.pendingDataReads.set(readId, () => params.fetchData());
    try {
      const result = await this.gb.read({
        subject: this.userSubject(params.actor),
        resource: baseId,
        query: { _readId: readId },
        purpose: params.purpose,
        context: {
          orgId: params.actor.orgId,
          sameOrg: true,
          channelMemberOrAdmin: params.channelMemberOrAdmin,
          logicalResourceId: id,
        },
      });
      return result.items as T[];
    } finally {
      this.pendingDataReads.delete(readId);
    }
  }

  async reverseReceipt(params: {
    receiptId: string;
    actor: WorkforceUser;
    purpose?: string;
  }): Promise<Receipt> {
    const subject = this.userSubject(params.actor);
    return this.gb.reverse(params.receiptId, {
      subject,
      purpose: params.purpose ?? 'checkpoint_revert',
      context: {
        orgId: params.actor.orgId,
        actorUserId: params.actor.id,
      },
    });
  }

  async revokeGrant(grantId: string): Promise<void> {
    await this.gb.revokeGrant(grantId);
  }

  async listReceipts(query?: { actorId?: string; capability?: string; orgId?: string }): Promise<Receipt[]> {
    const all = await this.persistence.receipts({
      actorId: query?.actorId,
      capability: query?.capability,
    });
    if (!query?.orgId) return all;
    const orgId = query.orgId;
    const matchesOrgStructuredId = (id?: string): boolean | undefined => {
      if (!id) return undefined;
      const parts = id.split(':');
      if (parts[0] === 'bot' && parts.length >= 4) return parts[2] === orgId;
      if (parts[0] === 'user' && parts.length >= 3) return parts[1] === orgId;
      return undefined;
    };
    return all.filter((r) => {
      const actorWithAttrs = r.actor as { id?: string; attributes?: { orgId?: string } } | undefined;
      if (typeof actorWithAttrs?.attributes?.orgId === 'string' && actorWithAttrs.attributes.orgId.length > 0) {
        return actorWithAttrs.attributes.orgId === orgId;
      }
      const oboWithAttrs = r.onBehalfOf as { id?: string; attributes?: { orgId?: string } } | undefined;
      if (typeof oboWithAttrs?.attributes?.orgId === 'string' && oboWithAttrs.attributes.orgId.length > 0) {
        return oboWithAttrs.attributes.orgId === orgId;
      }
      const actorMatch = matchesOrgStructuredId(r.actor?.id);
      if (actorMatch !== undefined) return actorMatch;
      const oboMatch = matchesOrgStructuredId(r.onBehalfOf?.id);
      if (oboMatch !== undefined) return oboMatch;
      const approverMatch = matchesOrgStructuredId(r.approvedBy);
      if (approverMatch !== undefined) return approverMatch;
      return false;
    });
  }

  buildExecutionContext(
    assertion: SignedRunAssertion,
    sandboxScope: string,
  ): {
    orgId: string;
    channel: string;
    purpose: string;
    botId: string;
    actorUserId: string;
    sandboxScope: string;
    initiatorKind: InitiatorKind;
    credentialKind: CredentialKind;
    handoffDepth: number;
    externalInputGuardrail: boolean;
  } {
    if (!this.verifyRunAssertion(assertion)) {
      throw new Error('INVALID_RUN_ASSERTION: Cryptographic signature verification failed.');
    }
    return {
      orgId: assertion.orgId,
      channel: assertion.channelId,
      purpose: `${assertion.initiatorKind}_turn`,
      botId: assertion.botId,
      actorUserId: assertion.actorUserId,
      sandboxScope,
      initiatorKind: assertion.initiatorKind,
      credentialKind: assertion.credentialKind,
      handoffDepth: assertion.handoffDepth,
      externalInputGuardrail: assertion.externalInputGuardrail,
    };
  }
}
