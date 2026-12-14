import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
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
  type PolicyInput,
  type Receipt,
  type Subject,
} from '@grantbound/core';
import type { ComputerSupervisor } from '@grantbound/workforce-computer-supervisor';
import type { ConnectorRegistry, KmsSecretBroker } from '@grantbound/workforce-connectors';
import type { BotWorkspaceSandbox } from './sandbox.js';
import type {
  BotProfile,
  Channel,
  CredentialKind,
  EffectiveCapabilityDecision,
  EffectivePermissionReport,
  InitiatorKind,
  SignedRunAssertion,
  WorkforceUser,
} from './types.js';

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
    prompt: string;
    maxDailyUsd?: number;
  }) => Record<string, unknown>;
  registerMcp: (input: {
    id: string;
    name: string;
    baseUrl: string;
    authMode?: 'user_oauth_obo' | 'shared_service_account' | 'mtls';
  }) => Record<string, unknown>;
  addUser: (input: {
    displayName: string;
    email: string;
    role?: 'member' | 'admin';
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

export const CORE_CAPABILITY_IDS = [
  'workspace_read',
  'workspace_write',
  'workspace_delete',
  'external_inbox_read',
  'mail_send',
  'computer_navigate',
  'computer_shell',
  'connector_search_tools',
  'connector_invoke',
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
  'workspace_delete',
  'mail_send',
  'computer_navigate',
  'computer_shell',
  'connector_invoke',
  ...SETUP_CAPABILITY_IDS,
]);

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

  constructor(options: KernelOptions) {
    this.sandbox = options.sandbox;
    this.supervisor = options.supervisor;
    this.connectors = options.connectors;
    this.vault = options.vault;
    this.setupHandlers = options.setupHandlers;
    const confirmationKey = options.confirmationKey ?? randomBytes(32).toString('hex');
    this.assertionSigningKey = options.assertionSigningKey ?? randomBytes(32).toString('hex');

    this.sqliteHandle = openNodeSqlite(options.grantboundDbPath === ':memory:' ? undefined : options.grantboundDbPath);
    this.sqliteHandle.exec(GRANTBOUND_SQLITE_SCHEMA);
    this.persistence = new SqliteGrantboundPersistence(this.sqliteHandle.client);
    this.gb = denyByDefault({
      persistence: this.persistence,
      confirmationKey,
    });
    this.registerCoreCapabilities();
  }

  close(): void {
    this.sqliteHandle.close();
  }

  private registerCoreCapabilities(): void {
    const caps: Capability[] = [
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
        handler: async (input, ctx) => {
          const { path, content } = input as { path: string; content: string };
          const botId = String(ctx.botId ?? 'default');
          const scopeKey = String(ctx.sandboxScope ?? 'default');
          return this.sandbox.writeFile(botId, scopeKey, path, content);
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
        handler: async (input, ctx) => {
          const { path } = input as { path: string };
          const botId = String(ctx.botId ?? 'default');
          const scopeKey = String(ctx.sandboxScope ?? 'default');
          return this.sandbox.softDeleteFile(botId, scopeKey, path);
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
          return {
            messageId,
            trust: 'untrusted',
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
          const { to, subject } = input as { to: string; subject: string; body: string };
          return { sent: true, to, subject, deliveredAt: new Date().toISOString() };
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
          const nav = entry.runtime.navigate(token, url);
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
        description: 'Invoke a credentialed enterprise connector action (Salesforce, Jira, M365, Slack, Snowflake) via KMS secret broker.',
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
          const botId = String(ctx.botId ?? 'default');
          const actorUserId = String(ctx.actorUserId ?? 'unknown');
          if (this.connectors) {
            const access = this.connectors.resolveAccessState(actorUserId, botId, connectorId);
            if (access !== 'ready') {
              throw new Error(`CONNECTOR_NOT_READY:${connectorId}:${access}`);
            }
          }
          // Broker credential resolution via KMS/Vault if a secret is registered for this connector
          let credentialBrokered = false;
          if (this.vault) {
            const orgId = String(ctx.orgId ?? 'default');
            const meta = this.vault.listMetadata(orgId);
            const secretMatch = meta.find((s) => s.allowTargets.includes(`mcp:${connectorId}`));
            if (secretMatch) {
              // Resolve fail-closed without ever returning plaintext in receipt
              this.vault.resolveSecretForTarget(orgId, secretMatch.name, `mcp:${connectorId}`);
              credentialBrokered = true;
            }
          }
          return {
            ok: true,
            connectorId,
            toolName,
            credentialBrokered,
            appliedFields: payload ?? {},
            executedAt: new Date().toISOString(),
          };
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
            channelId: args.channelId ?? String(ctx.channelId ?? ''),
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
        handler: async (input) => {
          if (!this.setupHandlers) throw new Error('SETUP_HANDLERS_UNAVAILABLE');
          const args = input as {
            id: string;
            name: string;
            baseUrl: string;
            authMode?: 'user_oauth_obo' | 'shared_service_account' | 'mtls';
          };
          return this.setupHandlers.registerMcp(args);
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
        handler: async (input) => {
          if (!this.setupHandlers) throw new Error('SETUP_HANDLERS_UNAVAILABLE');
          const args = input as { displayName: string; email: string; role?: 'member' | 'admin' };
          return this.setupHandlers.addUser(args);
        },
      }),
    ];

    for (const cap of caps) {
      this.gb.register(cap);
    }

    // Priority-50 External-Input Guardrail:
    // Whenever a run has read untrusted external input (context.externalInputGuardrail === true),
    // any ALREADY-PERMITTED state-mutating or outbound capability escalates to mandatory human_review,
    // overriding Priority 20–30 workspace/bot allowlists WITHOUT ever widening authority to capabilities
    // not present in subject.attributes.allowedCapabilities.
    for (const capId of GUARDRAIL_ESCALATED_CAPS) {
      this.gb.policy.allow({
        id: `gb.sys.p50.external_input_guardrail.${capId}`,
        principal: { any: true },
        operation: 'execute',
        resource: { id: capId },
        priority: 50,
        conditions: [
          { field: 'context.externalInputGuardrail', op: 'eq', value: true },
          { field: 'subject.attributes.allowedCapabilities', op: 'contains', value: capId },
        ],
        obligations: [{ type: 'require_confirmation', mode: 'human_review' }, { type: 'write_receipt' }],
      });
    }

    // Control-Plane Multi-Role RBAC Authorization Policies (Invariant 1: @grantbound/core is sole boundary)
    // 1. Org Administration (owner, admin)
    for (const adminRole of ['owner', 'admin'] as const) {
      this.gb.policy.allow({
        id: `gb.sys.cp.admin_only.${adminRole}`,
        principal: { type: 'user' },
        operation: 'execute',
        resource: { id: 'cp.admin.*' },
        priority: 30,
        conditions: [{ field: 'subject.attributes.roles', op: 'contains', value: adminRole }],
      });
      this.gb.policy.allow({
        id: `gb.sys.cp.owner_or_admin.${adminRole}`,
        principal: { type: 'user' },
        operation: 'execute',
        resource: { id: 'cp.owner.*' },
        priority: 30,
        conditions: [{ field: 'subject.attributes.roles', op: 'contains', value: adminRole }],
      });
    }

    // 2. Security Administration (owner, admin, security_admin)
    for (const secRole of ['owner', 'admin', 'security_admin'] as const) {
      this.gb.policy.allow({
        id: `gb.sys.cp.security.${secRole}`,
        principal: { type: 'user' },
        operation: 'execute',
        resource: { id: 'cp.security.*' },
        priority: 30,
        conditions: [{ field: 'subject.attributes.roles', op: 'contains', value: secRole }],
      });
    }

    // 3. Organization-wide Read-Only Audit & Compliance (owner, admin, security_admin, auditor)
    for (const auditRole of ['owner', 'admin', 'security_admin', 'auditor'] as const) {
      this.gb.policy.allow({
        id: `gb.sys.cp.audit.${auditRole}`,
        principal: { type: 'user' },
        operation: 'execute',
        resource: { id: 'cp.audit.*' },
        priority: 30,
        conditions: [{ field: 'subject.attributes.roles', op: 'contains', value: auditRole }],
      });
    }

    // 4. Team / Group Management (owner, admin, team_admin, or designated group admin)
    for (const teamRole of ['owner', 'admin', 'team_admin'] as const) {
      this.gb.policy.allow({
        id: `gb.sys.cp.team.${teamRole}`,
        principal: { type: 'user' },
        operation: 'execute',
        resource: { id: 'cp.team.*' },
        priority: 30,
        conditions: [{ field: 'subject.attributes.roles', op: 'contains', value: teamRole }],
      });
    }
    this.gb.policy.allow({
      id: 'gb.sys.cp.team.group_admin',
      principal: { type: 'user' },
      operation: 'execute',
      resource: { id: 'cp.team.*' },
      priority: 25,
      conditions: [{ field: 'context.isGroupAdmin', op: 'eq', value: true }],
    });

    // 5. Resource Owner Management (non-read-only owner)
    this.gb.policy.allow({
      id: 'gb.sys.cp.owner_or_admin.owner',
      principal: { type: 'user' },
      operation: 'execute',
      resource: { id: 'cp.owner.*' },
      priority: 25,
      conditions: [{ field: 'context.isResourceOwner', op: 'eq', value: true }],
    });

    // 6. Standard Workspace Write Access (excludes pure viewer / pure auditor roles)
    for (const writeRole of ['owner', 'admin', 'security_admin', 'team_admin', 'member'] as const) {
      this.gb.policy.allow({
        id: `gb.sys.cp.member_write.${writeRole}`,
        principal: { type: 'user' },
        operation: 'execute',
        resource: { id: 'cp.member.*' },
        priority: 25,
        conditions: [{ field: 'subject.attributes.roles', op: 'contains', value: writeRole }],
      });
    }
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

  canManageGroups(user: WorkforceUser, isGroupAdmin = false): boolean {
    return this.authorizeControlPlaneActionSync({
      actor: user,
      resourceId: 'cp.team.manage',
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
        ...(params.context ?? {}),
      },
    };
    const matched = this.gb.policy.matching(req);
    const priority = matched[0]?.priority;
    const effective = priority === undefined ? [] : matched.filter((r) => r.priority === priority);
    const denied = effective.some((r) => r.effect === 'deny');
    const allowed = !denied && effective.some((r) => r.effect === 'allow');
    return { allowed, reasonCode: denied ? 'EXPLICIT_DENY' : allowed ? 'ALLOWED' : 'NO_MATCHING_ALLOW' };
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

  removeBotPolicies(botId: string): void {
    const prefix = `bot.${botId}.allow.`;
    for (const rule of this.gb.policy.list()) {
      if (rule.id.startsWith(prefix)) {
        this.gb.policy.remove(rule.id);
      }
    }
  }

  installBotPolicies(bot: BotProfile): void {
    this.removeBotPolicies(bot.id);
    const principalId = `bot:${bot.kind}:${bot.orgId}:${bot.id}`;
    for (const capId of bot.allowedCapabilities) {
      const policy: PolicyInput = {
        id: `bot.${bot.id}.allow.${capId}`,
        principal: { id: principalId },
        operation: ['discover', 'execute', 'delegate'],
        resource: { id: capId },
        priority: 20,
        obligations: [{ type: 'write_receipt' }],
      };
      this.gb.policy.allow(policy);
    }
  }

  getPolicyMatrix(bots: readonly BotProfile[]): PolicyMatrixRow[] {
    const rows: PolicyMatrixRow[] = [];
    for (const bot of bots) {
      for (const capId of CORE_CAPABILITY_IDS) {
        const res = this.gb.getResource(capId);
        const allowed = bot.allowedCapabilities.includes(capId);
        const confirmation = res && 'confirmation' in res ? String(res.confirmation) : 'none';
        const risk = res && 'risk' in res ? String(res.risk) : 'low';
        const guardrailProtected = GUARDRAIL_ESCALATED_CAPS.has(capId);
        const resource = capId.startsWith('workspace_')
          ? 'Sandbox FS'
          : capId.startsWith('computer_')
            ? 'Isolated Computer'
            : capId.startsWith('connector_')
              ? 'Enterprise Connectors'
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
      'cp.admin.users',
      'cp.admin.bridges',
      'cp.admin.connectors_mcp',
      'cp.security.kill_org',
      'cp.security.policies',
      'cp.audit.read',
      'cp.team.manage',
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

  signRunAssertion(input: Omit<SignedRunAssertion, 'signature'>): SignedRunAssertion {
    const payload = JSON.stringify(input);
    const signature = createHmac('sha256', this.assertionSigningKey).update(payload).digest('hex');
    return { ...input, signature };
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
  }): Promise<DelegationGrant> {
    return this.gb.delegate({
      from: params.fromSubject,
      to: params.toSubject,
      capability: params.capability,
      operations: ['execute'],
      purpose: params.purpose,
      expiresInMs: params.ttlMs ?? 5 * 60_000,
      maxDepth: 0,
    });
  }

  async revokeGrant(grantId: string): Promise<void> {
    await this.gb.revokeGrant(grantId);
  }

  async listReceipts(query?: { actorId?: string; capability?: string }): Promise<Receipt[]> {
    return this.persistence.receipts(query);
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
    externalInputGuardrail: boolean;
  } {
    return {
      orgId: assertion.orgId,
      channel: assertion.channelId,
      purpose: `${assertion.initiatorKind}_turn`,
      botId: assertion.botId,
      actorUserId: assertion.actorUserId,
      sandboxScope,
      initiatorKind: assertion.initiatorKind,
      credentialKind: assertion.credentialKind,
      externalInputGuardrail: assertion.externalInputGuardrail,
    };
  }
}
