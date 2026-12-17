import { createHmac, randomBytes, randomUUID } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { ComputerSupervisor, type SandboxDriverKind } from '@grantbound/workforce-computer-supervisor';
import { ConnectorRegistry, KmsSecretBroker } from '@grantbound/workforce-connectors';
import { EnterpriseIdentityManager, type IdentityProviderRecord } from '@grantbound/workforce-identity';
import {
  isLoopbackUrl,
  ModelRouter,
  type BudgetPolicy,
  type EndpointTestResult,
  type ModelEndpoint,
  type ModelProviderKind,
  type RouterMessage,
  type RouterToolSpec,
} from '@grantbound/workforce-model-router';
import {
  decryptBackupPayload,
  decryptBackupPayloadAsync,
  encryptBackupPayload,
  encryptBackupPayloadAsync,
  exportBotToYaml,
  parseBotYaml,
  type EncryptedBackupEnvelope,
} from './backup.js';
import { chunkTextForAgUi, type ActiveRunState, type AgUiEvent } from './agui.js';
import { createWorkforceAdminHandlers } from './bot-admin.js';
import { MessagingBridgeManager } from './bridges.js';
import { executeTypedBotHandoff } from './handoff.js';
import {
  CORE_CAPABILITY_IDS,
  GrantboundKernel,
  SETUP_CAPABILITY_IDS,
  WORKFORCE_ADMIN_CAPABILITY_IDS,
  WORKFORCE_MANAGE_BUNDLE_ID,
} from './kernel.js';
import { KillSwitchController, type KillResult } from './kill-switch.js';
import { InProcessRealtimeBus, type RealtimeBus } from './realtime.js';
import { RoutineScheduler } from './routines.js';
import { BotWorkspaceSandbox } from './sandbox.js';
import { SiemPushForwarder } from './siem.js';
import { WorkforceStore, type PersistedModelEndpoint, type WorkforceBackupSnapshot } from './store.js';
import type {
  BotProfile,
  BotShare,
  Channel,
  ChannelGuardrailState,
  ChannelMessage,
  ChannelPermissions,
  CredentialKind,
  EffectivePermissionReport,
  InitiatorKind,
  MemoryItem,
  MemoryScope,
  PendingApproval,
  SignedRunAssertion,
  WorkforceGroup,
  WorkforceRole,
  WorkforceUser,
} from './types.js';

export const VALID_WORKFORCE_ROLES = new Set<WorkforceRole>([
  'owner',
  'admin',
  'security_admin',
  'team_admin',
  'member',
  'auditor',
  'viewer',
]);

export interface WorkforceEngineOptions {
  dataDir: string;
  orgId?: string;
  confirmationKey?: string;
  assertionSigningKey?: string;
  masterKey?: string;
  scimBearerToken?: string;
  sandboxDriver?: SandboxDriverKind;
  modelRouter?: ModelRouter;
  realtime?: RealtimeBus;
}

export interface SendMessageResult {
  userMessage: ChannelMessage;
  botReplies: ChannelMessage[];
  pendingApprovals: PendingApproval[];
  guardrailArmed: boolean;
}

const PRIVILEGED_SETUP_CAPS = new Set<string>([
  ...SETUP_CAPABILITY_IDS,
  WORKFORCE_MANAGE_BUNDLE_ID,
  ...WORKFORCE_ADMIN_CAPABILITY_IDS,
]);

function loadOrCreateMasterKey(dataDir: string, explicitKey?: string): string {
  if (explicitKey) return explicitKey;
  if (process.env.GRANTBOUND_MASTER_KEY) return process.env.GRANTBOUND_MASTER_KEY;
  if (dataDir === ':memory:') return randomBytes(32).toString('hex');
  mkdirSync(dataDir, { recursive: true });
  const keyPath = join(dataDir, 'vault.key');
  if (existsSync(keyPath)) {
    const existing = readFileSync(keyPath, 'utf8').trim();
    if (existing.length >= 16) return existing;
  }
  const generated = randomBytes(32).toString('hex');
  writeFileSync(keyPath, `${generated}\n`, { mode: 0o600 });
  return generated;
}

/**
 * Main Grantbound Workforce Engine orchestrating:
 * - @grantbound/core security kernel & Priority-50 external-input guardrails
 * - Embedded SQLite store (16GB Mac mini M4 single-node ready)
 * - Per-bot isolated ComputerSupervisor + egress proxy & Take Control lock
 * - Enterprise Connectors, KMS/Vault secret broker & OIDC/SAML/SCIM 2.0 Identity
 * - Proactive RoutineScheduler & typed multi-bot handoffs
 * - Multiplayer shared bots, 1:1 shared chats, and multi-bot group channels
 * - Hard out-of-band Kill Switch, durable checkpoints & encrypted backup/restore
 */
export class WorkforceEngine {
  readonly orgId: string;
  readonly store: WorkforceStore;
  readonly sandbox: BotWorkspaceSandbox;
  readonly supervisor: ComputerSupervisor;
  readonly connectors: ConnectorRegistry;
  readonly vault: KmsSecretBroker;
  readonly identity: EnterpriseIdentityManager;
  readonly kernel: GrantboundKernel;
  readonly modelRouter: ModelRouter;
  readonly killSwitch: KillSwitchController;
  readonly realtime: RealtimeBus;
  readonly routines: RoutineScheduler;
  readonly bridges: MessagingBridgeManager;
  private readonly activeRuns = new Map<string, ActiveRunState>();
  private readonly resolvingApprovals = new Set<string>();
  private readonly tempSandboxDir?: string;
  private readonly siemForwarder?: SiemPushForwarder;

  listActiveRuns(): ActiveRunState[] {
    return [...this.activeRuns.values()];
  }

  private emitAgUi(event: AgUiEvent): void {
    this.realtime.publish(event.threadId, 'agui_event', { event });
  }

  constructor(options: WorkforceEngineOptions) {
    this.orgId = options.orgId ?? 'default';
    const isMemory = options.dataDir === ':memory:';
    const wsDbPath = isMemory ? ':memory:' : join(options.dataDir, 'workspace.db');
    const gbDbPath = isMemory ? ':memory:' : join(options.dataDir, 'grantbound.db');
    const sandboxDir = isMemory ? `/tmp/gb-ws-sandbox-${randomUUID()}` : join(options.dataDir, 'sandboxes');
    if (isMemory) this.tempSandboxDir = sandboxDir;
    const masterKey = loadOrCreateMasterKey(options.dataDir, options.masterKey ?? options.assertionSigningKey);

    this.store = new WorkforceStore(wsDbPath);
    if (process.env.SIEM_PUSH_URL) {
      this.siemForwarder = new SiemPushForwarder({
        url: process.env.SIEM_PUSH_URL,
        format: process.env.SIEM_PUSH_FORMAT === 'cef' ? 'cef' : 'ocsf',
        token: process.env.SIEM_PUSH_TOKEN,
      });
      this.store.onAuditEvent = (ev) => this.siemForwarder?.enqueue(ev);
    }

    this.sandbox = new BotWorkspaceSandbox(sandboxDir, {
      onSave: (cp) =>
        this.store.saveCheckpoint({
          id: cp.id,
          orgId: this.orgId,
          botId: cp.botId,
          scopeKey: cp.scopeKey,
          relPath: cp.relPath,
          existedBefore: cp.existedBefore,
          previousContent: cp.previousContent,
          trashedPath: cp.trashedPath,
          revertedAt: cp.revertedAt,
          createdAt: cp.createdAt,
        }),
      onLoad: (checkpointId) => {
        const saved = this.store.getCheckpoint(checkpointId, this.orgId);
        if (!saved) return undefined;
        return {
          id: saved.id,
          sandboxKey: `${saved.botId}:${saved.scopeKey}`,
          botId: saved.botId,
          scopeKey: saved.scopeKey,
          relPath: saved.relPath,
          existedBefore: saved.existedBefore,
          previousContent: saved.previousContent,
          trashedPath: saved.trashedPath,
          revertedAt: saved.revertedAt,
          createdAt: saved.createdAt,
        };
      },
      onReverted: (checkpointId, revertedAt) => this.store.markCheckpointReverted(checkpointId, revertedAt),
    });

    const configuredDriver =
      options.sandboxDriver ??
      (process.env.GRANTBOUND_SANDBOX_DRIVER as SandboxDriverKind | undefined) ??
      'in-process-sim';
    this.supervisor = new ComputerSupervisor({
      masterKey,
      driver: configuredDriver,
    });
    this.connectors = new ConnectorRegistry();
    this.vault = new KmsSecretBroker({ provider: 'local-aes256', keyId: 'workforce-local-cmek-v1', masterKey });
    this.identity = new EnterpriseIdentityManager({
      masterKey,
      scimBearerToken: options.scimBearerToken ?? process.env.GRANTBOUND_SCIM_TOKEN,
    });

    const derivedConfirmationKey =
      options.confirmationKey ??
      createHmac('sha256', masterKey).update('grantbound:confirmation-key:v1').digest('hex');
    const derivedAssertionSigningKey =
      options.assertionSigningKey ??
      createHmac('sha256', masterKey).update('grantbound:assertion-signing-key:v1').digest('hex');

    this.kernel = new GrantboundKernel({
      grantboundDbPath: gbDbPath,
      confirmationKey: derivedConfirmationKey,
      assertionSigningKey: derivedAssertionSigningKey,
      sandbox: this.sandbox,
      supervisor: this.supervisor,
      connectors: this.connectors,
      vault: this.vault,
      handoffHandlers: {
        executeHandoff: async (input) => {
          const targetBot =
            this.store.getBot(input.targetBot, this.orgId) ??
            this.store
              .listBots(this.orgId)
              .find(
                (b) =>
                  b.slug.toLowerCase() === input.targetBot.toLowerCase() ||
                  b.name.toLowerCase() === input.targetBot.toLowerCase(),
              );
          if (!targetBot) {
            return { allowed: false, reason: `TARGET_BOT_NOT_FOUND: ${input.targetBot}` };
          }
          const res = await executeTypedBotHandoff(this, {
            channelId: input.channelId,
            fromBotId: input.fromBotId,
            targetBotId: targetBot.id,
            actorUserId: input.actorUserId,
            objective: input.objective,
            constraints: input.constraints,
            expectedOutput: input.expectedOutput,
            externalInputGuardrail: input.externalInputGuardrail,
          });
          return {
            allowed: res.allowed,
            reason: res.reason,
            inheritedGuardrail: res.inheritedGuardrail,
            targetBotId: targetBot.id,
            targetBotName: targetBot.name,
            reply: res.reply?.content,
          };
        },
        askHuman: (input) => {
          const bot = this.store.getBot(input.botId, this.orgId);
          const reasonSuffix = input.reason ? `\n\n_Reason: ${input.reason}_` : '';
          const msg: ChannelMessage = {
            id: `msg_${randomUUID()}`,
            orgId: this.orgId,
            channelId: input.channelId,
            authorId: input.botId,
            authorType: 'bot',
            authorName: bot?.name ?? 'Coworker',
            content: `**Question for you:** ${input.question}${reasonSuffix}`,
            createdAt: new Date().toISOString(),
          };
          this.store.appendMessage(msg);
          this.realtime.publish(input.channelId, 'message_created', { message: msg });
          return { messageId: msg.id, question: input.question, reason: input.reason };
        },
      },
      setupHandlers: {
        createBot: (input) => {
          const bot = this.createBot({
            name: input.name,
            kind: 'specialist',
            ownerUserId: input.ownerUserId,
            rolePrompt: input.rolePrompt,
            egressPolicy: input.egressPolicy ?? 'allowlist_only',
            egressAllowlist: input.egressAllowlist,
            dailyBudgetUsd: input.dailyBudgetUsd ?? 10,
          });
          const channel = this.createChannel({
            name: `${bot.name} (Direct)`,
            kind: 'direct',
            createdByUserId: input.ownerUserId,
            memberUserIds: [input.ownerUserId],
            botIds: [bot.id],
          });
          return { botId: bot.id, name: bot.name, slug: bot.slug, channelId: channel.id };
        },
        createChannel: (input) => {
          const users = this.store.listUsers(this.orgId).map((u) => u.id);
          const allBots = this.store.listBots(this.orgId).filter((b) => b.slug !== 'setup-architect');
          const botIds =
            input.botIds && input.botIds.length > 0 ? input.botIds : allBots.map((b) => b.id);
          const channel = this.createChannel({
            name: input.name,
            kind: input.kind ?? 'group_multi_bot',
            createdByUserId: input.createdByUserId,
            memberUserIds: users.length > 0 ? users : [input.createdByUserId],
            botIds,
          });
          return { channelId: channel.id, name: channel.name, kind: channel.kind };
        },
        createRoutine: (input) => {
          const targetBot =
            (input.botId ? this.store.getBot(input.botId, this.orgId) : undefined) ??
            this.store.listBots(this.orgId).find((b) => b.slug !== 'setup-architect') ??
            this.store.listBots(this.orgId)[0];
          if (!targetBot) throw new Error('NO_BOT_FOR_ROUTINE: Provision a coworker before creating a routine.');
          const targetChannel =
            (input.channelId ? this.store.getChannel(input.channelId, this.orgId) : undefined) ??
            this.store.listChannelsForUser(this.orgId, targetBot.ownerUserId)[0];
          if (!targetChannel) throw new Error('NO_CHANNEL_FOR_ROUTINE');
          const r = this.routines.registerRoutine({
            name: input.name,
            botId: targetBot.id,
            channelId: targetChannel.id,
            ownerUserId: targetBot.ownerUserId,
            triggerKind: 'interval',
            intervalMs: Math.max(60_000, Math.round((input.intervalMinutes ?? 60) * 60_000)),
            prompt: input.prompt,
            maxDailyUsd: input.maxDailyUsd ?? 2,
          });
          return { routineId: r.id, name: r.name, botId: r.botId, channelId: r.channelId };
        },
        registerMcp: (input) => {
          const c = this.connectors.registerCustomMcpServer({
            id: input.id,
            name: input.name,
            url: input.baseUrl,
            tools: [],
          });
          this.persistConnectorsState();
          return { connectorId: c.id, name: c.name, authMode: c.authMode };
        },
        addUser: (input) => {
          const role = input.role && VALID_WORKFORCE_ROLES.has(input.role as WorkforceRole) ? input.role : 'member';
          const roles =
            role === 'admin'
              ? ['admin', 'member']
              : role === 'owner'
                ? ['owner', 'admin', 'member']
                : [role];
          const user = this.createUser({
            displayName: input.displayName,
            email: input.email,
            roles,
            groups: ['all-employees'],
          });
          return { userId: user.id, displayName: user.displayName, email: user.email, roles: user.roles };
        },
      },
      adminHandlers: createWorkforceAdminHandlers(this),
    });
    this.modelRouter = options.modelRouter ?? new ModelRouter();
    this.killSwitch = new KillSwitchController();
    this.realtime = options.realtime ?? new InProcessRealtimeBus();
    this.routines = new RoutineScheduler(this);
    this.bridges = new MessagingBridgeManager(this);

    this.hydrateRuntimeState();
    this.ensureDefaultGroups();
  }

  private hydrateRuntimeState(): void {
    // Reload encrypted vault secrets from SQLite (never stored in plaintext)
    for (const secretRec of this.store.listVaultSecrets(this.orgId)) {
      this.vault.importSecretRecord(secretRec);
    }

    // Reload persisted BYOM model endpoints (decrypting API keys strictly in control plane)
    for (const persisted of this.store.listModelEndpoints(this.orgId)) {
      let apiKey: string | undefined;
      if (persisted.secretName) {
        try {
          apiKey = this.vault.resolveSecretForTarget(this.orgId, persisted.secretName, `model:${persisted.id}`);
        } catch {
          // Key may have been rotated; leave endpoint registered without key
        }
      }
      this.modelRouter.registerEndpoint(
        {
          id: persisted.id,
          label: persisted.label,
          provider: persisted.provider,
          model: persisted.model,
          baseUrl: persisted.baseUrl,
          apiKey,
          sovereignVpcOnly: persisted.sovereignVpcOnly,
          costPer1kInputUsd: persisted.costPer1kInputUsd,
          costPer1kOutputUsd: persisted.costPer1kOutputUsd,
        },
        { makeDefault: persisted.isDefault },
      );
    }

    // Re-install Grantbound policies for any persisted bots on boot
    for (const bot of this.store.listBots(this.orgId)) {
      this.kernel.installBotPolicies(bot);
      if (bot.frozen) {
        void this.killSwitch.killBot(bot.id, (gid) => this.kernel.revokeGrant(gid));
      }
    }

    // Hydrate org-wide kill switch freeze state
    const orgFrozen = this.store.getKvState<boolean>(this.orgId, 'org_frozen');
    this.killSwitch.hydrateOrgFrozen(this.orgId, Boolean(orgFrozen));

    // Migrate any pre-upgrade pending approvals whose actionToken was signed with an ephemeral key
    for (const ap of this.store.listPendingApprovals(this.orgId, 'pending')) {
      if (!this.kernel.verifyActionToken(ap.actionToken, ap.actorUserId, ap.requestId, ap.inputHash)) {
        ap.actionToken = this.kernel.mintActionToken(ap.actorUserId, ap.requestId, ap.inputHash);
        this.store.savePendingApproval(ap);
      }
    }

    // Hydrate persisted routines, connectors, IdPs, SCIM state, and daily spend budgets
    this.routines.hydrateFromStore();
    const persistedConnectors = this.store.getKvState<Parameters<ConnectorRegistry['importState']>[0]>(
      this.orgId,
      'connectors_state',
    );
    if (persistedConnectors) {
      this.connectors.importState(persistedConnectors);
    }
    const persistedIdps = this.store.getKvState<IdentityProviderRecord[]>(this.orgId, 'idp_providers');
    if (persistedIdps && Array.isArray(persistedIdps)) {
      this.identity.importProviders(persistedIdps);
    }
    const persistedScim = this.store.getKvState<Parameters<EnterpriseIdentityManager['importScimState']>[0]>(
      this.orgId,
      'scim_state',
    );
    if (persistedScim) {
      this.identity.importScimState(persistedScim);
    }
    const persistedBudgets = this.store.getKvState<Parameters<ModelRouter['circuitBreaker']['importSnapshot']>[0]>(
      this.orgId,
      'budget_state',
    );
    if (persistedBudgets) {
      this.modelRouter.circuitBreaker.importSnapshot(persistedBudgets);
    }
  }

  persistConnectorsState(): void {
    this.store.saveKvState(this.orgId, 'connectors_state', this.connectors.exportState());
  }

  persistIdentityState(): void {
    this.store.saveKvState(this.orgId, 'idp_providers', this.identity.exportProviders(this.orgId));
  }

  persistScimState(): void {
    this.store.saveKvState(this.orgId, 'scim_state', this.identity.exportScimState());
  }

  persistBudgetState(): void {
    this.store.saveKvState(this.orgId, 'budget_state', this.modelRouter.circuitBreaker.snapshot());
  }

  deleteVaultSecret(name: string): void {
    this.vault.deleteSecret(this.orgId, name);
    this.store.deleteVaultSecret(this.orgId, name);
  }

  private ensureDefaultGroups(): void {
    const existing = this.store.listGroups(this.orgId);
    if (existing.length > 0) return;
    const now = new Date().toISOString();
    const users = this.store.listUsers(this.orgId);
    const adminIds = users.filter((u) => this.kernel.isOrgAdmin(u)).map((u) => u.id);
    const allIds = users.map((u) => u.id);
    const approverIds = users.filter((u) => u.groups.includes('approvers') || this.kernel.isOrgAdmin(u)).map((u) => u.id);
    this.store.saveGroup({
      id: 'grp_all_employees',
      orgId: this.orgId,
      name: 'All Employees',
      slug: 'all-employees',
      description: 'Default workspace-wide group for all active teammates.',
      memberUserIds: allIds,
      adminUserIds: adminIds,
      createdByUserId: adminIds[0] ?? 'system',
      createdAt: now,
      updatedAt: now,
    });
    this.store.saveGroup({
      id: 'grp_approvers',
      orgId: this.orgId,
      name: 'Approvers',
      slug: 'approvers',
      description: 'Designated reviewers authorized to approve guarded coworker actions.',
      memberUserIds: approverIds,
      adminUserIds: adminIds,
      createdByUserId: adminIds[0] ?? 'system',
      createdAt: now,
      updatedAt: now,
    });
  }

  private syncGroupMembershipToUsers(groupSlug: string, memberUserIds: readonly string[]): void {
    const memberSet = new Set(memberUserIds);
    for (const user of this.store.listUsers(this.orgId)) {
      const hasGroup = user.groups.includes(groupSlug);
      const shouldHave = memberSet.has(user.id);
      if (shouldHave && !hasGroup) {
        this.store.upsertUser({ ...user, groups: [...user.groups, groupSlug] });
      } else if (!shouldHave && hasGroup) {
        this.store.upsertUser({ ...user, groups: user.groups.filter((g) => g !== groupSlug) });
      }
    }
  }

  createGroup(input: {
    actorUserId: string;
    name: string;
    slug?: string;
    description?: string;
    memberUserIds?: string[];
    adminUserIds?: string[];
  }): WorkforceGroup {
    const actor = this.store.getUser(input.actorUserId, this.orgId);
    if (!actor || !actor.active) throw new Error(`USER_UNAUTHORIZED: ${input.actorUserId}`);
    if (!this.kernel.canManageGroups(actor)) {
      throw new Error('GROUP_MANAGE_DENIED: Creating a team requires Admin or Team Admin role.');
    }
    const name = input.name.trim();
    if (!name) throw new Error('GROUP_NAME_REQUIRED');
    const slug = (input.slug?.trim() || name)
      .toLowerCase()
      .replace(/[^a-z0-9_-]+/g, '-')
      .replace(/^-|-$/g, '');
    if (!slug) throw new Error('GROUP_SLUG_INVALID');
    if (this.store.getGroup(slug, this.orgId)) {
      throw new Error(`GROUP_ALREADY_EXISTS: Team "${slug}" already exists.`);
    }
    const now = new Date().toISOString();
    const validUserIds = new Set(this.store.listUsers(this.orgId).map((u) => u.id));
    const memberUserIds = Array.from(
      new Set((input.memberUserIds ?? [actor.id]).filter((id) => validUserIds.has(id))),
    );
    const adminUserIds = Array.from(
      new Set((input.adminUserIds ?? [actor.id]).filter((id) => validUserIds.has(id))),
    );
    const group: WorkforceGroup = {
      id: `grp_${randomUUID().slice(0, 8)}`,
      orgId: this.orgId,
      name,
      slug,
      description: input.description?.trim() || undefined,
      memberUserIds,
      adminUserIds,
      createdByUserId: actor.id,
      createdAt: now,
      updatedAt: now,
    };
    this.store.saveGroup(group);
    this.syncGroupMembershipToUsers(group.slug, group.memberUserIds);
    this.store.appendAuditEvent({
      orgId: this.orgId,
      actorId: actor.id,
      initiatorKind: 'person',
      credentialKind: 'local_session',
      guardrailTriggered: false,
      capability: 'group.create',
      decision: 'allowed',
      summary: `Created team "${group.name}" (@${group.slug}) with ${group.memberUserIds.length} member(s)`,
    });
    this.realtime.publish('*', 'group_updated', { groupId: group.id, action: 'created' });
    return group;
  }

  updateGroup(
    groupId: string,
    actorUserId: string,
    patch: {
      name?: string;
      description?: string | null;
      memberUserIds?: string[];
      adminUserIds?: string[];
    },
  ): WorkforceGroup {
    const existing = this.store.getGroup(groupId, this.orgId);
    if (!existing) throw new Error(`GROUP_NOT_FOUND: ${groupId}`);
    const actor = this.store.getUser(actorUserId, this.orgId);
    if (!actor || !actor.active) throw new Error(`USER_UNAUTHORIZED: ${actorUserId}`);
    const isGroupAdmin = existing.adminUserIds.includes(actor.id);
    if (!this.kernel.canUpdateSpecificGroup(actor, isGroupAdmin)) {
      throw new Error('GROUP_MANAGE_DENIED: Updating this team requires Admin or lead permission for this specific team.');
    }
    const validUserIds = new Set(this.store.listUsers(this.orgId).map((u) => u.id));
    const memberUserIds =
      patch.memberUserIds !== undefined
        ? Array.from(new Set(patch.memberUserIds.filter((id) => validUserIds.has(id))))
        : existing.memberUserIds;
    const adminUserIds =
      patch.adminUserIds !== undefined
        ? Array.from(new Set(patch.adminUserIds.filter((id) => validUserIds.has(id))))
        : existing.adminUserIds;
    const updated: WorkforceGroup = {
      ...existing,
      name: patch.name?.trim() || existing.name,
      description:
        patch.description === null
          ? undefined
          : patch.description !== undefined
            ? patch.description.trim() || undefined
            : existing.description,
      memberUserIds,
      adminUserIds,
      updatedAt: new Date().toISOString(),
    };
    this.store.saveGroup(updated);
    if (patch.memberUserIds !== undefined) {
      this.syncGroupMembershipToUsers(updated.slug, updated.memberUserIds);
    }
    this.store.appendAuditEvent({
      orgId: this.orgId,
      actorId: actor.id,
      initiatorKind: 'person',
      credentialKind: 'local_session',
      guardrailTriggered: false,
      capability: 'group.update',
      decision: 'allowed',
      summary: `Updated team "${updated.name}" (${updated.memberUserIds.length} member(s), ${updated.adminUserIds.length} lead(s))`,
    });
    this.realtime.publish('*', 'group_updated', { groupId: updated.id, action: 'updated' });
    return updated;
  }

  deleteGroup(groupId: string, actorUserId: string): boolean {
    const existing = this.store.getGroup(groupId, this.orgId);
    if (!existing) return false;
    const actor = this.store.getUser(actorUserId, this.orgId);
    if (!actor || !actor.active) throw new Error(`USER_UNAUTHORIZED: ${actorUserId}`);
    if (!this.kernel.isOrgAdmin(actor)) {
      throw new Error('GROUP_DELETE_DENIED: Only workspace admins may delete teams.');
    }
    if (existing.slug === 'all-employees') {
      throw new Error('SYSTEM_GROUP_PROTECTED: The default "all-employees" group cannot be deleted.');
    }
    const deleted = this.store.deleteGroup(this.orgId, existing.id);
    if (deleted) {
      this.syncGroupMembershipToUsers(existing.slug, []);
      this.store.appendAuditEvent({
        orgId: this.orgId,
        actorId: actor.id,
        initiatorKind: 'person',
        credentialKind: 'local_session',
        guardrailTriggered: false,
        capability: 'group.delete',
        decision: 'allowed',
        summary: `Deleted team "${existing.name}" (@${existing.slug})`,
      });
      this.realtime.publish('*', 'group_updated', { groupId: existing.id, action: 'deleted' });
    }
    return deleted;
  }

  async inspectEffectivePermissions(params: {
    targetUserId: string;
    botId?: string;
    channelId?: string;
    guardrailOverride?: boolean;
  }): Promise<EffectivePermissionReport> {
    const user = this.store.getUser(params.targetUserId, this.orgId);
    if (!user) throw new Error(`USER_NOT_FOUND: ${params.targetUserId}`);
    const bot = params.botId ? this.store.getBot(params.botId, this.orgId) : undefined;
    const channel = params.channelId ? this.store.getChannel(params.channelId, this.orgId) : undefined;
    const botAccess = bot ? this.store.explainUserBotAccess(user, bot) : { allowed: false, reason: 'NO_BOT_SELECTED' };
    // Match real sendMessage enforcement: users must be in channel.memberUserIds to message/participate in a channel
    const channelAccess = channel
      ? channel.memberUserIds.includes(user.id)
        ? { allowed: true, reason: 'CHANNEL_MEMBER' }
        : { allowed: false, reason: 'NOT_CHANNEL_MEMBER' }
      : { allowed: false, reason: 'NO_CHANNEL_SELECTED' };

    const guardrailArmed =
      params.guardrailOverride !== undefined
        ? params.guardrailOverride
        : channel
          ? Boolean(this.store.getChannelGuardrail(channel.id, this.orgId)?.armed)
          : false;

    const syntheticApproval: PendingApproval | undefined = channel
      ? {
          requestId: 'inspect_preview',
          orgId: this.orgId,
          channelId: channel.id,
          runId: 'inspect_preview',
          botId: bot?.id ?? '',
          actorUserId: '',
          approverGroup:
            channel.permissions?.approverGroupId ?? (channel.kind !== 'direct' ? 'approvers' : undefined),
          capability: 'workspace_write',
          input: {},
          inputHash: '',
          actionToken: '',
          reason: '',
          guardrailTriggered: guardrailArmed,
          status: 'pending',
          createdAt: new Date().toISOString(),
        }
      : undefined;
    const canApproveInChannel = syntheticApproval
      ? this.explainCanUserApprove(user, syntheticApproval)
      : { allowed: false, reason: 'NO_CHANNEL_SELECTED' };

    return this.kernel.inspectEffectivePermissions({
      user,
      bot,
      botAccess,
      channel,
      channelAccess,
      canApproveInChannel,
      guardrailArmed,
    });
  }

  /**
   * Validates user role/activation mutations through Grantbound RBAC invariants:
   * - All role strings must be valid WorkforceRole values.
   * - Only an Owner can grant/revoke the `owner` role or modify/deactivate an existing Owner.
   * - Prevents deactivating or stripping admin privileges from the last active workspace admin/owner.
   */
  validateUserMutation(params: {
    actor: WorkforceUser;
    target?: WorkforceUser;
    nextRoles?: string[];
    nextActive?: boolean;
  }): void {
    const { actor, target, nextRoles, nextActive } = params;
    const actorIsOwner = this.kernel.isOwner(actor);

    if (nextRoles !== undefined) {
      if (nextRoles.length === 0) {
        throw new Error('INVALID_ROLES: At least one role is required.');
      }
      for (const r of nextRoles) {
        if (!VALID_WORKFORCE_ROLES.has(r as WorkforceRole)) {
          throw new Error(`INVALID_ROLE: "${r}" is not a valid Workforce role.`);
        }
      }
      const grantingOwner = nextRoles.includes('owner') && !(target?.roles.includes('owner') ?? false);
      const revokingOwner = (target?.roles.includes('owner') ?? false) && !nextRoles.includes('owner');
      if ((grantingOwner || revokingOwner) && !actorIsOwner) {
        throw new Error('OWNER_ROLE_REQUIRED: Only a Workspace Owner may grant or revoke the Owner role.');
      }
    }

    if (target) {
      const targetIsOwner = target.roles.includes('owner');
      if (targetIsOwner && !actorIsOwner) {
        throw new Error('OWNER_PROTECTED: Only a Workspace Owner may modify or deactivate another Owner.');
      }

      const willBeActive = nextActive !== undefined ? nextActive : target.active;
      const effectiveRoles = nextRoles ?? target.roles;
      const willBeAdmin = willBeActive && (effectiveRoles.includes('owner') || effectiveRoles.includes('admin'));

      if (target.id === actor.id && !willBeAdmin && this.kernel.isOrgAdmin(actor)) {
        throw new Error('SELF_DEMOTION_FORBIDDEN: Admins cannot deactivate themselves or remove their own admin role.');
      }

      if (this.kernel.isOrgAdmin(target) && !willBeAdmin) {
        const otherActiveAdmins = this.store
          .listUsers(this.orgId)
          .filter((u) => u.id !== target.id && u.active && this.kernel.isOrgAdmin(u));
        if (otherActiveAdmins.length === 0) {
          throw new Error('LAST_ADMIN_PROTECTED: Cannot deactivate or demote the last active workspace admin.');
        }
      }
    }
  }

  async offboardUser(actorUserId: string, targetUserId: string): Promise<{
    revokedOAuthCount: number;
    pausedRoutinesCount: number;
    frozenBotsCount: number;
  }> {
    const target = this.store.getUser(targetUserId, this.orgId);
    if (!target) throw new Error(`USER_NOT_FOUND: ${targetUserId}`);
    const actor = this.store.getUser(actorUserId, this.orgId);
    if (actor) {
      this.validateUserMutation({ actor, target, nextActive: false });
    }
    if (target.active) {
      this.store.upsertUser({ ...target, active: false });
    }
    this.store.deleteSessionsForUser(targetUserId);
    const revokedOAuthCount = this.connectors.revokeAllUserConnections(targetUserId);
    this.persistConnectorsState();
    const pausedRoutinesCount = this.routines.pauseRoutinesForUser(targetUserId);
    this.supervisor.stopAllForScope(this.orgId, `user_${targetUserId}`);
    let frozenBotsCount = 0;
    for (const bot of this.store.listBots(this.orgId)) {
      if (bot.ownerUserId === targetUserId && bot.kind === 'personal') {
        await this.killSwitch.killBot(bot.id, (gid) => this.kernel.revokeGrant(gid));
        this.store.setBotFrozen(bot.id, true);
        this.supervisor.stopAllForBot(this.orgId, bot.id);
        frozenBotsCount++;
      }
    }
    this.realtime.publish('*', 'user_revoked', { userId: targetUserId, actorUserId });
    return { revokedOAuthCount, pausedRoutinesCount, frozenBotsCount };
  }

  // --- Control-Plane Vault & BYOM Model Provider Management ---
  setVaultSecret(name: string, plaintextValue: string, allowTargets: string[]) {
    const meta = this.vault.setSecret(this.orgId, name, plaintextValue, allowTargets);
    const rec = this.vault.getSecretRecord(this.orgId, name);
    if (rec) this.store.saveVaultSecret(rec);
    return meta;
  }

  configureModelEndpoint(input: {
    id?: string;
    label: string;
    provider: ModelProviderKind;
    model: string;
    baseUrl?: string;
    apiKey?: string;
    sovereignVpcOnly?: boolean;
    costPer1kInputUsd?: number;
    costPer1kOutputUsd?: number;
    makeDefault?: boolean;
  }): Omit<ModelEndpoint, 'apiKey'> & { hasApiKey: boolean; isDefault: boolean } {
    const id = (input.id?.trim() || `${input.provider}-${randomUUID().slice(0, 6)}`).toLowerCase().replace(/[^a-z0-9_-]/g, '-');
    let secretName: string | undefined;
    if (input.apiKey && input.apiKey.trim().length > 0) {
      secretName = `MODEL_KEY_${id.toUpperCase().replace(/[^A-Z0-9_]/g, '_')}`;
      this.setVaultSecret(secretName, input.apiKey.trim(), [`model:${id}`]);
    }
    const sovereign =
      input.sovereignVpcOnly ??
      (['ollama', 'mlx', 'vllm', 'bedrock', 'vertex', 'local-sim'].includes(input.provider) ||
        isLoopbackUrl(input.baseUrl));

    const isDefault = input.makeDefault ?? true;
    const persisted: PersistedModelEndpoint = {
      id,
      orgId: this.orgId,
      label: input.label.trim() || `${input.provider} (${input.model})`,
      provider: input.provider,
      model: input.model.trim(),
      baseUrl: input.baseUrl?.trim() || undefined,
      secretName,
      sovereignVpcOnly: sovereign,
      costPer1kInputUsd: input.costPer1kInputUsd,
      costPer1kOutputUsd: input.costPer1kOutputUsd,
      isDefault,
      createdAt: new Date().toISOString(),
    };
    this.store.saveModelEndpoint(persisted);
    this.modelRouter.registerEndpoint(
      {
        id: persisted.id,
        label: persisted.label,
        provider: persisted.provider,
        model: persisted.model,
        baseUrl: persisted.baseUrl,
        apiKey: input.apiKey?.trim() || undefined,
        sovereignVpcOnly: persisted.sovereignVpcOnly,
        costPer1kInputUsd: persisted.costPer1kInputUsd,
        costPer1kOutputUsd: persisted.costPer1kOutputUsd,
      },
      { makeDefault: isDefault },
    );

    const listed = this.modelRouter.listEndpoints().find((e) => e.id === id)!;
    return listed;
  }

  removeModelEndpoint(id: string): boolean {
    const existing = this.store.listModelEndpoints(this.orgId).find((e) => e.id === id);
    if (existing?.secretName) {
      this.vault.deleteSecret(this.orgId, existing.secretName);
      this.store.deleteVaultSecret(this.orgId, existing.secretName);
    }
    this.store.deleteModelEndpoint(this.orgId, id);
    return this.modelRouter.removeEndpoint(id);
  }

  setDefaultModelEndpoint(id: string): void {
    this.modelRouter.setDefaultEndpoint(id);
    this.store.setDefaultModelEndpoint(this.orgId, id);
  }

  async testModelEndpoint(input: {
    provider: ModelProviderKind;
    model: string;
    baseUrl?: string;
    apiKey?: string;
    sovereignVpcOnly?: boolean;
  }): Promise<EndpointTestResult> {
    return this.modelRouter.testEndpoint({
      id: 'test-probe',
      label: 'Connection Test',
      provider: input.provider,
      model: input.model.trim(),
      baseUrl: input.baseUrl?.trim() || undefined,
      apiKey: input.apiKey?.trim() || undefined,
      sovereignVpcOnly: Boolean(input.sovereignVpcOnly),
    });
  }

  /**
   * Provisions (or returns existing) Grantbound-governed Setup Architect coworker.
   * Every workspace mutation it proposes (creating coworkers, channels, routines, MCP connectors, or users)
   * is enforced through `@grantbound/core` with explicit HMAC-SHA256 human approval cards.
   */
  provisionSetupArchitect(ownerUserId: string): { bot: BotProfile; channel: Channel } {
    const existingBot = this.store.listBots(this.orgId).find((b) => b.slug === 'setup-architect');
    if (existingBot) {
      const existingCh =
        this.store.listChannelsForUser(this.orgId, ownerUserId).find((c) => c.botIds.includes(existingBot.id)) ??
        this.createChannel({
          name: 'Setup Architect (Direct)',
          kind: 'direct',
          createdByUserId: ownerUserId,
          memberUserIds: [ownerUserId],
          botIds: [existingBot.id],
        });
      return { bot: existingBot, channel: existingCh };
    }

    const bot = this.createBot({
      name: 'Setup Architect',
      slug: 'setup-architect',
      kind: 'specialist',
      ownerUserId,
      rolePrompt:
        'You are the Grantbound Workforce Setup Architect. Your job is to help the admin design and manage their AI coworker team, users & roles, teams, multiplayer channels, MCP connectors, Slack/Teams bridges, and scheduled routines. Ask concise clarifying questions when needed, and use your authorized tools (workforce_admin_read, workforce_admin_routine, workforce_admin_high_risk, plus legacy setup tools) to inspect and apply changes. Routine updates run smoothly for authorized users, while high-risk role/security/deletion changes always render a Grantbound HMAC-SHA256 Approval Card before taking effect.',
      egressPolicy: 'deny_all',
      allowedCapabilities: ['workspace_read', WORKFORCE_MANAGE_BUNDLE_ID, ...SETUP_CAPABILITY_IDS],
      dailyBudgetUsd: 15,
    });

    const channel = this.createChannel({
      name: 'Setup Architect (Direct)',
      kind: 'direct',
      createdByUserId: ownerUserId,
      memberUserIds: [ownerUserId],
      botIds: [bot.id],
    });

    const welcome: ChannelMessage = {
      id: `msg_${randomUUID()}`,
      orgId: this.orgId,
      channelId: channel.id,
      authorId: bot.id,
      authorType: 'bot',
      authorName: bot.name,
      content:
        'Hi! I can help set up your AI coworkers, team channels, scheduled tasks, and connected apps.\n\nWhenever I suggest a change, you’ll see a quick Approval card below so you can review and approve it before anything happens.\n\nTry asking me:\n• "Create a Deal Desk coworker and a SecOps coworker with a #war-room channel"\n• "Create a Release Manager coworker that can only access api.github.com"\n• "Create a daily morning summary automation"',
      createdAt: new Date().toISOString(),
    };
    this.store.appendMessage(welcome);
    return { bot, channel };
  }

  close(): void {
    this.routines.stop();
    this.bridges.stopAll();
    this.siemForwarder?.stop();
    this.kernel.close();
    this.store.close();
    if (this.tempSandboxDir) {
      try {
        rmSync(this.tempSandboxDir, { recursive: true, force: true });
      } catch {
        // ignore temp cleanup errors
      }
    }
  }

  getChannelGuardrail(channelId: string): ChannelGuardrailState | undefined {
    return this.store.getChannelGuardrail(channelId, this.orgId);
  }

  armChannelGuardrail(channelId: string, triggerUri: string): ChannelGuardrailState {
    const state: ChannelGuardrailState = {
      channelId,
      orgId: this.orgId,
      armed: true,
      triggerUri,
      armedAt: new Date().toISOString(),
    };
    this.store.setChannelGuardrail(state);
    this.realtime.publish(channelId, 'guardrail_armed', { channelId, triggerUri });
    return state;
  }

  // --- Users ---
  createUser(input: { id?: string; email: string; displayName: string; roles?: string[]; groups?: string[] }): WorkforceUser {
    const user: WorkforceUser = {
      id: input.id ?? `usr_${randomUUID()}`,
      orgId: this.orgId,
      email: input.email,
      displayName: input.displayName,
      roles: input.roles ?? ['member'],
      groups: input.groups ?? ['all-employees'],
      active: true,
      createdAt: new Date().toISOString(),
    };
    this.store.upsertUser(user);
    return user;
  }

  // --- Bots & Sharing (Multiplayer) ---
  createBot(input: {
    id?: string;
    name: string;
    slug?: string;
    kind?: BotProfile['kind'];
    ownerUserId: string;
    rolePrompt: string;
    egressPolicy?: BotProfile['egressPolicy'];
    egressAllowlist?: string[];
    allowedCapabilities?: string[];
    dailyBudgetUsd?: number;
    dailyBudgetTokens?: number;
    modelEndpointId?: string;
  }): BotProfile {
    const owner = this.store.getUser(input.ownerUserId, this.orgId);
    const ownerIsAdmin = owner ? this.kernel.isOrgAdmin(owner) : false;
    if (owner && !this.kernel.canWriteWorkspace(owner)) {
      throw new Error('BOT_CREATE_DENIED: Read-only roles (Viewer / Auditor) cannot create coworkers.');
    }
    const requestedCaps = input.allowedCapabilities ?? [
      'workspace_read',
      'workspace_write',
      'workspace_delete',
      'external_inbox_read',
      'mail_send',
      'computer_navigate',
      'computer_shell',
      'connector_search_tools',
      'connector_invoke',
      'bot_handoff',
      'human_ask',
    ];
    // Prevent non-admin users from minting bots with privileged setup capabilities, specialist identity, wildcard egress, or unbounded budgets
    if (owner && !ownerIsAdmin) {
      if (input.kind === 'specialist') {
        throw new Error('SPECIALIST_ADMIN_ONLY: Only workspace admins may provision organization-wide specialist coworkers.');
      }
      if (input.egressAllowlist?.some((h) => h.trim() === '*' || h.trim() === '*.*')) {
        throw new Error('WILDCARD_EGRESS_ADMIN_ONLY: Only workspace admins may set wildcard outbound egress allowlists.');
      }
      if (input.dailyBudgetUsd !== undefined && input.dailyBudgetUsd > 25) {
        throw new Error('BUDGET_LIMIT_ADMIN_ONLY: Non-admin coworkers are capped at $25/day; ask an admin to raise the limit.');
      }
      for (const cap of requestedCaps) {
        if (PRIVILEGED_SETUP_CAPS.has(cap)) {
          throw new Error(`PRIVILEGED_CAPABILITY_DENIED: Only workspace admins may grant "${cap}".`);
        }
      }
    }

    const bot: BotProfile = {
      id: input.id ?? `bot_${randomUUID()}`,
      orgId: this.orgId,
      name: input.name,
      slug: input.slug ?? input.name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, ''),
      kind: input.kind ?? 'personal',
      ownerUserId: input.ownerUserId,
      rolePrompt: input.rolePrompt,
      modelEndpointId: input.modelEndpointId,
      egressPolicy: input.egressPolicy ?? 'allowlist_only',
      egressAllowlist: input.egressAllowlist ?? ['*.salesforce.com', 'api.github.com', 'docs.grantbound.com'],
      allowedCapabilities: requestedCaps,
      dailyBudgetUsd: input.dailyBudgetUsd ?? 5.0,
      dailyBudgetTokens: input.dailyBudgetTokens ?? 500_000,
      frozen: false,
      createdAt: new Date().toISOString(),
    };
    this.store.saveBot(bot);
    this.kernel.installBotPolicies(bot);
    return bot;
  }

  updateBot(
    botId: string,
    actorUserId: string,
    patch: {
      name?: string;
      rolePrompt?: string;
      kind?: BotProfile['kind'];
      modelEndpointId?: string | null;
      egressPolicy?: BotProfile['egressPolicy'];
      egressAllowlist?: string[];
      allowedCapabilities?: string[];
      dailyBudgetUsd?: number;
      dailyBudgetTokens?: number;
    },
  ): BotProfile {
    const bot = this.store.getBot(botId, this.orgId);
    if (!bot) throw new Error(`BOT_NOT_FOUND: ${botId}`);
    const actor = this.store.getUser(actorUserId, this.orgId);
    if (!actor || !actor.active) throw new Error(`USER_UNAUTHORIZED: ${actorUserId}`);
    const authz = this.kernel.authorizeControlPlaneActionSync({
      actor,
      resourceId: 'cp.owner.bot_manage',
      isResourceOwner: bot.ownerUserId === actor.id,
    });
    if (!authz.allowed) {
      throw new Error('BOT_UPDATE_DENIED: Only the coworker owner or an admin can edit this coworker.');
    }

    const actorIsAdmin = this.kernel.isOrgAdmin(actor);
    if (!actorIsAdmin) {
      if (patch.kind === 'specialist' && bot.kind !== 'specialist') {
        throw new Error('SPECIALIST_ADMIN_ONLY: Only workspace admins may promote a coworker to specialist.');
      }
      if (patch.egressAllowlist?.some((h) => h.trim() === '*' || h.trim() === '*.*')) {
        throw new Error('WILDCARD_EGRESS_ADMIN_ONLY: Only workspace admins may set wildcard outbound egress allowlists.');
      }
      if (
        patch.dailyBudgetUsd !== undefined &&
        Number.isFinite(patch.dailyBudgetUsd) &&
        patch.dailyBudgetUsd > Math.max(25, bot.dailyBudgetUsd)
      ) {
        throw new Error('BUDGET_LIMIT_ADMIN_ONLY: Non-admin coworkers are capped at $25/day; ask an admin to raise the limit.');
      }
      if (patch.allowedCapabilities !== undefined) {
        const existingSet = new Set(bot.allowedCapabilities);
        for (const cap of patch.allowedCapabilities) {
          const trimmed = cap.trim();
          if (PRIVILEGED_SETUP_CAPS.has(trimmed) && !existingSet.has(trimmed)) {
            throw new Error(`PRIVILEGED_CAPABILITY_DENIED: Only workspace admins may grant "${trimmed}".`);
          }
        }
      }
    }

    const nextName = patch.name?.trim() ? patch.name.trim() : bot.name;
    const updated: BotProfile = {
      ...bot,
      name: nextName,
      rolePrompt: patch.rolePrompt !== undefined ? patch.rolePrompt.trim() || bot.rolePrompt : bot.rolePrompt,
      kind: patch.kind ?? bot.kind,
      modelEndpointId:
        patch.modelEndpointId === null
          ? undefined
          : patch.modelEndpointId !== undefined
            ? patch.modelEndpointId.trim() || undefined
            : bot.modelEndpointId,
      egressPolicy: patch.egressPolicy ?? bot.egressPolicy,
      egressAllowlist:
        patch.egressAllowlist !== undefined
          ? Array.from(new Set(patch.egressAllowlist.map((h) => h.trim()).filter(Boolean)))
          : bot.egressAllowlist,
      allowedCapabilities:
        patch.allowedCapabilities !== undefined
          ? Array.from(new Set(patch.allowedCapabilities.map((c) => c.trim()).filter(Boolean)))
          : bot.allowedCapabilities,
      dailyBudgetUsd:
        patch.dailyBudgetUsd !== undefined && Number.isFinite(patch.dailyBudgetUsd) && patch.dailyBudgetUsd > 0
          ? patch.dailyBudgetUsd
          : bot.dailyBudgetUsd,
      dailyBudgetTokens:
        patch.dailyBudgetTokens !== undefined && Number.isFinite(patch.dailyBudgetTokens) && patch.dailyBudgetTokens > 0
          ? patch.dailyBudgetTokens
          : bot.dailyBudgetTokens,
    };

    this.store.saveBot(updated);
    this.kernel.installBotPolicies(updated);

    // Sync direct channel display name if renamed
    if (nextName !== bot.name) {
      for (const ch of this.store.listAllChannels(this.orgId)) {
        if (ch.kind === 'direct' && ch.botIds.length === 1 && ch.botIds[0] === bot.id) {
          this.store.saveChannel({ ...ch, name: `${nextName} (Direct)` });
        }
      }
    }

    this.store.appendAuditEvent({
      orgId: this.orgId,
      botId: updated.id,
      actorId: actor.id,
      initiatorKind: 'person',
      credentialKind: 'local_session',
      guardrailTriggered: false,
      capability: 'bot.update',
      decision: 'allowed',
      summary: `Updated coworker "${updated.name}" (${updated.allowedCapabilities.length} allowed actions, egress=${updated.egressPolicy})`,
    });
    return updated;
  }

  deleteBot(botId: string, actorUserId: string): boolean {
    const bot = this.store.getBot(botId, this.orgId);
    if (!bot) return false;
    const actor = this.store.getUser(actorUserId, this.orgId);
    if (!actor || !actor.active) throw new Error(`USER_UNAUTHORIZED: ${actorUserId}`);
    const authz = this.kernel.authorizeControlPlaneActionSync({
      actor,
      resourceId: 'cp.owner.bot_manage',
      isResourceOwner: bot.ownerUserId === actor.id,
    });
    if (!authz.allowed) {
      throw new Error('BOT_DELETE_DENIED: Only the coworker owner or an admin can delete this coworker.');
    }

    // Evict all computer supervisor records for this bot to prevent memory leaks
    this.supervisor.removeAllForBot(this.orgId, bot.id);
    this.kernel.removeBotPolicies(bot.id);
    this.routines.deleteRoutinesForBot(bot.id);

    // Remove bot from channels; remove orphaned direct channels
    for (const ch of this.store.listAllChannels(this.orgId)) {
      if (!ch.botIds.includes(bot.id)) continue;
      const remaining = ch.botIds.filter((id) => id !== bot.id);
      if (ch.kind === 'direct' && remaining.length === 0) {
        this.store.deleteChannel(this.orgId, ch.id);
        this.realtime.clearChannel?.(ch.id);
      } else {
        this.store.saveChannel({ ...ch, botIds: remaining });
      }
    }

    const deleted = this.store.deleteBot(this.orgId, bot.id);
    this.store.appendAuditEvent({
      orgId: this.orgId,
      botId: bot.id,
      actorId: actor.id,
      initiatorKind: 'person',
      credentialKind: 'local_session',
      guardrailTriggered: false,
      capability: 'bot.delete',
      decision: 'allowed',
      summary: `Deleted coworker "${bot.name}"`,
    });
    return deleted;
  }

  shareBot(input: {
    botId: string;
    grantedByUserId: string;
    targetType: BotShare['targetType'];
    targetId: string;
  }): BotShare {
    const bot = this.store.getBot(input.botId, this.orgId);
    if (!bot) throw new Error(`BOT_NOT_FOUND: ${input.botId}`);
    const grantor = this.store.getUser(input.grantedByUserId, this.orgId);
    if (!grantor || !grantor.active) throw new Error(`USER_NOT_FOUND: ${input.grantedByUserId}`);
    const authz = this.kernel.authorizeControlPlaneActionSync({
      actor: grantor,
      resourceId: 'cp.owner.bot_manage',
      isResourceOwner: bot.ownerUserId === grantor.id,
    });
    if (!authz.allowed) {
      throw new Error('SHARE_DENIED: Only the bot owner or an admin can share this bot.');
    }

    const share: BotShare = {
      id: `shr_${randomUUID()}`,
      orgId: this.orgId,
      botId: bot.id,
      grantedByUserId: grantor.id,
      targetType: input.targetType,
      targetId: input.targetId,
      grantId: `gb_share_${randomUUID()}`,
      createdAt: new Date().toISOString(),
    };
    this.store.saveBotShare(share);
    this.store.appendAuditEvent({
      orgId: this.orgId,
      botId: bot.id,
      actorId: grantor.id,
      initiatorKind: 'person',
      credentialKind: 'local_session',
      guardrailTriggered: false,
      capability: 'bot.share',
      decision: 'allowed',
      summary: `Shared bot "${bot.name}" with ${input.targetType}:${input.targetId}`,
    });
    return share;
  }

  revokeBotShare(shareId: string, actorUserId: string): boolean {
    const share = this.store.getBotShare(shareId, this.orgId);
    if (!share) return false;
    const bot = this.store.getBot(share.botId, this.orgId);
    const actor = this.store.getUser(actorUserId, this.orgId);
    if (!actor || !actor.active) throw new Error(`USER_UNAUTHORIZED: ${actorUserId}`);
    const authz = this.kernel.authorizeControlPlaneActionSync({
      actor,
      resourceId: 'cp.owner.bot_manage',
      isResourceOwner: Boolean(bot && bot.ownerUserId === actor.id),
    });
    if (!authz.allowed) {
      throw new Error('SHARE_REVOKE_DENIED: Only the coworker owner or an admin can revoke access.');
    }
    const deleted = this.store.deleteBotShare(this.orgId, shareId);
    this.store.appendAuditEvent({
      orgId: this.orgId,
      botId: share.botId,
      actorId: actor.id,
      initiatorKind: 'person',
      credentialKind: 'local_session',
      guardrailTriggered: false,
      capability: 'bot.unshare',
      decision: 'allowed',
      summary: `Revoked ${share.targetType}:${share.targetId} access to coworker "${bot?.name ?? share.botId}"`,
    });
    return deleted;
  }

  private normalizeChannelPermissions(input?: Partial<ChannelPermissions>): ChannelPermissions {
    const allowedCaps = Array.isArray(input?.allowedCapabilities)
      ? Array.from(new Set(input.allowedCapabilities.map((c) => c.trim()).filter(Boolean)))
      : undefined;
    const approvalPolicy =
      input?.approvalPolicy === 'admins_only' ||
      input?.approvalPolicy === 'actor_only' ||
      input?.approvalPolicy === 'group_only'
        ? input.approvalPolicy
        : 'any_member';
    const approverGroupId =
      typeof input?.approverGroupId === 'string' && input.approverGroupId.trim()
        ? input.approverGroupId.trim()
        : undefined;
    return {
      approvalPolicy,
      ...(approverGroupId ? { approverGroupId } : {}),
      allowedCapabilities: allowedCaps && allowedCaps.length > 0 ? allowedCaps : undefined,
      allowBotHandoffs: input?.allowBotHandoffs !== false,
      memoryScope: input?.memoryScope === 'none' ? 'none' : 'channel',
      requireApprovalForAllWrites: Boolean(input?.requireApprovalForAllWrites),
    };
  }

  private isChannelTeamAdmin(actor: WorkforceUser, channel: Channel): boolean {
    const groupSlug = channel.permissions?.approverGroupId;
    if (!groupSlug) return false;
    const grp = this.store.getGroup(groupSlug, this.orgId);
    return Boolean(grp && grp.adminUserIds.includes(actor.id));
  }

  // --- Channels (Direct, Shared Bot, Multi-Bot Group) ---
  createChannel(input: {
    id?: string;
    name: string;
    description?: string;
    kind: Channel['kind'];
    createdByUserId: string;
    memberUserIds: string[];
    botIds: string[];
    permissions?: Partial<ChannelPermissions>;
  }): Channel {
    const creator = this.store.getUser(input.createdByUserId, this.orgId);
    if (!creator || !creator.active) throw new Error(`USER_NOT_FOUND: ${input.createdByUserId}`);
    if (!this.kernel.canWriteWorkspace(creator)) {
      throw new Error('CHANNEL_CREATE_DENIED: Read-only roles (Viewer / Auditor) cannot create channels.');
    }

    for (const botId of input.botIds) {
      const bot = this.store.getBot(botId, this.orgId);
      if (!bot) throw new Error(`BOT_NOT_FOUND: ${botId}`);
      if (!this.store.canUserAccessBot(creator, bot)) {
        throw new Error(`BOT_ACCESS_DENIED: User "${creator.id}" does not have share access to bot "${bot.id}".`);
      }
    }

    const uniqueMembers = Array.from(new Set([creator.id, ...input.memberUserIds]));
    const channel: Channel = {
      id: input.id ?? `ch_${randomUUID()}`,
      orgId: this.orgId,
      name: input.name,
      description: input.description?.trim() || undefined,
      kind: input.kind,
      createdByUserId: creator.id,
      memberUserIds: uniqueMembers,
      botIds: Array.from(new Set(input.botIds)),
      permissions: input.permissions ? this.normalizeChannelPermissions(input.permissions) : undefined,
      createdAt: new Date().toISOString(),
    };
    this.store.saveChannel(channel);
    return channel;
  }

  updateChannel(
    channelId: string,
    actorUserId: string,
    patch: {
      name?: string;
      description?: string | null;
      memberUserIds?: string[];
      botIds?: string[];
      permissions?: Partial<ChannelPermissions>;
    },
  ): Channel {
    const existing = this.store.getChannel(channelId, this.orgId);
    if (!existing) throw new Error(`CHANNEL_NOT_FOUND: ${channelId}`);
    const actor = this.store.getUser(actorUserId, this.orgId);
    if (!actor || !actor.active) throw new Error(`USER_UNAUTHORIZED: ${actorUserId}`);
    const authz = this.kernel.authorizeControlPlaneActionSync({
      actor,
      resourceId: 'cp.owner.channel_manage',
      isResourceOwner: existing.createdByUserId === actor.id || this.isChannelTeamAdmin(actor, existing),
    });
    if (!authz.allowed) {
      throw new Error('CHANNEL_UPDATE_DENIED: Only the channel creator, assigned team lead, or workspace admin can edit this channel.');
    }

    let nextBotIds = existing.botIds;
    if (patch.botIds !== undefined) {
      const uniqueBots = Array.from(new Set(patch.botIds));
      for (const botId of uniqueBots) {
        const bot = this.store.getBot(botId, this.orgId);
        if (!bot) throw new Error(`BOT_NOT_FOUND: ${botId}`);
        if (!this.store.canUserAccessBot(actor, bot)) {
          throw new Error(`BOT_ACCESS_DENIED: User "${actor.id}" does not have share access to bot "${bot.id}".`);
        }
      }
      nextBotIds = uniqueBots;
    }

    let nextMembers = existing.memberUserIds;
    if (patch.memberUserIds !== undefined) {
      const validMembers = Array.from(
        new Set(patch.memberUserIds.filter((uid) => Boolean(this.store.getUser(uid, this.orgId)))),
      );
      if (validMembers.length === 0) {
        throw new Error('CHANNEL_EMPTY_MEMBERS: A channel must have at least one team member.');
      }
      nextMembers = validMembers;
    }

    const nextPermissions =
      patch.permissions !== undefined
        ? this.normalizeChannelPermissions({ ...existing.permissions, ...patch.permissions })
        : existing.permissions;

    const updated: Channel = {
      ...existing,
      name: patch.name?.trim() ? patch.name.trim() : existing.name,
      description:
        patch.description === null
          ? undefined
          : patch.description !== undefined
            ? patch.description.trim() || undefined
            : existing.description,
      memberUserIds: nextMembers,
      botIds: nextBotIds,
      permissions: nextPermissions,
    };

    this.store.saveChannel(updated);
    this.store.appendAuditEvent({
      orgId: this.orgId,
      channelId: updated.id,
      actorId: actor.id,
      initiatorKind: 'person',
      credentialKind: 'local_session',
      guardrailTriggered: false,
      capability: 'channel.update',
      decision: 'allowed',
      summary: `Updated channel "${updated.name}" (${updated.memberUserIds.length} members, ${updated.botIds.length} coworkers)`,
    });
    return updated;
  }

  deleteChannel(channelId: string, actorUserId: string): boolean {
    const existing = this.store.getChannel(channelId, this.orgId);
    if (!existing) return false;
    const actor = this.store.getUser(actorUserId, this.orgId);
    if (!actor || !actor.active) throw new Error(`USER_UNAUTHORIZED: ${actorUserId}`);
    const authz = this.kernel.authorizeControlPlaneActionSync({
      actor,
      resourceId: 'cp.owner.channel_manage',
      isResourceOwner: existing.createdByUserId === actor.id || this.isChannelTeamAdmin(actor, existing),
    });
    if (!authz.allowed) {
      throw new Error('CHANNEL_DELETE_DENIED: Only the channel creator, assigned team lead, or workspace admin can delete this channel.');
    }
    if (existing.kind === 'direct') {
      throw new Error('DIRECT_CHANNEL_PROTECTED: Direct coworker chats cannot be deleted directly.');
    }
    this.routines.deleteRoutinesForChannel(channelId);
    const deleted = this.store.deleteChannel(this.orgId, channelId);
    this.realtime.clearChannel?.(channelId);
    this.store.appendAuditEvent({
      orgId: this.orgId,
      channelId,
      actorId: actor.id,
      initiatorKind: 'person',
      credentialKind: 'local_session',
      guardrailTriggered: false,
      capability: 'channel.delete',
      decision: 'allowed',
      summary: `Deleted team channel "${existing.name}"`,
    });
    return deleted;
  }

  // --- Messaging & Bot Execution ---
  async sendMessage(input: {
    channelId: string;
    actorUserId: string;
    content: string;
    initiatorKind?: InitiatorKind;
    credentialKind?: CredentialKind;
    budgetPolicy?: Partial<BudgetPolicy>;
    targetBotId?: string;
    handoffDepth?: number;
    originBotId?: string;
  }): Promise<SendMessageResult> {
    const channel = this.store.getChannel(input.channelId, this.orgId);
    if (!channel) throw new Error(`CHANNEL_NOT_FOUND: ${input.channelId}`);
    const actor = this.store.getUser(input.actorUserId, this.orgId);
    if (!actor || !actor.active) throw new Error(`USER_UNAUTHORIZED: ${input.actorUserId}`);
    if (!channel.memberUserIds.includes(actor.id)) {
      throw new Error(`CHANNEL_ACCESS_DENIED: User "${actor.id}" is not a member of channel "${channel.id}".`);
    }
    // Unconditionally enforce write-role check so read-only roles (Viewer/Auditor) cannot bypass via routine/handoff/webhook
    if (!this.kernel.canWriteWorkspace(actor)) {
      throw new Error('READ_ONLY_ROLE_DENIED: Viewer and Auditor roles have read-only access and cannot send commands to coworkers.');
    }

    const initiatorKind = input.initiatorKind ?? 'person';
    const userMessage: ChannelMessage = {
      id: `msg_${randomUUID()}`,
      orgId: this.orgId,
      channelId: channel.id,
      authorId: input.originBotId ?? actor.id,
      authorType: initiatorKind === 'handoff' ? 'system' : 'human',
      authorName:
        initiatorKind === 'handoff'
          ? `Handoff (${this.store.getBot(input.originBotId ?? '', this.orgId)?.name ?? actor.displayName})`
          : actor.displayName,
      content: input.content,
      createdAt: new Date().toISOString(),
    };
    this.store.appendMessage(userMessage);
    this.realtime.publish(channel.id, 'message_created', { message: userMessage });

    // ONLY genuine human messages reset the consecutive bot-turn loop breaker (handoffs/routines/webhooks do NOT!)
    if (initiatorKind === 'person') {
      this.modelRouter.circuitBreaker.recordGroupTurn(channel.id, 'human');
    }

    // Determine target bots: explicit targetBotId (routines/bridges/handoffs), else @slug/@name mentions, else first bot.
    // Always re-verify live canUserAccessBot so revoking a bot share immediately prevents execution in existing channels.
    const sharesByBot = this.store.listBotSharesByBotMap(this.orgId);
    const channelBots = channel.botIds
      .map((id) => this.store.getBot(id, this.orgId))
      .filter((b): b is BotProfile => Boolean(b))
      .filter((b) => this.store.canUserAccessBot(actor, b, sharesByBot.get(b.id) ?? []));

    let targetBots: BotProfile[];
    if (input.targetBotId) {
      const exact = channelBots.find((b) => b.id === input.targetBotId);
      if (exact) {
        targetBots = [exact];
      } else {
        const directBot = this.store.getBot(input.targetBotId, this.orgId);
        targetBots =
          directBot && this.store.canUserAccessBot(actor, directBot, sharesByBot.get(directBot.id) ?? [])
            ? [directBot]
            : [];
      }
    } else {
      const mentionedBots = channelBots.filter((b) => {
        const lower = input.content.toLowerCase();
        return lower.includes(`@${b.slug.toLowerCase()}`) || lower.includes(`@${b.name.toLowerCase()}`);
      });
      targetBots = mentionedBots.length > 0 ? mentionedBots : channelBots.slice(0, 1);
    }

    const botReplies: ChannelMessage[] = [];
    const pendingApprovals: PendingApproval[] = [];

    for (const bot of targetBots) {
      const loopCheck = this.modelRouter.circuitBreaker.recordGroupTurn(channel.id, 'bot');
      if (!loopCheck.allowed) {
        this.store.appendAuditEvent({
          orgId: this.orgId,
          channelId: channel.id,
          botId: bot.id,
          actorId: actor.id,
          initiatorKind,
          credentialKind: input.credentialKind ?? 'local_session',
          guardrailTriggered: false,
          capability: 'group.loop_breaker',
          decision: 'denied',
          summary: loopCheck.reason ?? 'Group loop breaker tripped',
        });
        break;
      }

      const runResult = await this.executeBotTurn({
        channel,
        bot,
        actor,
        initiatorKind,
        credentialKind: input.credentialKind ?? 'local_session',
        budgetPolicy: input.budgetPolicy,
        handoffDepth: input.handoffDepth ?? 0,
      });
      if (runResult.reply) botReplies.push(runResult.reply);
      if (runResult.pendingApprovals.length > 0) {
        pendingApprovals.push(...runResult.pendingApprovals);
      }
    }

    const guardrailArmed = this.store.getChannelGuardrail(channel.id, this.orgId)?.armed ?? false;
    return { userMessage, botReplies, pendingApprovals, guardrailArmed };
  }

  private isExternalReadConnectorTool(connectorId: string, toolName: string): boolean {
    if (connectorId.startsWith('mcp:')) return true;
    const conn = this.connectors.listConnectors().find((c) => c.id === connectorId);
    const tool = conn?.tools.find((t) => t.name === toolName);
    if (tool?.effect === 'read') return true;
    return /\.(?:read|search|list|query|fetch|get)\b/i.test(toolName);
  }

  /**
   * Computes the exact tool set and capability IDs available to a coworker for a given turn,
   * intersecting bot capabilities with any channel capability ceiling and interactive-only rules.
   */
  resolveEffectiveTurnTools(
    bot: BotProfile,
    channel: Channel,
    initiatorKind: InitiatorKind,
  ): { effectiveCapIds: string[]; tools: RouterToolSpec[] } {
    const rawCeiling = channel.permissions?.allowedCapabilities;
    let ceilingSet: Set<string> | null = null;
    if (Array.isArray(rawCeiling) && rawCeiling.length > 0) {
      ceilingSet = new Set<string>();
      for (const capId of rawCeiling) {
        if (capId === WORKFORCE_MANAGE_BUNDLE_ID) {
          for (const adminCap of WORKFORCE_ADMIN_CAPABILITY_IDS) ceilingSet.add(adminCap);
        } else {
          ceilingSet.add(capId);
        }
      }
    }

    const effectiveCapIds: string[] = [];
    const tools: RouterToolSpec[] = [];
    for (const capId of this.kernel.expandBotCapabilityIds(bot)) {
      // Hide Grantbound admin mutation tools outside interactive human turns (also hard-denied at Priority 49)
      if (
        initiatorKind !== 'person' &&
        (capId === 'workforce_admin_routine' || capId === 'workforce_admin_high_risk')
      ) {
        continue;
      }
      const res = this.kernel.gb.getResource(capId);
      if (res && res.type === 'capability' && 'inputSchema' in res) {
        if (!ceilingSet || ceilingSet.has(capId)) {
          effectiveCapIds.push(capId);
        }
        tools.push({
          name: res.id,
          description: res.description ?? res.id,
          inputSchema: res.inputSchema as Record<string, unknown>,
        });
      }
    }
    return { effectiveCapIds, tools };
  }

  /**
   * Builds an authoritative, live Grantbound permissions & runtime context block injected into
   * the coworker's system prompt on every turn so the bot always knows what it can and cannot do.
   */
  buildRuntimePermissionsContext(params: {
    bot: BotProfile;
    actor: WorkforceUser;
    channel: Channel;
    initiatorKind: InitiatorKind;
    guardrailArmed: boolean;
    guardrailTriggerUri?: string;
    effectiveCapIds: string[];
    tools: RouterToolSpec[];
  }): string {
    const { bot, actor, channel, initiatorKind, guardrailArmed, guardrailTriggerUri, effectiveCapIds, tools } = params;
    const effectiveSet = new Set(effectiveCapIds);
    const effectiveTools = tools.filter((t) => effectiveSet.has(t.name));
    const hasWorkforceManage = bot.allowedCapabilities.includes(WORKFORCE_MANAGE_BUNDLE_ID);
    const notGrantedCore = CORE_CAPABILITY_IDS.filter((capId) => !effectiveSet.has(capId));

    const egressSummary =
      bot.egressPolicy === 'deny_all'
        ? 'No internet access (deny_all)'
        : bot.egressPolicy === 'internal_only'
          ? 'Internal network only (internal_only)'
          : `Allowed websites only (${(bot.egressAllowlist ?? []).length > 0 ? (bot.egressAllowlist ?? []).join(', ') : 'none configured'})`;

    const toolLines =
      effectiveTools.length > 0
        ? effectiveTools.map((t) => `- \`${t.name}\`: ${t.description}`).join('\n')
        : '- (None — text-only conversation in this turn)';

    const adminModeLine = hasWorkforceManage
      ? initiatorKind === 'person'
        ? 'Grantbound Admin Mode (`workforce_manage`): ENABLED. You may inspect and manage Grantbound Workforce (users, roles, teams, coworkers, channels, routines, apps, and bridges) using `workforce_admin_read`, `workforce_admin_routine`, and `workforce_admin_high_risk`, strictly bounded by the messaging user\'s workspace role. High-risk changes (role edits, user deactivation, session revocation, security policy edits, or deletions) automatically pause for 1-click human approval.'
        : 'Grantbound Admin Mode (`workforce_manage`): READ-ONLY in this unattended turn (routine/handoff). Admin write/delete actions are blocked outside direct human chat.'
      : 'Grantbound Admin Mode (`workforce_manage`): NOT ENABLED. You cannot modify Grantbound users, roles, teams, coworkers, channels, routines, apps, or bridges unless a workspace admin enables "Manage Grantbound (Admin)" in Coworker Settings.';

    const channelRules: string[] = [];
    if (channel.permissions?.requireApprovalForAllWrites) {
      channelRules.push('All write actions in this channel require human approval.');
    }
    if (channel.permissions?.allowBotHandoffs === false) {
      channelRules.push('Bot-to-bot handoffs are disabled in this channel.');
    }
    if (channel.permissions?.allowedCapabilities && channel.permissions.allowedCapabilities.length > 0) {
      channelRules.push(`Channel capability ceiling active: ${channel.permissions.allowedCapabilities.join(', ')}.`);
    }
    if (guardrailArmed) {
      channelRules.push(
        `External-input guardrail is ARMED${guardrailTriggerUri ? ` (triggered by ${guardrailTriggerUri})` : ''}: high-risk writes and handoffs require explicit human approval.`,
      );
    }

    const lines = [
      '=== Grantbound Runtime Permissions & Context (Authoritative) ===',
      `Coworker: ${bot.name} (@${bot.slug}, ${bot.kind === 'specialist' ? 'Shared Specialist' : 'Personal Coworker'})`,
      `Messaging User: ${actor.displayName} (${actor.email}) | Workspace Roles: ${actor.roles.join(', ') || 'member'}`,
      `Channel: ${channel.name} (${channel.kind}) | Turn Initiator: ${initiatorKind}`,
      `Web Access: ${egressSummary} | Daily Spend Limit: $${bot.dailyBudgetUsd.toFixed(2)}/day`,
      adminModeLine,
      '',
      `Granted Tools Available This Turn (${effectiveTools.length}):`,
      toolLines,
      '',
      `Standard Capabilities NOT Granted: ${notGrantedCore.length > 0 ? notGrantedCore.join(', ') : 'None (all standard capabilities granted)'}`,
      ...(channelRules.length > 0 ? ['', `Active Channel & Safety Rules:\n${channelRules.map((r) => `- ${r}`).join('\n')}`] : []),
      '',
      'Rules: Always obey Grantbound. When asked about your permissions, capabilities, web access, or limits, report the exact values above rather than guessing. Never claim you lack a tool listed under "Granted Tools Available This Turn", and never claim you can perform an action listed under "Not Granted".',
    ];

    return lines.join('\n');
  }

  private async executeBotTurn(params: {
    channel: Channel;
    bot: BotProfile;
    actor: WorkforceUser;
    initiatorKind: InitiatorKind;
    credentialKind: CredentialKind;
    budgetPolicy?: Partial<BudgetPolicy>;
    handoffDepth?: number;
  }): Promise<{ reply?: ChannelMessage; pendingApproval?: PendingApproval; pendingApprovals: PendingApproval[] }> {
    const { channel, bot, actor, initiatorKind, credentialKind } = params;

    if (bot.frozen || this.killSwitch.isFrozen(this.orgId, bot.id)) {
      const frozenMsg: ChannelMessage = {
        id: `msg_${randomUUID()}`,
        orgId: this.orgId,
        channelId: channel.id,
        authorId: bot.id,
        authorType: 'system',
        authorName: bot.name,
        content: `Bot "${bot.name}" is currently frozen by the Kill Switch. Resume it from the Control Plane to continue.`,
        createdAt: new Date().toISOString(),
      };
      this.store.appendMessage(frozenMsg);
      return { reply: frozenMsg, pendingApprovals: [] };
    }

    const effectiveBudgetPolicy: Partial<BudgetPolicy> = {
      maxDailyUsd:
        params.budgetPolicy?.maxDailyUsd !== undefined
          ? Math.min(bot.dailyBudgetUsd, params.budgetPolicy.maxDailyUsd)
          : bot.dailyBudgetUsd,
      maxDailyTokens:
        params.budgetPolicy?.maxDailyTokens !== undefined
          ? Math.min(bot.dailyBudgetTokens, params.budgetPolicy.maxDailyTokens)
          : bot.dailyBudgetTokens,
      ...(params.budgetPolicy?.maxToolCallsPerRun !== undefined
        ? { maxToolCallsPerRun: params.budgetPolicy.maxToolCallsPerRun }
        : {}),
    };

    const runId = `run_${randomUUID()}`;
    const controller = new AbortController();
    const startedAt = new Date().toISOString();
    this.killSwitch.registerRun({
      runId,
      orgId: this.orgId,
      botId: bot.id,
      channelId: channel.id,
      controller,
      grantIds: [],
      startedAt,
    });
    const baseAgUi = {
      threadId: channel.id,
      runId,
      botId: bot.id,
      botName: bot.name,
      botSlug: bot.slug,
    };
    const setRunStep = (stepName: string) => {
      this.activeRuns.set(runId, {
        runId,
        channelId: channel.id,
        botId: bot.id,
        botName: bot.name,
        botSlug: bot.slug,
        actorUserId: actor.id,
        currentStep: stepName,
        startedAt,
      });
    };
    setRunStep('Thinking');

    try {
      this.realtime.publish(channel.id, 'run_started', {
        runId,
        botId: bot.id,
        botName: bot.name,
        botSlug: bot.slug,
        actorUserId: actor.id,
      });
      this.emitAgUi({ ...baseAgUi, type: 'RUN_STARTED', timestamp: Date.now() });

      const currentGuard = this.store.getChannelGuardrail(channel.id, this.orgId);
      let assertion: SignedRunAssertion = this.kernel.signRunAssertion({
        runId,
        orgId: this.orgId,
        channelId: channel.id,
        botId: bot.id,
        actorUserId: actor.id,
        initiatorKind,
        credentialKind,
        handoffDepth: params.handoffDepth ?? 0,
        externalInputGuardrail: currentGuard?.armed ?? false,
        guardrailTriggerUri: currentGuard?.triggerUri,
        issuedAt: new Date().toISOString(),
      });

      // Strictly partitioned memory recall (no personal memory bleed in multiplayer group channels)
      const memories = this.store.recallMemoriesForChannel(channel, actor.id, bot.id);
      const history = this.store.listMessages(channel.id, 30);

      // Discover authorized capabilities via @grantbound/core (expanding `workforce_manage` bundle
      // and applying channel capability ceiling + interactive-only admin mutation rule)
      const botSub = this.kernel.botSubject(bot, actor);
      const effectiveTools = this.resolveEffectiveTurnTools(bot, channel, initiatorKind);
      const tools: RouterToolSpec[] = effectiveTools.tools;

      const permissionsContext = this.buildRuntimePermissionsContext({
        bot,
        actor,
        channel,
        initiatorKind,
        guardrailArmed: assertion.externalInputGuardrail,
        guardrailTriggerUri: assertion.guardrailTriggerUri,
        effectiveCapIds: effectiveTools.effectiveCapIds,
        tools,
      });

      const systemParts = [
        `You are ${bot.name}. ${bot.rolePrompt}`,
        permissionsContext,
        memories.length > 0 ? `Approved memories:\n${memories.map((m) => `- [${m.scope}] ${m.content}`).join('\n')}` : '',
      ].filter(Boolean);

      const messages: RouterMessage[] = [
        { role: 'system', content: systemParts.join('\n\n') },
        ...history.map((m) => ({
          role: m.authorType === 'human' ? ('user' as const) : ('assistant' as const),
          content: `[${m.authorName}]: ${m.content}`,
        })),
      ];

      // Per-(User, Bot) sandbox scope prevents shared personal browser/file leakage across users
      const sandboxScope = channel.kind === 'direct' ? `user_${actor.id}` : `channel_${channel.id}`;
      this.supervisor.ensure({
        orgId: this.orgId,
        botId: bot.id,
        scopeKey: sandboxScope,
        sandboxDir: this.sandbox.sandboxRoot(bot.id, sandboxScope),
        egressPolicy: {
          mode: bot.egressPolicy,
          allowlistHosts: bot.egressAllowlist ?? [],
        },
      });

      const replyId = `msg_${randomUUID()}`;
      let finalReplyText = '';
      let streamedLive = false;
      const pendingApprovals: PendingApproval[] = [];
      const approvalSummaries: string[] = [];
      const MAX_AGENT_STEPS = 6;
      let toolCallsInRun = 0;

      for (let step = 0; step < MAX_AGENT_STEPS; step++) {
        if (controller.signal.aborted || this.killSwitch.isFrozen(this.orgId, bot.id)) {
          finalReplyText = finalReplyText || `Execution stopped: "${bot.name}" was interrupted by the Kill Switch.`;
          break;
        }

        const isFinalStep = step === MAX_AGENT_STEPS - 1;
        const stepLabel = step === 0 ? 'Thinking' : 'Writing response';
        setRunStep(stepLabel);
        this.emitAgUi({ ...baseAgUi, type: 'STEP_STARTED', stepName: stepLabel, timestamp: Date.now() });

        const turn = await this.modelRouter.complete({
          scopeKey: `${this.orgId}:${bot.id}`,
          messages,
          tools: isFinalStep ? undefined : tools,
          sensitivity: 'confidential',
          preferredEndpointId: bot.modelEndpointId,
          budgetPolicy: effectiveBudgetPolicy,
          toolCallsInRun,
          signal: controller.signal,
          onTextDelta:
            isFinalStep || tools.length === 0
              ? (delta) => {
                  if (!streamedLive) {
                    streamedLive = true;
                    this.emitAgUi({
                      ...baseAgUi,
                      type: 'TEXT_MESSAGE_START',
                      messageId: replyId,
                      role: 'assistant',
                      timestamp: Date.now(),
                    });
                  }
                  this.emitAgUi({
                    ...baseAgUi,
                    type: 'TEXT_MESSAGE_CONTENT',
                    messageId: replyId,
                    delta,
                    timestamp: Date.now(),
                  });
                }
              : undefined,
        });
        this.emitAgUi({ ...baseAgUi, type: 'STEP_FINISHED', stepName: stepLabel, timestamp: Date.now() });
        this.persistBudgetState();

        finalReplyText = turn.text || finalReplyText;
        if (turn.toolCalls.length === 0) {
          break;
        }

        const stepToolResults: Array<{ toolCallId: string; toolName: string; content: string }> = [];
        let haltedOrAwaitingApproval = false;
        const batchCalls = turn.toolCalls.slice(0, 5);

        for (const tc of batchCalls) {
          if (controller.signal.aborted || this.killSwitch.isFrozen(this.orgId, bot.id)) {
            haltedOrAwaitingApproval = true;
            break;
          }
          toolCallsInRun += 1;
          const toolCallId = tc.id || `tc_${randomUUID()}`;
          this.emitAgUi({
            ...baseAgUi,
            type: 'TOOL_CALL_START',
            toolCallId,
            toolCallName: tc.name,
            timestamp: Date.now(),
          });
          this.emitAgUi({
            ...baseAgUi,
            type: 'TOOL_CALL_ARGS',
            toolCallId,
            delta: JSON.stringify(tc.arguments ?? {}),
            timestamp: Date.now(),
          });
          this.emitAgUi({
            ...baseAgUi,
            type: 'TOOL_CALL_END',
            toolCallId,
            timestamp: Date.now(),
          });

          setRunStep('Checking permissions');
          this.emitAgUi({ ...baseAgUi, type: 'STEP_STARTED', stepName: 'Checking permissions', timestamp: Date.now() });

          const execContext = this.kernel.buildExecutionContext(assertion, sandboxScope);
          const capResource = this.kernel.gb.getResource(tc.name);

          // Enforce optional channel-level capability ceiling (attenuation on top of bot policy)
          const channelCapCeiling = channel.permissions?.allowedCapabilities;
          const allowedByChannelCeiling =
            !channelCapCeiling ||
            channelCapCeiling.length === 0 ||
            channelCapCeiling.includes(tc.name) ||
            (tc.name.startsWith('workforce_admin_') && channelCapCeiling.includes(WORKFORCE_MANAGE_BUNDLE_ID));
          if (!allowedByChannelCeiling) {
            this.emitAgUi({
              ...baseAgUi,
              type: 'CUSTOM',
              name: 'grantbound.policy_check',
              value: {
                capability: tc.name,
                effect: 'deny',
                requiresApproval: false,
                guardrailTriggered: assertion.externalInputGuardrail,
                reasonCode: 'CHANNEL_CAPABILITY_RESTRICTED',
              },
              timestamp: Date.now(),
            });
            this.emitAgUi({ ...baseAgUi, type: 'STEP_FINISHED', stepName: 'Checking permissions', timestamp: Date.now() });
            this.emitAgUi({
              ...baseAgUi,
              type: 'TOOL_CALL_RESULT',
              toolCallId,
              role: 'tool',
              content: `Blocked by channel permissions in "${channel.name}"`,
              timestamp: Date.now(),
            });
            this.store.appendAuditEvent({
              orgId: this.orgId,
              channelId: channel.id,
              botId: bot.id,
              actorId: actor.id,
              initiatorKind,
              credentialKind,
              guardrailTriggered: assertion.externalInputGuardrail,
              capability: tc.name,
              decision: 'denied',
              summary: `Blocked "${tc.name}" by channel permissions in "${channel.name}"`,
            });
            finalReplyText = `Action "${tc.name}" is not permitted by this channel's permissions (${channel.name}).`;
            haltedOrAwaitingApproval = true;
            continue;
          }

          // For Grantbound self-administration tools, enforce the messaging user's exact Grantbound RBAC
          // permission BEFORE prepare()/approval queuing (and re-verified again inside the handler on execution).
          if (
            this.kernel.adminHandlers &&
            (tc.name === 'workforce_admin_read' ||
              tc.name === 'workforce_admin_routine' ||
              tc.name === 'workforce_admin_high_risk')
          ) {
            const tier =
              tc.name === 'workforce_admin_read'
                ? 'read'
                : tc.name === 'workforce_admin_routine'
                  ? 'routine'
                  : 'high_risk';
            const argsObj = (tc.arguments ?? {}) as { action?: string; params?: Record<string, unknown> };
            const actorCheck = this.kernel.adminHandlers.canActorPerform({
              actorUserId: actor.id,
              tier,
              action: String(argsObj.action ?? ''),
              params: argsObj.params,
            });
            if (!actorCheck.allowed) {
              this.emitAgUi({
                ...baseAgUi,
                type: 'CUSTOM',
                name: 'grantbound.policy_check',
                value: {
                  capability: tc.name,
                  effect: 'deny',
                  requiresApproval: false,
                  guardrailTriggered: assertion.externalInputGuardrail,
                  reasonCode: actorCheck.reason,
                },
                timestamp: Date.now(),
              });
              this.emitAgUi({ ...baseAgUi, type: 'STEP_FINISHED', stepName: 'Checking permissions', timestamp: Date.now() });
              this.emitAgUi({
                ...baseAgUi,
                type: 'TOOL_CALL_RESULT',
                toolCallId,
                role: 'tool',
                content: `Denied: your account lacks permission for "${String(argsObj.action ?? tc.name)}" (${actorCheck.reason})`,
                timestamp: Date.now(),
              });
              this.store.appendAuditEvent({
                orgId: this.orgId,
                channelId: channel.id,
                botId: bot.id,
                actorId: actor.id,
                initiatorKind,
                credentialKind,
                guardrailTriggered: assertion.externalInputGuardrail,
                capability: `${tc.name}:${String(argsObj.action ?? '')}`,
                decision: 'denied',
                summary: `Denied bot self-admin action "${String(argsObj.action ?? '')}" because messaging user lacks permission (${actorCheck.reason})`,
              });
              finalReplyText = `I cannot perform "${String(argsObj.action ?? tc.name)}" because your account does not have permission (${actorCheck.reason}).`;
              haltedOrAwaitingApproval = true;
              continue;
            }
          }

          const decision = await this.kernel.gb.authorize({
            subject: botSub,
            operation: 'execute',
            resource: { id: tc.name },
            proposedInput: tc.arguments,
            purpose: `${initiatorKind}_action`,
            context: execContext,
          });

          if (decision.effect === 'deny') {
            this.emitAgUi({
              ...baseAgUi,
              type: 'CUSTOM',
              name: 'grantbound.policy_check',
              value: {
                capability: tc.name,
                effect: 'deny',
                requiresApproval: false,
                guardrailTriggered: assertion.externalInputGuardrail,
                reasonCode: decision.reasonCode,
              },
              timestamp: Date.now(),
            });
            this.emitAgUi({ ...baseAgUi, type: 'STEP_FINISHED', stepName: 'Checking permissions', timestamp: Date.now() });
            this.emitAgUi({
              ...baseAgUi,
              type: 'TOOL_CALL_RESULT',
              toolCallId,
              role: 'tool',
              content: `Denied by policy (${decision.reasonCode})`,
              timestamp: Date.now(),
            });
            this.store.appendAuditEvent({
              orgId: this.orgId,
              channelId: channel.id,
              botId: bot.id,
              actorId: actor.id,
              initiatorKind,
              credentialKind,
              guardrailTriggered: assertion.externalInputGuardrail,
              capability: tc.name,
              decision: 'denied',
              summary: `Denied by Grantbound policy (${decision.reasonCode})`,
            });
            finalReplyText = `Action "${tc.name}" was denied by Grantbound policy (${decision.reasonCode}).`;
            haltedOrAwaitingApproval = true;
            continue;
          }

          const prepared = await this.kernel.gb.prepare({
            subject: botSub,
            capability: tc.name,
            input: tc.arguments,
            purpose: `${initiatorKind}_action`,
            context: execContext,
          });

          const capConfirmation =
            capResource && 'confirmation' in capResource ? String(capResource.confirmation) : 'none';
          const capSideEffects =
            capResource && 'sideEffects' in capResource && Array.isArray(capResource.sideEffects)
              ? (capResource.sideEffects as string[])
              : [];
          const isMutatingAction =
            capSideEffects.length > 0 ||
            tc.name.includes('write') ||
            tc.name.includes('delete') ||
            tc.name.includes('send') ||
            tc.name.includes('shell');
          const needsConfirmation =
            capConfirmation !== 'none' ||
            (Boolean(channel.permissions?.requireApprovalForAllWrites) && isMutatingAction) ||
            prepared.obligations.some((o) => o.type === 'require_confirmation' || o.type === 'human_review');

          this.emitAgUi({
            ...baseAgUi,
            type: 'CUSTOM',
            name: 'grantbound.policy_check',
            value: {
              capability: tc.name,
              effect: 'allow',
              requiresApproval: needsConfirmation,
              guardrailTriggered: assertion.externalInputGuardrail,
            },
            timestamp: Date.now(),
          });
          this.emitAgUi({ ...baseAgUi, type: 'STEP_FINISHED', stepName: 'Checking permissions', timestamp: Date.now() });

          if (needsConfirmation) {
            haltedOrAwaitingApproval = true;
            // If unattended routine/webhook/handoff + external-input guardrail armed -> halt & quarantine
            if (initiatorKind !== 'person' && assertion.externalInputGuardrail) {
              this.store.appendAuditEvent({
                orgId: this.orgId,
                channelId: channel.id,
                botId: bot.id,
                actorId: actor.id,
                initiatorKind,
                credentialKind,
                guardrailTriggered: true,
                capability: tc.name,
                decision: 'denied',
                summary: `Unattended ${initiatorKind} halted by Priority-50 External-Input Guardrail`,
              });
              this.emitAgUi({
                ...baseAgUi,
                type: 'TOOL_CALL_RESULT',
                toolCallId,
                role: 'tool',
                content: 'Halted unattended task due to external-input safety guardrail',
                timestamp: Date.now(),
              });
              finalReplyText = `Halted unattended ${initiatorKind}: Priority-50 External-Input Guardrail blocked "${tc.name}".`;
            } else {
              const reqId = prepared.request.requestId ?? `req_${randomUUID()}`;
              const actionToken = this.kernel.mintActionToken(actor.id, reqId, prepared.inputHash);
              const friendlyCap =
                tc.name === 'workforce_create_bot'
                  ? `Create coworker "${String(tc.arguments.name ?? 'New Coworker')}"`
                  : tc.name === 'workforce_create_channel'
                    ? `Create channel "${String(tc.arguments.name ?? 'New Channel')}"`
                    : tc.name === 'workforce_create_routine'
                      ? `Create automation "${String(tc.arguments.name ?? 'New Automation')}"`
                      : tc.name === 'workforce_register_mcp'
                        ? `Connect app "${String(tc.arguments.name ?? tc.arguments.id ?? 'MCP Server')}"`
                        : tc.name === 'workforce_add_user'
                          ? `Add team member "${String(tc.arguments.displayName ?? tc.arguments.email ?? 'User')}"`
                          : tc.name === 'mail_send'
                            ? 'Send an email'
                            : tc.name === 'connector_invoke'
                              ? `Update connected app (${String(tc.arguments.connectorId ?? 'app')})`
                              : tc.name === 'computer_shell'
                                ? 'Run a terminal command'
                                : tc.name === 'workspace_delete'
                                  ? 'Delete a file'
                                  : tc.name === 'workspace_write'
                                    ? 'Save a file'
                                    : tc.name === 'bot_handoff'
                                      ? `Hand off task to ${String(tc.arguments.toBotId ?? 'coworker')}`
                                      : tc.name;
              const approval: PendingApproval = {
                requestId: reqId,
                orgId: this.orgId,
                channelId: channel.id,
                runId,
                botId: bot.id,
                actorUserId: actor.id,
                approverGroup:
                  channel.permissions?.approverGroupId ?? (channel.kind !== 'direct' ? 'approvers' : undefined),
                capability: tc.name,
                input: tc.arguments,
                inputHash: prepared.inputHash,
                actionToken,
                reason: assertion.externalInputGuardrail
                  ? 'External content entered this conversation, so your approval is required before taking this action.'
                  : 'Please review the details below and approve before this change is applied.',
                guardrailTriggered: assertion.externalInputGuardrail,
                status: 'pending',
                createdAt: new Date().toISOString(),
              };
              pendingApprovals.push(approval);
              this.store.savePendingApproval(approval);
              this.store.appendAuditEvent({
                orgId: this.orgId,
                channelId: channel.id,
                botId: bot.id,
                actorId: actor.id,
                initiatorKind,
                credentialKind,
                guardrailTriggered: assertion.externalInputGuardrail,
                capability: tc.name,
                decision: 'pending_approval',
                summary: `${friendlyCap} — waiting for approval`,
              });
              // Publish approval notification WITHOUT exposing raw actionToken to unintended channel subscribers.
              const publicApproval = { ...approval, actionToken: '' };
              this.realtime.publish(channel.id, 'approval_required', { approval: publicApproval });
              this.emitAgUi({
                ...baseAgUi,
                type: 'CUSTOM',
                name: 'grantbound.approval_required',
                value: { approval: publicApproval },
                timestamp: Date.now(),
              });
              this.emitAgUi({
                ...baseAgUi,
                type: 'TOOL_CALL_RESULT',
                toolCallId,
                role: 'tool',
                content: `Waiting for approval: ${friendlyCap}`,
                timestamp: Date.now(),
              });
              approvalSummaries.push(`- ${friendlyCap}`);
            }
          } else {
            // Safe to execute directly through Grantbound
            setRunStep(`Running ${tc.name.replace(/_/g, ' ')}`);
            this.emitAgUi({
              ...baseAgUi,
              type: 'STEP_STARTED',
              stepName: `Running ${tc.name.replace(/_/g, ' ')}`,
              timestamp: Date.now(),
            });
            const receipt = await this.kernel.gb.execute({
              ...prepared.request,
              signal: controller.signal,
            });
            this.emitAgUi({
              ...baseAgUi,
              type: 'STEP_FINISHED',
              stepName: `Running ${tc.name.replace(/_/g, ' ')}`,
              timestamp: Date.now(),
            });
            const serializedResult = JSON.stringify(receipt.resultSummary ?? {});
            this.emitAgUi({
              ...baseAgUi,
              type: 'TOOL_CALL_RESULT',
              toolCallId,
              role: 'tool',
              content: serializedResult,
              timestamp: Date.now(),
            });

            // Check if reading untrusted external content -> arm Priority-50 External-Input Guardrail (persisted!)
            const capMeta = this.kernel.gb.getResource(tc.name)?.metadata;
            const isUntrustedConnectorRead =
              tc.name === 'connector_invoke' &&
              this.isExternalReadConnectorTool(String(tc.arguments.connectorId ?? ''), String(tc.arguments.toolName ?? ''));
            if (capMeta?.trust === 'untrusted' || isUntrustedConnectorRead) {
              const triggerUri =
                tc.name === 'computer_navigate'
                  ? String(tc.arguments.url ?? 'external://browser')
                  : tc.name === 'connector_invoke'
                    ? `connector://${String(tc.arguments.connectorId ?? 'unknown')}/${String(tc.arguments.toolName ?? 'unknown')}`
                    : `external://${tc.name}/${String(tc.arguments.messageId ?? 'unknown')}`;
              this.armChannelGuardrail(channel.id, triggerUri);
              assertion = this.kernel.signRunAssertion({
                ...assertion,
                externalInputGuardrail: true,
                guardrailTriggerUri: triggerUri,
              });
            }

            const resultObj =
              receipt.resultSummary && typeof receipt.resultSummary === 'object'
                ? (receipt.resultSummary as Record<string, unknown>)
                : undefined;
            const checkpointId = typeof resultObj?.checkpointId === 'string' ? resultObj.checkpointId : undefined;

            this.store.appendAuditEvent({
              orgId: this.orgId,
              channelId: channel.id,
              botId: bot.id,
              actorId: actor.id,
              initiatorKind,
              credentialKind,
              guardrailTriggered: assertion.externalInputGuardrail,
              capability: tc.name,
              decision: 'allowed',
              receiptId: receipt.id,
              checkpointId,
              summary: `Executed ${tc.name} (receipt ${receipt.id})`,
            });

            if (tc.name.startsWith('computer_')) {
              this.realtime.publish(channel.id, 'computer_updated', { botId: bot.id, scopeKey: sandboxScope });
            }

            stepToolResults.push({ toolCallId, toolName: tc.name, content: serializedResult });
          }
        }

        if (approvalSummaries.length > 0) {
          const summaryBlock = `**Ready for your approval below:**\n${approvalSummaries.join('\n')}`;
          finalReplyText = turn.text ? `${turn.text}\n\n${summaryBlock}` : summaryBlock;
        }

        if (haltedOrAwaitingApproval || stepToolResults.length === 0) {
          break;
        }

        // Append assistant tool-call turn + all tool results for the next multi-step reasoning pass
        messages.push({
          role: 'assistant',
          content: turn.text ?? '',
          toolCalls: batchCalls,
        });
        for (const tr of stepToolResults) {
          messages.push({
            role: 'tool',
            toolName: tr.toolName,
            toolCallId: tr.toolCallId,
            content: tr.content,
          });
        }
      }

      setRunStep('Writing response');
      if (!streamedLive) {
        this.emitAgUi({
          ...baseAgUi,
          type: 'TEXT_MESSAGE_START',
          messageId: replyId,
          role: 'assistant',
          timestamp: Date.now(),
        });
        for (const chunk of chunkTextForAgUi(finalReplyText)) {
          this.emitAgUi({
            ...baseAgUi,
            type: 'TEXT_MESSAGE_CONTENT',
            messageId: replyId,
            delta: chunk,
            timestamp: Date.now(),
          });
        }
      }
      this.emitAgUi({
        ...baseAgUi,
        type: 'TEXT_MESSAGE_END',
        messageId: replyId,
        timestamp: Date.now(),
      });

      const reply: ChannelMessage = {
        id: replyId,
        orgId: this.orgId,
        channelId: channel.id,
        authorId: bot.id,
        authorType: 'bot',
        authorName: bot.name,
        content: finalReplyText,
        runId,
        createdAt: new Date().toISOString(),
      };
      this.store.appendMessage(reply);
      this.realtime.publish(channel.id, 'message_created', { message: reply });
      const firstPending = pendingApprovals[0];
      this.emitAgUi({
        ...baseAgUi,
        type: 'RUN_FINISHED',
        result: {
          messageId: reply.id,
          pendingApprovalId: firstPending?.requestId,
          pendingApprovalCount: pendingApprovals.length,
        },
        timestamp: Date.now(),
      });
      this.realtime.publish(channel.id, 'run_completed', { runId, botId: bot.id });
      return { reply, pendingApproval: firstPending, pendingApprovals };
    } catch (err) {
      this.emitAgUi({
        ...baseAgUi,
        type: 'RUN_ERROR',
        message: err instanceof Error ? err.message : String(err),
        timestamp: Date.now(),
      });
      throw err;
    } finally {
      this.activeRuns.delete(runId);
      this.killSwitch.completeRun(runId);
    }
  }

  explainCanUserApprove(user: WorkforceUser, ap: PendingApproval): { allowed: boolean; reason: string } {
    if (!user.active || user.orgId !== ap.orgId) return { allowed: false, reason: 'USER_INACTIVE_OR_WRONG_ORG' };
    const isPrivilegedApprover = this.kernel.isSecurityAdmin(user);
    if (!isPrivilegedApprover && !this.kernel.canWriteWorkspace(user)) {
      return { allowed: false, reason: 'READ_ONLY_ROLE_CANNOT_APPROVE' };
    }
    const approvalChannel = this.store.getChannel(ap.channelId, this.orgId);
    const channelApprovalPolicy = approvalChannel?.permissions?.approvalPolicy;
    const isChannelMember = Boolean(approvalChannel?.memberUserIds.includes(user.id));

    if (channelApprovalPolicy === 'admins_only') {
      return isPrivilegedApprover
        ? { allowed: true, reason: 'ADMIN_OR_SECURITY_ADMIN' }
        : { allowed: false, reason: 'CHANNEL_ADMINS_ONLY' };
    }
    if (channelApprovalPolicy === 'actor_only') {
      return user.id === ap.actorUserId
        ? { allowed: true, reason: 'REQUESTING_ACTOR' }
        : { allowed: false, reason: 'CHANNEL_ACTOR_ONLY' };
    }
    if (channelApprovalPolicy === 'group_only') {
      const targetGroup = approvalChannel?.permissions?.approverGroupId ?? ap.approverGroup ?? 'approvers';
      if (isPrivilegedApprover) return { allowed: true, reason: 'ADMIN_OR_SECURITY_ADMIN' };
      if (isChannelMember && user.groups.includes(targetGroup)) {
        return { allowed: true, reason: `APPROVER_GROUP:${targetGroup}` };
      }
      return { allowed: false, reason: `REQUIRES_GROUP:${targetGroup}` };
    }
    if (user.id === ap.actorUserId) {
      return { allowed: true, reason: 'REQUESTING_ACTOR' };
    }
    if (isPrivilegedApprover) {
      return { allowed: true, reason: 'ADMIN_OR_SECURITY_ADMIN' };
    }
    if (approvalChannel?.kind === 'group_multi_bot' && isChannelMember) {
      return { allowed: true, reason: 'CHANNEL_MEMBER' };
    }
    if (ap.approverGroup && isChannelMember && user.groups.includes(ap.approverGroup)) {
      return { allowed: true, reason: `APPROVER_GROUP:${ap.approverGroup}` };
    }
    return { allowed: false, reason: 'NOT_AUTHORIZED_APPROVER' };
  }

  canUserApprove(user: WorkforceUser, ap: PendingApproval): boolean {
    return this.explainCanUserApprove(user, ap).allowed;
  }

  /**
   * Projects a pending approval for an authorized approver with an approver-specific HMAC actionToken.
   */
  presentApprovalForUser(user: WorkforceUser, ap: PendingApproval): PendingApproval {
    return {
      ...ap,
      actionToken:
        ap.status === 'pending' && this.canUserApprove(user, ap)
          ? this.kernel.mintActionToken(user.id, ap.requestId, ap.inputHash)
          : '',
    };
  }

  // --- Approval Resolution (HMAC-SHA256 + Strictly Approver-Bound actionToken + Sync Race Lock) ---
  async resolveApproval(input: {
    requestId: string;
    approverUserId: string;
    decision: 'approve' | 'deny';
    actionToken: string;
    inputHash: string;
  }): Promise<{ status: 'approved' | 'denied'; receiptId?: string; result?: unknown }> {
    // Synchronous in-flight mutex prevents concurrent double-approval TOCTOU race conditions
    if (this.resolvingApprovals.has(input.requestId)) {
      throw new Error(`APPROVAL_IN_PROGRESS: Approval ${input.requestId} is already being resolved.`);
    }
    this.resolvingApprovals.add(input.requestId);
    try {
      const ap = this.store.getPendingApproval(input.requestId, this.orgId);
      if (!ap) throw new Error(`APPROVAL_NOT_FOUND: ${input.requestId}`);
      if (ap.status !== 'pending') throw new Error(`APPROVAL_ALREADY_RESOLVED: ${ap.status}`);

      const approver = this.store.getUser(input.approverUserId, this.orgId);
      if (!approver || !approver.active) throw new Error(`USER_UNAUTHORIZED: ${input.approverUserId}`);

      if (!this.canUserApprove(approver, ap)) {
        throw new Error(`APPROVER_NOT_AUTHORIZED: User "${approver.id}" cannot approve this action.`);
      }

      if (input.inputHash !== ap.inputHash) {
        throw new Error('HMAC_INPUT_HASH_MISMATCH: Canonical input hash does not match prepared action.');
      }

      // Strictly verify actionToken bound to the authenticating approver.id
      const validToken = this.kernel.verifyActionToken(input.actionToken, approver.id, ap.requestId, ap.inputHash);
      if (!validToken) {
        throw new Error('INVALID_ACTION_TOKEN: Action token verification failed.');
      }

      const liveGuardrail = ap.guardrailTriggered || Boolean(this.store.getChannelGuardrail(ap.channelId, this.orgId)?.armed);

      if (input.decision === 'deny') {
        ap.status = 'denied';
        ap.resolvedByUserId = approver.id;
        ap.resolvedAt = new Date().toISOString();
        this.store.savePendingApproval(ap);
        this.store.appendAuditEvent({
          orgId: this.orgId,
          channelId: ap.channelId,
          botId: ap.botId,
          actorId: approver.id,
          initiatorKind: 'person',
          credentialKind: 'local_session',
          guardrailTriggered: liveGuardrail,
          capability: ap.capability,
          decision: 'denied',
          summary: `Human (${approver.displayName}) denied ${ap.capability}`,
        });
        this.realtime.publish(ap.channelId, 'approval_resolved', { requestId: ap.requestId, status: 'denied' });
        return { status: 'denied' };
      }

      const bot = this.store.getBot(ap.botId, this.orgId);
      const channel = this.store.getChannel(ap.channelId, this.orgId);
      const requester = this.store.getUser(ap.actorUserId, this.orgId);
      if (!bot || !channel || !requester) throw new Error('APPROVAL_CONTEXT_MISSING');

      // Re-verify live Kill Switch, requester bot access, and channel capability ceiling before execution!
      if (bot.frozen || this.killSwitch.isFrozen(this.orgId, bot.id)) {
        throw new Error(`BOT_FROZEN: Coworker "${bot.name}" or workspace is currently frozen by the Kill Switch.`);
      }
      if (!requester.active || !this.store.canUserAccessBot(requester, bot)) {
        throw new Error(`BOT_ACCESS_REVOKED: Requester "${requester.id}" no longer has access to coworker "${bot.name}".`);
      }
      const channelCapCeiling = channel.permissions?.allowedCapabilities;
      if (channelCapCeiling && channelCapCeiling.length > 0 && !channelCapCeiling.includes(ap.capability)) {
        throw new Error(`CHANNEL_CAPABILITY_RESTRICTED: "${ap.capability}" is no longer permitted in "${channel.name}".`);
      }

      const sandboxScope = channel.kind === 'direct' ? `user_${requester.id}` : `channel_${channel.id}`;
      this.supervisor.ensure({
        orgId: this.orgId,
        botId: bot.id,
        scopeKey: sandboxScope,
        sandboxDir: this.sandbox.sandboxRoot(bot.id, sandboxScope),
        egressPolicy: { mode: bot.egressPolicy, allowlistHosts: bot.egressAllowlist ?? [] },
      });

      const approverSubject = this.kernel.userSubject(approver);
      const execContext = {
        orgId: this.orgId,
        channel: channel.id,
        botId: bot.id,
        actorUserId: requester.id,
        sandboxScope,
        externalInputGuardrail: liveGuardrail,
      };
      // Re-prepare against the current policyVersion (fail-closed if policy now denies;
      // allows sequential approvals even when an earlier approval registered a new bot/policy).
      const freshPrepared = await this.kernel.gb.prepare({
        subject: this.kernel.botSubject(bot, requester),
        capability: ap.capability,
        input: ap.input,
        purpose: 'human_confirmed_action',
        context: execContext,
      });
      const receipt = await this.kernel.gb.execute({
        subject: this.kernel.botSubject(bot, requester),
        capability: ap.capability,
        input: ap.input,
        purpose: 'human_confirmed_action',
        idempotencyKey: ap.requestId,
        context: execContext,
        confirmation: {
          inputHash: freshPrepared.inputHash,
          confirmedBy: approverSubject.id,
          approverSubject,
        },
      });
      if (receipt.status === 'denied') {
        throw new Error(`EXECUTION_DENIED: ${receipt.decision.reasonCode}`);
      }

      // If approved connector_invoke reads external data, arm Priority-50 guardrail on the channel
      if (
        ap.capability === 'connector_invoke' &&
        this.isExternalReadConnectorTool(String(ap.input.connectorId ?? ''), String(ap.input.toolName ?? ''))
      ) {
        this.armChannelGuardrail(
          channel.id,
          `connector://${String(ap.input.connectorId ?? 'unknown')}/${String(ap.input.toolName ?? 'unknown')}`,
        );
      }

      ap.status = 'approved';
      ap.resolvedByUserId = approver.id;
      ap.resolvedAt = new Date().toISOString();
      this.store.savePendingApproval(ap);

      const resultObj =
        receipt.resultSummary && typeof receipt.resultSummary === 'object'
          ? (receipt.resultSummary as Record<string, unknown>)
          : undefined;
      const checkpointId = typeof resultObj?.checkpointId === 'string' ? resultObj.checkpointId : undefined;

      this.store.appendAuditEvent({
        orgId: this.orgId,
        channelId: ap.channelId,
        botId: ap.botId,
        actorId: approver.id,
        initiatorKind: 'person',
        credentialKind: 'local_session',
        guardrailTriggered: liveGuardrail,
        capability: ap.capability,
        decision: 'approved',
        receiptId: receipt.id,
        checkpointId,
        summary: `Human (${approver.displayName}) confirmed & executed ${ap.capability}`,
      });
      this.realtime.publish(ap.channelId, 'approval_resolved', {
        requestId: ap.requestId,
        status: 'approved',
        receiptId: receipt.id,
      });
      if (ap.capability.startsWith('computer_')) {
        this.realtime.publish(ap.channelId, 'computer_updated', { botId: bot.id, scopeKey: sandboxScope });
      }
      return { status: 'approved', receiptId: receipt.id, result: receipt.resultSummary };
    } finally {
      this.resolvingApprovals.delete(input.requestId);
    }
  }

  // --- Durable Checkpoint Revert ---
  revertCheckpoint(checkpointId: string, actorUserId: string): { restored: boolean; relPath: string; botId: string } {
    const saved = this.store.getCheckpoint(checkpointId, this.orgId);
    if (!saved) throw new Error(`CHECKPOINT_NOT_FOUND: ${checkpointId}`);
    const actor = this.store.getUser(actorUserId, this.orgId);
    if (!actor || !actor.active) throw new Error(`USER_UNAUTHORIZED: ${actorUserId}`);
    const isScopeOwner =
      saved.scopeKey === `user_${actor.id}` ||
      (saved.scopeKey.startsWith('channel_') &&
        Boolean(this.store.getChannel(saved.scopeKey.slice('channel_'.length), this.orgId)?.memberUserIds.includes(actor.id)));
    const authz = this.kernel.authorizeControlPlaneActionSync({
      actor,
      resourceId: 'cp.owner.checkpoint_revert',
      isResourceOwner: isScopeOwner,
    });
    if (!authz.allowed && !this.kernel.isSecurityAdmin(actor)) {
      throw new Error('CHECKPOINT_REVERT_DENIED: Actor is not authorized to revert this checkpoint.');
    }
    const res = this.sandbox.revertCheckpoint(saved.botId, saved.scopeKey, checkpointId);
    this.store.appendAuditEvent({
      orgId: this.orgId,
      botId: saved.botId,
      actorId: actor.id,
      initiatorKind: 'person',
      credentialKind: 'local_session',
      guardrailTriggered: false,
      capability: 'checkpoint.revert',
      decision: 'reversed',
      checkpointId,
      summary: `Reverted checkpoint ${checkpointId} (${res.relPath})`,
    });
    this.realtime.publish('*', 'checkpoint_reverted', { checkpointId, relPath: res.relPath, botId: saved.botId });
    return { ...res, botId: saved.botId };
  }

  // --- Isolated Computer Handover ("Take Control") ---
  takeComputerControl(botId: string, scopeKey: string, userId: string) {
    const bot = this.store.getBot(botId, this.orgId);
    if (!bot) throw new Error(`BOT_NOT_FOUND: ${botId}`);
    const actor = this.store.getUser(userId, this.orgId);
    if (!actor || !actor.active) throw new Error(`USER_UNAUTHORIZED: ${userId}`);
    if (!this.kernel.canWriteWorkspace(actor)) {
      throw new Error('COMPUTER_CONTROL_DENIED: Read-only roles (Viewer / Auditor) cannot take control of a coworker computer.');
    }
    if (!this.store.canUserAccessBot(actor, bot)) {
      throw new Error(`BOT_ACCESS_DENIED: User "${actor.id}" cannot control bot "${bot.id}".`);
    }
    const allowedScope =
      this.kernel.isSecurityAdmin(actor) ||
      scopeKey === `user_${actor.id}` ||
      (scopeKey.startsWith('channel_') &&
        Boolean(this.store.getChannel(scopeKey.slice('channel_'.length), this.orgId)?.memberUserIds.includes(actor.id)));
    if (!allowedScope) {
      throw new Error('COMPUTER_SCOPE_DENIED: Cannot take control of another user or inaccessible channel computer.');
    }
    this.supervisor.ensure({
      orgId: this.orgId,
      botId,
      scopeKey,
      sandboxDir: this.sandbox.sandboxRoot(botId, scopeKey),
      egressPolicy: { mode: bot.egressPolicy, allowlistHosts: bot.egressAllowlist ?? [] },
    });
    const record = this.supervisor.takeControl(this.orgId, botId, scopeKey, actor.id);
    this.store.appendAuditEvent({
      orgId: this.orgId,
      botId,
      actorId: actor.id,
      initiatorKind: 'person',
      credentialKind: 'local_session',
      guardrailTriggered: false,
      capability: 'computer.control_taken',
      decision: 'allowed',
      summary: `Human (${actor.id}) took live control of isolated computer ${record.computerId}`,
    });
    this.realtime.publish('*', 'computer_updated', { computer: record });
    return record;
  }

  releaseComputerControl(botId: string, scopeKey: string, userId: string) {
    const actor = this.store.getUser(userId, this.orgId);
    if (!actor || !actor.active) throw new Error(`USER_UNAUTHORIZED: ${userId}`);
    const record = this.supervisor.releaseControl(this.orgId, botId, scopeKey, actor.id, {
      forceAdmin: this.kernel.isSecurityAdmin(actor),
    });
    this.store.appendAuditEvent({
      orgId: this.orgId,
      botId,
      actorId: actor.id,
      initiatorKind: 'person',
      credentialKind: 'local_session',
      guardrailTriggered: false,
      capability: 'computer.control_released',
      decision: 'allowed',
      summary: `Human (${actor.id}) released control of isolated computer ${record.computerId}`,
    });
    this.realtime.publish('*', 'computer_updated', { computer: record });
    return record;
  }

  // --- Memory Hygiene (Review Queue + TTL) ---
  proposeMemory(input: {
    scope: MemoryScope;
    botId: string;
    content: string;
    ownerUserId?: string;
    channelId?: string;
    provenanceRunId?: string;
    provenanceSource?: string;
    ttlHours?: number;
  }): MemoryItem {
    if (input.scope === 'channel' && input.channelId) {
      const ch = this.store.getChannel(input.channelId, this.orgId);
      if (ch?.permissions?.memoryScope === 'none') {
        throw new Error(`CHANNEL_MEMORY_DISABLED: Saved channel memory is disabled in "${ch.name}".`);
      }
    }
    const now = new Date();
    const mem: MemoryItem = {
      id: `mem_${randomUUID()}`,
      orgId: this.orgId,
      scope: input.scope,
      ownerUserId: input.ownerUserId,
      channelId: input.channelId,
      botId: input.botId,
      content: input.content,
      provenanceRunId: input.provenanceRunId,
      provenanceSource: input.provenanceSource,
      status: 'pending_review',
      expiresAt: input.ttlHours ? new Date(now.getTime() + input.ttlHours * 3600_000).toISOString() : undefined,
      createdAt: now.toISOString(),
      updatedAt: now.toISOString(),
    };
    this.store.saveMemory(mem);
    if (input.channelId) {
      this.realtime.publish(input.channelId, 'memory_proposed', { memory: mem });
    }
    return mem;
  }

  reviewMemory(memoryId: string, status: 'approved' | 'paused' | 'expired', actorUserId?: string): MemoryItem {
    const mem = this.store.getMemory(memoryId, this.orgId);
    if (!mem) throw new Error(`MEMORY_NOT_FOUND: ${memoryId}`);
    if (actorUserId !== undefined) {
      const actor = this.store.getUser(actorUserId, this.orgId);
      if (!actor || !actor.active) throw new Error(`USER_UNAUTHORIZED: ${actorUserId}`);
      const isOwner =
        (mem.scope === 'personal' && mem.ownerUserId === actor.id) ||
        (mem.scope === 'channel' &&
          Boolean(mem.channelId && this.store.getChannel(mem.channelId, this.orgId)?.createdByUserId === actor.id));
      const authz = this.kernel.authorizeControlPlaneActionSync({
        actor,
        resourceId: 'cp.owner.memory_review',
        isResourceOwner: isOwner,
      });
      if (!authz.allowed && !this.kernel.isSecurityAdmin(actor)) {
        throw new Error('MEMORY_REVIEW_DENIED: Not authorized to review this memory item.');
      }
    }
    mem.status = status;
    mem.updatedAt = new Date().toISOString();
    this.store.saveMemory(mem);
    return mem;
  }

  // --- Hard Out-of-Band Kill Switch (Bot & Org) ---
  async killBot(botId: string, actorUserId: string): Promise<KillResult> {
    const bot = this.store.getBot(botId, this.orgId);
    const actor = this.store.getUser(actorUserId, this.orgId);
    if (!actor || !actor.active) throw new Error(`USER_UNAUTHORIZED: ${actorUserId}`);
    const authz = await this.kernel.authorizeControlPlaneAction({
      actor,
      resourceId: 'cp.owner.kill_bot',
      isResourceOwner: Boolean(bot && bot.ownerUserId === actor.id),
    });
    if (!authz.allowed && !this.kernel.isSecurityAdmin(actor)) {
      throw new Error('KILL_BOT_DENIED: Only the coworker owner, security admin, or workspace admin can freeze this coworker.');
    }

    this.store.setBotFrozen(botId, true);
    const result = await this.killSwitch.killBot(botId, (gid) => this.kernel.revokeGrant(gid));
    const stoppedComputers = this.supervisor.stopAllForBot(this.orgId, botId);
    for (const r of this.routines.listRoutines()) {
      if (r.botId === botId) this.routines.setEnabled(r.id, false);
    }
    this.store.appendAuditEvent({
      orgId: this.orgId,
      botId,
      actorId: actor.id,
      initiatorKind: 'person',
      credentialKind: 'local_session',
      guardrailTriggered: false,
      capability: 'system.kill_switch',
      decision: 'killed',
      summary: `Out-of-band Kill Switch froze bot ${botId} (${result.abortedRunIds.length} runs aborted, ${stoppedComputers.length} computers stopped)`,
    });
    this.realtime.publish('*', 'run_killed', { ...result, stoppedComputers });
    return result;
  }

  unfreezeBot(botId: string, actorUserId: string): void {
    const bot = this.store.getBot(botId, this.orgId);
    const actor = this.store.getUser(actorUserId, this.orgId);
    if (!actor || !actor.active) throw new Error(`USER_UNAUTHORIZED: ${actorUserId}`);
    const authz = this.kernel.authorizeControlPlaneActionSync({
      actor,
      resourceId: 'cp.owner.kill_bot',
      isResourceOwner: Boolean(bot && bot.ownerUserId === actor.id),
    });
    if (!authz.allowed && !this.kernel.isSecurityAdmin(actor)) {
      throw new Error('RESUME_BOT_DENIED: Only the coworker owner, security admin, or workspace admin can resume this coworker.');
    }

    this.store.setBotFrozen(botId, false);
    this.killSwitch.unfreezeBot(botId);
    this.store.appendAuditEvent({
      orgId: this.orgId,
      botId,
      actorId: actor.id,
      initiatorKind: 'person',
      credentialKind: 'local_session',
      guardrailTriggered: false,
      capability: 'system.kill_switch.resume',
      decision: 'allowed',
      summary: `Resumed bot ${botId}`,
    });
  }

  async killOrg(actorUserId: string): Promise<KillResult> {
    const actor = this.store.getUser(actorUserId, this.orgId);
    if (!actor || !actor.active) throw new Error(`USER_UNAUTHORIZED: ${actorUserId}`);
    const authz = await this.kernel.authorizeControlPlaneAction({
      actor,
      resourceId: 'cp.security.kill_org',
    });
    if (!authz.allowed) {
      throw new Error('KILL_ORG_DENIED: Org-wide Kill Switch requires workspace admin or security admin role.');
    }

    const result = await this.killSwitch.killOrg(this.orgId, (gid) => this.kernel.revokeGrant(gid));
    this.store.saveKvState(this.orgId, 'org_frozen', true);
    for (const bot of this.store.listBots(this.orgId)) {
      this.store.setBotFrozen(bot.id, true);
      this.supervisor.stopAllForBot(this.orgId, bot.id);
    }
    for (const r of this.routines.listRoutines()) {
      this.routines.setEnabled(r.id, false);
    }
    this.store.appendAuditEvent({
      orgId: this.orgId,
      actorId: actor.id,
      initiatorKind: 'person',
      credentialKind: 'local_session',
      guardrailTriggered: false,
      capability: 'system.kill_switch.org',
      decision: 'killed',
      summary: `Org-wide Kill Switch froze all bots in ${this.orgId} (${result.abortedRunIds.length} runs aborted)`,
    });
    this.realtime.publish('*', 'run_killed', { ...result });
    return result;
  }

  /**
   * Lifts an org-wide Kill Switch freeze AND unfreezes all coworkers in the workspace.
   */
  resumeOrg(actorUserId: string): { resumedBots: number } {
    const actor = this.store.getUser(actorUserId, this.orgId);
    if (!actor || !actor.active) throw new Error(`USER_UNAUTHORIZED: ${actorUserId}`);
    const authz = this.kernel.authorizeControlPlaneActionSync({
      actor,
      resourceId: 'cp.security.resume_all',
    });
    if (!authz.allowed) {
      throw new Error('RESUME_ORG_DENIED: Resuming the workspace requires workspace admin or security admin role.');
    }

    this.killSwitch.unfreezeOrg(this.orgId);
    this.store.saveKvState(this.orgId, 'org_frozen', false);
    const bots = this.store.listBots(this.orgId);
    for (const bot of bots) {
      this.store.setBotFrozen(bot.id, false);
      this.killSwitch.unfreezeBot(bot.id);
    }
    this.store.appendAuditEvent({
      orgId: this.orgId,
      actorId: actor.id,
      initiatorKind: 'person',
      credentialKind: 'local_session',
      guardrailTriggered: false,
      capability: 'system.kill_switch.resume_all',
      decision: 'allowed',
      summary: `Lifted org-wide Kill Switch and resumed ${bots.length} coworker(s) in ${this.orgId}`,
    });
    this.realtime.publish('*', 'org_resumed', { orgId: this.orgId, resumedBots: bots.length });
    return { resumedBots: bots.length };
  }

  // --- SCIM 2.0 Instant Offboarding ---
  async deactivateUserScim(bearerToken: string, userId: string): Promise<{ deactivated: boolean; userId: string }> {
    const res = await this.identity.deactivateScimUser(bearerToken, userId, {
      onRevokeSessions: () => {
        const u = this.store.getUser(userId, this.orgId);
        if (u) this.store.upsertUser({ ...u, active: false });
        this.store.deleteSessionsForUser(userId);
        this.routines.pauseRoutinesForUser(userId);
      },
      onRevokeConnectorTokens: (uid) => {
        this.connectors.revokeAllUserConnections(uid);
        this.persistConnectorsState();
      },
      onStopUserBotComputers: async (uid) => {
        this.supervisor.stopAllForScope(this.orgId, `user_${uid}`);
        for (const bot of this.store.listBots(this.orgId)) {
          if (bot.ownerUserId === uid && bot.kind === 'personal') {
            await this.killSwitch.killBot(bot.id, (gid) => this.kernel.revokeGrant(gid));
            this.store.setBotFrozen(bot.id, true);
            this.supervisor.stopAllForBot(this.orgId, bot.id);
          }
        }
        this.realtime.publish('*', 'user_revoked', { userId: uid, actorUserId: 'scim_directory' });
      },
    });
    this.persistScimState();
    this.store.appendAuditEvent({
      orgId: this.orgId,
      actorId: 'scim_directory',
      initiatorKind: 'directory_scim',
      credentialKind: 'scim',
      guardrailTriggered: false,
      capability: 'identity.scim.deprovision',
      decision: 'killed',
      summary: `SCIM 2.0 instant offboarding deactivated ${userId}, revoked sessions/OAuth tokens, paused routines, and stopped personal bot computers`,
    });
    return res;
  }

  // --- Encrypted Backup & Portable `.gb-bot.yaml` ---
  createEncryptedBackup(masterKey: string): EncryptedBackupEnvelope {
    const snap = this.store.exportSnapshot(this.orgId);
    return encryptBackupPayload(snap, masterKey);
  }

  async createEncryptedBackupAsync(masterKey: string): Promise<EncryptedBackupEnvelope> {
    const snap = this.store.exportSnapshot(this.orgId);
    return encryptBackupPayloadAsync(snap, masterKey);
  }

  restoreEncryptedBackup(envelope: EncryptedBackupEnvelope, masterKey: string): { restoredBots: number; restoredChannels: number } {
    const snap = decryptBackupPayload<WorkforceBackupSnapshot>(envelope, masterKey);
    this.store.importSnapshot(snap);
    this.hydrateRuntimeState();
    return { restoredBots: snap.bots.length, restoredChannels: snap.channels.length };
  }

  async restoreEncryptedBackupAsync(
    envelope: EncryptedBackupEnvelope,
    masterKey: string,
  ): Promise<{ restoredBots: number; restoredChannels: number }> {
    const snap = await decryptBackupPayloadAsync<WorkforceBackupSnapshot>(envelope, masterKey);
    this.store.importSnapshot(snap);
    this.hydrateRuntimeState();
    return { restoredBots: snap.bots.length, restoredChannels: snap.channels.length };
  }

  exportBotYaml(botId: string): string {
    const bot = this.store.getBot(botId, this.orgId);
    if (!bot) throw new Error(`BOT_NOT_FOUND: ${botId}`);
    return exportBotToYaml(bot);
  }

  importBotYaml(rawYaml: string, ownerUserId: string): BotProfile {
    const bundle = parseBotYaml(rawYaml);
    return this.createBot({
      name: bundle.metadata.name,
      slug: bundle.metadata.slug,
      kind: bundle.metadata.botKind,
      ownerUserId,
      rolePrompt: bundle.spec.rolePrompt,
      egressPolicy: bundle.spec.egressPolicy,
      egressAllowlist: bundle.spec.egressAllowlist,
      modelEndpointId: bundle.spec.modelEndpointId,
      allowedCapabilities: bundle.spec.allowedCapabilities,
      dailyBudgetUsd: bundle.spec.dailyBudgetUsd,
      dailyBudgetTokens: bundle.spec.dailyBudgetTokens,
    });
  }
}

