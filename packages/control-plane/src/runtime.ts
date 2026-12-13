import { randomUUID } from 'node:crypto';
import { join } from 'node:path';
import { ModelRouter, type RouterMessage, type RouterToolSpec } from '@grantbound/workforce-model-router';
import {
  decryptBackupPayload,
  encryptBackupPayload,
  exportBotToYaml,
  parseBotYaml,
  type EncryptedBackupEnvelope,
} from './backup.js';
import { GrantboundKernel } from './kernel.js';
import { KillSwitchController, type KillResult } from './kill-switch.js';
import { InProcessRealtimeBus, type RealtimeBus } from './realtime.js';
import { BotWorkspaceSandbox } from './sandbox.js';
import { WorkforceStore, type WorkforceBackupSnapshot } from './store.js';
import type {
  BotProfile,
  BotShare,
  Channel,
  ChannelMessage,
  CredentialKind,
  InitiatorKind,
  MemoryItem,
  MemoryScope,
  PendingApproval,
  SignedRunAssertion,
  WorkforceUser,
} from './types.js';

export interface WorkforceEngineOptions {
  dataDir: string;
  orgId?: string;
  confirmationKey?: string;
  assertionSigningKey?: string;
  modelRouter?: ModelRouter;
  realtime?: RealtimeBus;
}

export interface SendMessageResult {
  userMessage: ChannelMessage;
  botReplies: ChannelMessage[];
  pendingApprovals: PendingApproval[];
  guardrailArmed: boolean;
}

/**
 * Main Grantbound Workforce Engine orchestrating:
 * - @grantbound/core security kernel & Priority-50 external-input guardrails
 * - Embedded SQLite store (16GB Mac mini M4 single-node ready)
 * - Multiplayer shared bots, 1:1 shared chats, and multi-bot group channels
 * - Hard out-of-band Kill Switch & cost/loop circuit breakers
 * - Memory hygiene (review queue + TTL) & encrypted backup/restore
 */
export class WorkforceEngine {
  readonly orgId: string;
  readonly store: WorkforceStore;
  readonly sandbox: BotWorkspaceSandbox;
  readonly kernel: GrantboundKernel;
  readonly modelRouter: ModelRouter;
  readonly killSwitch: KillSwitchController;
  readonly realtime: RealtimeBus;

  /** Tracks whether a channel's active session has been exposed to untrusted external content. */
  private readonly channelGuardrailState = new Map<string, { armed: boolean; triggerUri?: string }>();

  constructor(options: WorkforceEngineOptions) {
    this.orgId = options.orgId ?? 'default';
    const isMemory = options.dataDir === ':memory:';
    const wsDbPath = isMemory ? ':memory:' : join(options.dataDir, 'workspace.db');
    const gbDbPath = isMemory ? ':memory:' : join(options.dataDir, 'grantbound.db');
    const sandboxDir = isMemory ? `/tmp/gb-ws-sandbox-${randomUUID()}` : join(options.dataDir, 'sandboxes');

    this.store = new WorkforceStore(wsDbPath);
    this.sandbox = new BotWorkspaceSandbox(sandboxDir);
    this.kernel = new GrantboundKernel({
      grantboundDbPath: gbDbPath,
      confirmationKey: options.confirmationKey,
      assertionSigningKey: options.assertionSigningKey,
      sandbox: this.sandbox,
    });
    this.modelRouter = options.modelRouter ?? new ModelRouter();
    this.killSwitch = new KillSwitchController();
    this.realtime = options.realtime ?? new InProcessRealtimeBus();

    // Re-install Grantbound policies for any persisted bots on boot
    for (const bot of this.store.listBots(this.orgId)) {
      this.kernel.installBotPolicies(bot);
      if (bot.frozen) {
        void this.killSwitch.killBot(bot.id, (gid) => this.kernel.revokeGrant(gid));
      }
    }
  }

  close(): void {
    this.kernel.close();
    this.store.close();
  }

  // --- Users ---
  createUser(input: { id?: string; email: string; displayName: string; roles?: string[]; groups?: string[] }): WorkforceUser {
    const user: WorkforceUser = {
      id: input.id ?? `usr_${randomUUID().slice(0, 8)}`,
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
    allowedCapabilities?: string[];
    dailyBudgetUsd?: number;
    dailyBudgetTokens?: number;
    modelEndpointId?: string;
  }): BotProfile {
    const bot: BotProfile = {
      id: input.id ?? `bot_${randomUUID().slice(0, 8)}`,
      orgId: this.orgId,
      name: input.name,
      slug: input.slug ?? input.name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, ''),
      kind: input.kind ?? 'personal',
      ownerUserId: input.ownerUserId,
      rolePrompt: input.rolePrompt,
      modelEndpointId: input.modelEndpointId,
      egressPolicy: input.egressPolicy ?? 'allowlist_only',
      allowedCapabilities: input.allowedCapabilities ?? ['workspace_read', 'workspace_write', 'workspace_delete', 'external_inbox_read', 'mail_send'],
      dailyBudgetUsd: input.dailyBudgetUsd ?? 5.0,
      dailyBudgetTokens: input.dailyBudgetTokens ?? 500_000,
      frozen: false,
      createdAt: new Date().toISOString(),
    };
    this.store.saveBot(bot);
    this.kernel.installBotPolicies(bot);
    return bot;
  }

  shareBot(input: {
    botId: string;
    grantedByUserId: string;
    targetType: BotShare['targetType'];
    targetId: string;
  }): BotShare {
    const bot = this.store.getBot(input.botId);
    if (!bot) throw new Error(`BOT_NOT_FOUND: ${input.botId}`);
    const grantor = this.store.getUser(input.grantedByUserId);
    if (!grantor) throw new Error(`USER_NOT_FOUND: ${input.grantedByUserId}`);
    if (bot.ownerUserId !== grantor.id && !grantor.roles.includes('admin')) {
      throw new Error('SHARE_DENIED: Only the bot owner or an admin can share this bot.');
    }

    const share: BotShare = {
      id: `shr_${randomUUID().slice(0, 8)}`,
      orgId: this.orgId,
      botId: bot.id,
      grantedByUserId: grantor.id,
      targetType: input.targetType,
      targetId: input.targetId,
      grantId: `gb_share_${randomUUID().slice(0, 8)}`,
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

  // --- Channels (Direct, Shared Bot, Multi-Bot Group) ---
  createChannel(input: {
    id?: string;
    name: string;
    kind: Channel['kind'];
    createdByUserId: string;
    memberUserIds: string[];
    botIds: string[];
  }): Channel {
    const creator = this.store.getUser(input.createdByUserId);
    if (!creator) throw new Error(`USER_NOT_FOUND: ${input.createdByUserId}`);

    for (const botId of input.botIds) {
      const bot = this.store.getBot(botId);
      if (!bot) throw new Error(`BOT_NOT_FOUND: ${botId}`);
      if (!this.store.canUserAccessBot(creator, bot)) {
        throw new Error(`BOT_ACCESS_DENIED: User "${creator.id}" does not have share access to bot "${bot.id}".`);
      }
    }

    const uniqueMembers = Array.from(new Set([creator.id, ...input.memberUserIds]));
    const channel: Channel = {
      id: input.id ?? `ch_${randomUUID().slice(0, 8)}`,
      orgId: this.orgId,
      name: input.name,
      kind: input.kind,
      createdByUserId: creator.id,
      memberUserIds: uniqueMembers,
      botIds: Array.from(new Set(input.botIds)),
      createdAt: new Date().toISOString(),
    };
    this.store.saveChannel(channel);
    return channel;
  }

  // --- Messaging & Bot Execution ---
  async sendMessage(input: {
    channelId: string;
    actorUserId: string;
    content: string;
    initiatorKind?: InitiatorKind;
    credentialKind?: CredentialKind;
  }): Promise<SendMessageResult> {
    const channel = this.store.getChannel(input.channelId);
    if (!channel) throw new Error(`CHANNEL_NOT_FOUND: ${input.channelId}`);
    const actor = this.store.getUser(input.actorUserId);
    if (!actor || !actor.active) throw new Error(`USER_UNAUTHORIZED: ${input.actorUserId}`);
    if (!channel.memberUserIds.includes(actor.id)) {
      throw new Error(`CHANNEL_ACCESS_DENIED: User "${actor.id}" is not a member of channel "${channel.id}".`);
    }

    const userMessage: ChannelMessage = {
      id: `msg_${randomUUID().slice(0, 8)}`,
      orgId: this.orgId,
      channelId: channel.id,
      authorId: actor.id,
      authorType: 'human',
      authorName: actor.displayName,
      content: input.content,
      createdAt: new Date().toISOString(),
    };
    this.store.appendMessage(userMessage);
    this.realtime.publish(channel.id, 'message_created', { message: userMessage });

    // Human message resets group-chat consecutive bot loop counter
    this.modelRouter.circuitBreaker.recordGroupTurn(channel.id, 'human');

    // Determine target bots: explicit @slug/@name mentions in group rooms, else first bot in channel
    const channelBots = channel.botIds
      .map((id) => this.store.getBot(id))
      .filter((b): b is BotProfile => Boolean(b));

    const mentionedBots = channelBots.filter((b) => {
      const lower = input.content.toLowerCase();
      return lower.includes(`@${b.slug.toLowerCase()}`) || lower.includes(`@${b.name.toLowerCase()}`);
    });
    const targetBots = mentionedBots.length > 0 ? mentionedBots : channelBots.slice(0, 1);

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
          initiatorKind: input.initiatorKind ?? 'person',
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
        initiatorKind: input.initiatorKind ?? 'person',
        credentialKind: input.credentialKind ?? 'local_session',
      });
      if (runResult.reply) botReplies.push(runResult.reply);
      if (runResult.pendingApproval) pendingApprovals.push(runResult.pendingApproval);
    }

    const guardrailArmed = this.channelGuardrailState.get(channel.id)?.armed ?? false;
    return { userMessage, botReplies, pendingApprovals, guardrailArmed };
  }

  private async executeBotTurn(params: {
    channel: Channel;
    bot: BotProfile;
    actor: WorkforceUser;
    initiatorKind: InitiatorKind;
    credentialKind: CredentialKind;
  }): Promise<{ reply?: ChannelMessage; pendingApproval?: PendingApproval }> {
    const { channel, bot, actor, initiatorKind, credentialKind } = params;

    if (bot.frozen || this.killSwitch.isFrozen(this.orgId, bot.id)) {
      const frozenMsg: ChannelMessage = {
        id: `msg_${randomUUID().slice(0, 8)}`,
        orgId: this.orgId,
        channelId: channel.id,
        authorId: bot.id,
        authorType: 'system',
        authorName: bot.name,
        content: `Bot "${bot.name}" is currently frozen by the Kill Switch. Resume it from the Control Plane to continue.`,
        createdAt: new Date().toISOString(),
      };
      this.store.appendMessage(frozenMsg);
      return { reply: frozenMsg };
    }

    const runId = `run_${randomUUID().slice(0, 8)}`;
    const controller = new AbortController();
    this.killSwitch.registerRun({
      runId,
      orgId: this.orgId,
      botId: bot.id,
      channelId: channel.id,
      controller,
      grantIds: [],
      startedAt: new Date().toISOString(),
    });

    try {
      this.realtime.publish(channel.id, 'run_started', { runId, botId: bot.id, actorUserId: actor.id });

      const currentGuard = this.channelGuardrailState.get(channel.id);
      let assertion: SignedRunAssertion = this.kernel.signRunAssertion({
        runId,
        orgId: this.orgId,
        channelId: channel.id,
        botId: bot.id,
        actorUserId: actor.id,
        initiatorKind,
        credentialKind,
        handoffDepth: 0,
        externalInputGuardrail: currentGuard?.armed ?? false,
        guardrailTriggerUri: currentGuard?.triggerUri,
        issuedAt: new Date().toISOString(),
      });

      // Strictly partitioned memory recall (no personal memory bleed in multiplayer group channels)
      const memories = this.store.recallMemoriesForChannel(channel, actor.id, bot.id);
      const history = this.store.listMessages(channel.id, 30);

      const systemParts = [
        `You are ${bot.name}. ${bot.rolePrompt}`,
        memories.length > 0 ? `Approved memories:\n${memories.map((m) => `- [${m.scope}] ${m.content}`).join('\n')}` : '',
      ].filter(Boolean);

      const messages: RouterMessage[] = [
        { role: 'system', content: systemParts.join('\n\n') },
        ...history.map((m) => ({
          role: m.authorType === 'human' ? ('user' as const) : ('assistant' as const),
          content: `[${m.authorName}]: ${m.content}`,
        })),
      ];

      // Discover authorized capabilities via @grantbound/core
      const botSub = this.kernel.botSubject(bot, actor);
      const tools: RouterToolSpec[] = [];
      for (const capId of bot.allowedCapabilities) {
        const res = this.kernel.gb.getResource(capId);
        if (res && res.type === 'capability' && 'inputSchema' in res) {
          tools.push({
            name: res.id,
            description: res.description ?? res.id,
            inputSchema: res.inputSchema as Record<string, unknown>,
          });
        }
      }

      const turn = await this.modelRouter.complete({
        scopeKey: `${this.orgId}:${bot.id}`,
        messages,
        tools,
        sensitivity: 'confidential',
        preferredEndpointId: bot.modelEndpointId,
        budgetPolicy: {
          maxDailyUsd: bot.dailyBudgetUsd,
          maxDailyTokens: bot.dailyBudgetTokens,
        },
        signal: controller.signal,
      });

      let finalReplyText = turn.text;
      let pendingApproval: PendingApproval | undefined;

      // Per-(User, Bot) sandbox scope prevents shared personal browser/file leakage across users
      const sandboxScope = channel.kind === 'direct' ? `user_${actor.id}` : `channel_${channel.id}`;

      if (turn.toolCalls.length > 0) {
        const tc = turn.toolCalls[0]!;
        const execContext = this.kernel.buildExecutionContext(assertion, sandboxScope);
        const capResource = this.kernel.gb.getResource(tc.name);
        const decision = await this.kernel.gb.authorize({
          subject: botSub,
          operation: 'execute',
          resource: { id: tc.name },
          proposedInput: tc.arguments,
          purpose: `${initiatorKind}_action`,
          context: execContext,
        });

        if (decision.effect === 'deny') {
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
        } else {
          const prepared = await this.kernel.gb.prepare({
            subject: botSub,
            capability: tc.name,
            input: tc.arguments,
            purpose: `${initiatorKind}_action`,
            context: execContext,
          });

          const capConfirmation =
            capResource && 'confirmation' in capResource ? String(capResource.confirmation) : 'none';
          const needsConfirmation =
            capConfirmation !== 'none' ||
            prepared.obligations.some((o) => o.type === 'require_confirmation' || o.type === 'human_review');

          if (needsConfirmation) {
            // If unattended routine + external-input guardrail armed -> halt & quarantine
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
              finalReplyText = `Halted unattended ${initiatorKind}: Priority-50 External-Input Guardrail blocked "${tc.name}".`;
            } else {
              const reqId = prepared.request.requestId ?? `req_${randomUUID().slice(0, 8)}`;
              const actionToken = this.kernel.mintActionToken(actor.id, reqId, prepared.inputHash);
              pendingApproval = {
                requestId: reqId,
                orgId: this.orgId,
                channelId: channel.id,
                runId,
                botId: bot.id,
                actorUserId: actor.id,
                approverGroup: channel.kind !== 'direct' ? 'approvers' : undefined,
                capability: tc.name,
                input: tc.arguments,
                inputHash: prepared.inputHash,
                actionToken,
                reason: assertion.externalInputGuardrail
                  ? `Priority-50 External-Input Guardrail triggered (source: ${assertion.guardrailTriggerUri ?? 'external'})`
                  : `Capability "${tc.name}" requires explicit HMAC-bound confirmation`,
                guardrailTriggered: assertion.externalInputGuardrail,
                status: 'pending',
                createdAt: new Date().toISOString(),
              };
              this.store.savePendingApproval(pendingApproval);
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
                summary: pendingApproval.reason,
              });
              this.realtime.publish(channel.id, 'approval_required', { approval: pendingApproval });
              finalReplyText = `Approval required for \`${tc.name}\` (HMAC: \`${prepared.inputHash.slice(0, 12)}…\`). ${pendingApproval.reason}`;
            }
          } else {
            // Safe to execute directly through Grantbound
            const receipt = await this.kernel.gb.execute({
              ...prepared.request,
              signal: controller.signal,
            });

            // Check if reading untrusted external content -> arm Priority-50 External-Input Guardrail
            const capMeta = this.kernel.gb.getResource(tc.name)?.metadata;
            if (capMeta?.trust === 'untrusted') {
              const triggerUri = `external://${tc.name}/${String(tc.arguments.messageId ?? 'unknown')}`;
              this.channelGuardrailState.set(channel.id, { armed: true, triggerUri });
              assertion = this.kernel.signRunAssertion({
                ...assertion,
                externalInputGuardrail: true,
                guardrailTriggerUri: triggerUri,
              });
              this.realtime.publish(channel.id, 'guardrail_armed', { channelId: channel.id, triggerUri });
            }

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
              summary: `Executed ${tc.name} (receipt ${receipt.id})`,
            });

            const followUp = await this.modelRouter.complete({
              scopeKey: `${this.orgId}:${bot.id}`,
              messages: [
                ...messages,
                { role: 'tool', toolName: tc.name, toolCallId: tc.id, content: JSON.stringify(receipt.resultSummary ?? {}) },
              ],
              sensitivity: 'confidential',
              preferredEndpointId: bot.modelEndpointId,
              signal: controller.signal,
            });
            finalReplyText = followUp.text;
          }
        }
      }

      const reply: ChannelMessage = {
        id: `msg_${randomUUID().slice(0, 8)}`,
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
      this.realtime.publish(channel.id, 'run_completed', { runId, botId: bot.id });
      return { reply, pendingApproval };
    } finally {
      this.killSwitch.completeRun(runId);
    }
  }

  // --- Approval Resolution (HMAC-SHA256 + Subject-Bound actionToken) ---
  async resolveApproval(input: {
    requestId: string;
    approverUserId: string;
    decision: 'approve' | 'deny';
    actionToken: string;
    inputHash: string;
  }): Promise<{ status: 'approved' | 'denied'; receiptId?: string; result?: unknown }> {
    const ap = this.store.getPendingApproval(input.requestId);
    if (!ap) throw new Error(`APPROVAL_NOT_FOUND: ${input.requestId}`);
    if (ap.status !== 'pending') throw new Error(`APPROVAL_ALREADY_RESOLVED: ${ap.status}`);

    const approver = this.store.getUser(input.approverUserId);
    if (!approver || !approver.active) throw new Error(`USER_UNAUTHORIZED: ${input.approverUserId}`);

    const isAuthorizedApprover =
      approver.id === ap.actorUserId ||
      approver.roles.includes('admin') ||
      (ap.approverGroup !== undefined && approver.groups.includes(ap.approverGroup));
    if (!isAuthorizedApprover) {
      throw new Error(`APPROVER_NOT_AUTHORIZED: User "${approver.id}" cannot approve this action.`);
    }

    if (input.inputHash !== ap.inputHash) {
      throw new Error('HMAC_INPUT_HASH_MISMATCH: Canonical input hash does not match prepared action.');
    }

    // Verify action token (bound to requester or minted for authorized group approver)
    const validToken =
      this.kernel.verifyActionToken(input.actionToken, ap.actorUserId, ap.requestId, ap.inputHash) ||
      this.kernel.verifyActionToken(input.actionToken, approver.id, ap.requestId, ap.inputHash);
    if (!validToken) {
      throw new Error('INVALID_ACTION_TOKEN: Action token verification failed.');
    }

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
        guardrailTriggered: ap.guardrailTriggered,
        capability: ap.capability,
        decision: 'denied',
        summary: `Human (${approver.displayName}) denied ${ap.capability}`,
      });
      this.realtime.publish(ap.channelId, 'approval_resolved', { requestId: ap.requestId, status: 'denied' });
      return { status: 'denied' };
    }

    const bot = this.store.getBot(ap.botId);
    const channel = this.store.getChannel(ap.channelId);
    const requester = this.store.getUser(ap.actorUserId);
    if (!bot || !channel || !requester) throw new Error('APPROVAL_CONTEXT_MISSING');

    const sandboxScope = channel.kind === 'direct' ? `user_${requester.id}` : `channel_${channel.id}`;
    const receipt = await this.kernel.gb.execute({
      subject: this.kernel.botSubject(bot, requester),
      capability: ap.capability,
      input: ap.input,
      purpose: 'human_confirmed_action',
      context: {
        channel: channel.id,
        botId: bot.id,
        sandboxScope,
        externalInputGuardrail: ap.guardrailTriggered,
      },
      confirmation: {
        inputHash: ap.inputHash,
        confirmedBy: approver.id,
        approverSubject: this.kernel.userSubject(approver),
      },
    });

    ap.status = 'approved';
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
      guardrailTriggered: ap.guardrailTriggered,
      capability: ap.capability,
      decision: 'approved',
      receiptId: receipt.id,
      summary: `Human (${approver.displayName}) confirmed & executed ${ap.capability}`,
    });
    this.realtime.publish(ap.channelId, 'approval_resolved', {
      requestId: ap.requestId,
      status: 'approved',
      receiptId: receipt.id,
    });
    return { status: 'approved', receiptId: receipt.id, result: receipt.resultSummary };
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
    const now = new Date();
    const mem: MemoryItem = {
      id: `mem_${randomUUID().slice(0, 8)}`,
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

  reviewMemory(memoryId: string, status: 'approved' | 'paused' | 'expired'): MemoryItem {
    const mem = this.store.getMemory(memoryId);
    if (!mem) throw new Error(`MEMORY_NOT_FOUND: ${memoryId}`);
    mem.status = status;
    mem.updatedAt = new Date().toISOString();
    this.store.saveMemory(mem);
    return mem;
  }

  // --- Hard Out-of-Band Kill Switch ---
  async killBot(botId: string, actorUserId: string): Promise<KillResult> {
    this.store.setBotFrozen(botId, true);
    const result = await this.killSwitch.killBot(botId, (gid) => this.kernel.revokeGrant(gid));
    this.store.appendAuditEvent({
      orgId: this.orgId,
      botId,
      actorId: actorUserId,
      initiatorKind: 'person',
      credentialKind: 'local_session',
      guardrailTriggered: false,
      capability: 'system.kill_switch',
      decision: 'killed',
      summary: `Out-of-band Kill Switch froze bot ${botId} (${result.abortedRunIds.length} active runs aborted)`,
    });
    this.realtime.publish('*', 'run_killed', { ...result });
    return result;
  }

  unfreezeBot(botId: string, actorUserId: string): void {
    this.store.setBotFrozen(botId, false);
    this.killSwitch.unfreezeBot(botId);
    this.store.appendAuditEvent({
      orgId: this.orgId,
      botId,
      actorId: actorUserId,
      initiatorKind: 'person',
      credentialKind: 'local_session',
      guardrailTriggered: false,
      capability: 'system.kill_switch.resume',
      decision: 'allowed',
      summary: `Resumed bot ${botId}`,
    });
  }

  // --- Encrypted Backup & Portable `.gb-bot.yaml` ---
  createEncryptedBackup(masterKey: string): EncryptedBackupEnvelope {
    const snap = this.store.exportSnapshot(this.orgId);
    return encryptBackupPayload(snap, masterKey);
  }

  restoreEncryptedBackup(envelope: EncryptedBackupEnvelope, masterKey: string): { restoredBots: number; restoredChannels: number } {
    const snap = decryptBackupPayload<WorkforceBackupSnapshot>(envelope, masterKey);
    this.store.importSnapshot(snap);
    for (const bot of snap.bots) {
      this.kernel.installBotPolicies(bot);
    }
    return { restoredBots: snap.bots.length, restoredChannels: snap.channels.length };
  }

  exportBotYaml(botId: string): string {
    const bot = this.store.getBot(botId);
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
      allowedCapabilities: bundle.spec.allowedCapabilities,
      dailyBudgetUsd: bundle.spec.dailyBudgetUsd,
      dailyBudgetTokens: bundle.spec.dailyBudgetTokens,
    });
  }
}
