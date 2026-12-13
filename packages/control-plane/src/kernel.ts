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
import type { BotWorkspaceSandbox } from './sandbox.js';
import type { BotProfile, CredentialKind, InitiatorKind, SignedRunAssertion, WorkforceUser } from './types.js';

export interface KernelOptions {
  grantboundDbPath: string;
  confirmationKey?: string;
  assertionSigningKey?: string;
  sandbox: BotWorkspaceSandbox;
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

  constructor(options: KernelOptions) {
    this.sandbox = options.sandbox;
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
    ];

    for (const cap of caps) {
      this.gb.register(cap);
    }

    // Priority-50 External-Input Guardrail:
    // Whenever a run has read untrusted external input (context.externalInputGuardrail === true),
    // any state-mutating or outbound capability escalates to mandatory human_review,
    // overriding Priority 20–30 workspace/bot allowlists.
    const guardedIds = ['workspace_write', 'workspace_delete', 'mail_send'];
    for (const capId of guardedIds) {
      this.gb.policy.allow({
        id: `gb.sys.p50.external_input_guardrail.${capId}`,
        principal: { any: true },
        operation: 'execute',
        resource: { id: capId },
        priority: 50,
        conditions: [{ field: 'context.externalInputGuardrail', op: 'eq', value: true }],
        obligations: [{ type: 'require_confirmation', mode: 'human_review' }, { type: 'write_receipt' }],
      });
    }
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

  installBotPolicies(bot: BotProfile): void {
    const principalId = `bot:${bot.kind}:${bot.orgId}:${bot.id}`;
    for (const capId of bot.allowedCapabilities) {
      const policy: PolicyInput = {
        id: `bot.${bot.id}.allow.${capId}`,
        principal: { id: principalId },
        operation: ['discover', 'execute'],
        resource: { id: capId },
        priority: 20,
        obligations: [{ type: 'write_receipt' }],
      };
      this.gb.policy.allow(policy);
    }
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
    channel: string;
    purpose: string;
    botId: string;
    sandboxScope: string;
    initiatorKind: InitiatorKind;
    credentialKind: CredentialKind;
    externalInputGuardrail: boolean;
  } {
    return {
      channel: assertion.channelId,
      purpose: `${assertion.initiatorKind}_turn`,
      botId: assertion.botId,
      sandboxScope,
      initiatorKind: assertion.initiatorKind,
      credentialKind: assertion.credentialKind,
      externalInputGuardrail: assertion.externalInputGuardrail,
    };
  }
}
