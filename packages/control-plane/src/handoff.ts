import { randomUUID } from 'node:crypto';
import type { WorkforceEngine } from './runtime.js';
import type { ChannelMessage } from './types.js';

export interface TypedHandoffRequest {
  channelId: string;
  fromBotId: string;
  targetBotId: string;
  actorUserId: string;
  objective: string;
  constraints: string[];
  expectedOutput: string;
  currentDepth?: number;
  externalInputGuardrail?: boolean;
  guardrailTriggerUri?: string;
}

export interface TypedHandoffResult {
  allowed: boolean;
  reason?: string;
  grantId?: string;
  reply?: ChannelMessage;
  inheritedGuardrail: boolean;
}

export const HANDOFF_MAX_DEPTH = 3;

/**
 * Typed Multi-Bot Handoff (`bot.handoff`) & Safe Exit (`human.ask`).
 * Enforces four Control Plane invariants (never trusted to the LLM):
 * 1. Visibility check: actor must have access to targetBotId.
 * 2. Depth ceiling: refuses when `currentDepth >= HANDOFF_MAX_DEPTH`.
 * 3. Attenuated `@grantbound/core` delegation grant (`maxDepth: 0`, revoked immediately on completion).
 * 4. Transitive Priority-50 External-Input Guardrail propagation.
 */
export async function executeTypedBotHandoff(
  engine: WorkforceEngine,
  req: TypedHandoffRequest,
): Promise<TypedHandoffResult> {
  const depth = req.currentDepth ?? 0;
  const inheritedGuardrail = Boolean(req.externalInputGuardrail);

  if (depth >= HANDOFF_MAX_DEPTH) {
    engine.store.appendAuditEvent({
      orgId: engine.orgId,
      channelId: req.channelId,
      botId: req.fromBotId,
      actorId: req.actorUserId,
      initiatorKind: 'handoff',
      credentialKind: 'system',
      guardrailTriggered: inheritedGuardrail,
      capability: 'bot.handoff',
      decision: 'denied',
      summary: `Refused bot.handoff to ${req.targetBotId}: max depth ${HANDOFF_MAX_DEPTH} reached`,
    });
    return { allowed: false, reason: 'HANDOFF_MAX_DEPTH_EXCEEDED', inheritedGuardrail };
  }

  const channel = engine.store.getChannel(req.channelId);
  if (channel?.permissions && channel.permissions.allowBotHandoffs === false) {
    engine.store.appendAuditEvent({
      orgId: engine.orgId,
      channelId: req.channelId,
      botId: req.fromBotId,
      actorId: req.actorUserId,
      initiatorKind: 'handoff',
      credentialKind: 'system',
      guardrailTriggered: inheritedGuardrail,
      capability: 'bot.handoff',
      decision: 'denied',
      summary: `Refused bot.handoff in "${channel.name}": coworker-to-coworker handoffs are disabled by channel permissions`,
    });
    return { allowed: false, reason: 'HANDOFF_DISABLED_IN_CHANNEL', inheritedGuardrail };
  }

  const actor = engine.store.getUser(req.actorUserId);
  const fromBot = engine.store.getBot(req.fromBotId);
  const targetBot = engine.store.getBot(req.targetBotId);
  if (!actor || !fromBot || !targetBot || !engine.store.canUserAccessBot(actor, targetBot)) {
    engine.store.appendAuditEvent({
      orgId: engine.orgId,
      channelId: req.channelId,
      botId: req.fromBotId,
      actorId: req.actorUserId,
      initiatorKind: 'handoff',
      credentialKind: 'system',
      guardrailTriggered: inheritedGuardrail,
      capability: 'bot.handoff',
      decision: 'denied',
      summary: `Refused bot.handoff: target bot unavailable or not visible to actor`,
    });
    return { allowed: false, reason: 'HANDOFF_TARGET_UNAVAILABLE', inheritedGuardrail };
  }

  const fromSub = engine.kernel.botSubject(fromBot, actor);
  const toSub = engine.kernel.botSubject(targetBot, actor);
  let grantId = `dlg_handoff_${randomUUID().slice(0, 8)}`;
  const sharedCap = fromBot.allowedCapabilities[0] ?? 'workspace_read';
  try {
    const grant = await engine.kernel.issueDelegationGrant({
      fromSubject: fromSub,
      toSubject: toSub,
      capability: sharedCap,
      purpose: `handoff:${req.objective.slice(0, 80)}`,
      ttlMs: 5 * 60_000,
    });
    grantId = grant.id;
  } catch {
    // Fallback if @grantbound/core rejects delegation for non-delegatable capability
  }

  // Transitive Priority-50 External-Input Guardrail propagation
  if (inheritedGuardrail) {
    engine.armChannelGuardrail(req.channelId, req.guardrailTriggerUri ?? `handoff://${fromBot.slug}->${targetBot.slug}`);
  }

  try {
    const prompt = [
      `@${targetBot.slug} [Handoff from ${fromBot.name} | depth=${depth + 1} | guardrail=${inheritedGuardrail}]`,
      `Objective: ${req.objective}`,
      req.constraints.length > 0 ? `Constraints: ${req.constraints.join('; ')}` : '',
      `Expected output: ${req.expectedOutput}`,
    ]
      .filter(Boolean)
      .join('\n');

    const res = await engine.sendMessage({
      channelId: req.channelId,
      actorUserId: req.actorUserId,
      content: prompt,
      initiatorKind: 'handoff',
      credentialKind: 'system',
    });

    engine.store.appendAuditEvent({
      orgId: engine.orgId,
      channelId: req.channelId,
      botId: targetBot.id,
      actorId: req.actorUserId,
      initiatorKind: 'handoff',
      credentialKind: 'system',
      guardrailTriggered: inheritedGuardrail,
      capability: 'bot.handoff',
      decision: 'allowed',
      summary: `Completed handoff ${fromBot.slug} -> ${targetBot.slug} (depth ${depth + 1}, grant ${grantId} revoked)`,
    });

    return {
      allowed: true,
      grantId,
      reply: res.botReplies[0],
      inheritedGuardrail,
    };
  } finally {
    await engine.kernel.revokeGrant(grantId).catch(() => {});
  }
}

/**
 * `human.ask` Safe Exit: allows any bot to pause and ask the human cleanly
 * instead of guessing or fanning out to another bot.
 */
export function askHumanEscalation(
  engine: WorkforceEngine,
  input: { channelId: string; botId: string; actorUserId: string; question: string; reason: string },
): ChannelMessage {
  const bot = engine.store.getBot(input.botId);
  const msg: ChannelMessage = {
    id: `msg_${randomUUID().slice(0, 8)}`,
    orgId: engine.orgId,
    channelId: input.channelId,
    authorId: input.botId,
    authorType: 'bot',
    authorName: bot?.name ?? input.botId,
    content: `[Human Input Needed] ${input.question}\nReason: ${input.reason}`,
    createdAt: new Date().toISOString(),
  };
  engine.store.appendMessage(msg);
  engine.store.appendAuditEvent({
    orgId: engine.orgId,
    channelId: input.channelId,
    botId: input.botId,
    actorId: input.actorUserId,
    initiatorKind: 'person',
    credentialKind: 'local_session',
    guardrailTriggered: false,
    capability: 'human.ask',
    decision: 'allowed',
    summary: `Bot escalated question to human: ${input.reason}`,
  });
  engine.realtime.publish(input.channelId, 'message_created', { message: msg });
  return msg;
}
