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
export const HANDOFF_MAX_PER_RUN = 5;

// Per-engine active handoff depth & per-run fan-out count per org:channel so callers cannot reset depth
// or fan out unboundedly during nested handoffs, and separate engine instances never collide.
const engineHandoffDepths = new WeakMap<WorkforceEngine, Map<string, number>>();
const engineHandoffRunCounts = new WeakMap<WorkforceEngine, Map<string, number>>();

function getDepthMap(engine: WorkforceEngine): Map<string, number> {
  let m = engineHandoffDepths.get(engine);
  if (!m) {
    m = new Map<string, number>();
    engineHandoffDepths.set(engine, m);
  }
  return m;
}

function getRunCountMap(engine: WorkforceEngine): Map<string, number> {
  let m = engineHandoffRunCounts.get(engine);
  if (!m) {
    m = new Map<string, number>();
    engineHandoffRunCounts.set(engine, m);
  }
  return m;
}

/**
 * Typed Multi-Bot Handoff (`bot.handoff`) & Safe Exit (`human.ask`).
 * Enforces six Control Plane invariants (never trusted to the LLM):
 * 1. Write-role check: read-only roles (`viewer`, `auditor`) cannot trigger handoffs.
 * 2. Visibility check: actor must have access to both bots and be a member of channelId.
 * 3. Depth ceiling: refuses when `effectiveDepth >= HANDOFF_MAX_DEPTH`.
 * 4. Fan-out ceiling: refuses when active run handoff count >= `HANDOFF_MAX_PER_RUN`.
 * 5. Attenuated `@grantbound/core` delegation grant (`maxDepth: 0`, shared capability only, fail-closed, revoked in `finally`).
 * 6. Transitive Priority-50 External-Input Guardrail propagation (cannot be stripped by caller).
 */
export async function executeTypedBotHandoff(
  engine: WorkforceEngine,
  req: TypedHandoffRequest,
): Promise<TypedHandoffResult> {
  const depthMap = getDepthMap(engine);
  const runCountMap = getRunCountMap(engine);
  const depthKey = `${engine.orgId}:${req.channelId}`;
  const trackedDepth = depthMap.get(depthKey) ?? 0;
  const requestedDepth =
    typeof req.currentDepth === 'number' && Number.isFinite(req.currentDepth) && req.currentDepth >= 0
      ? Math.floor(req.currentDepth)
      : 0;
  const depth = Math.max(trackedDepth, requestedDepth);
  const activeRunCount = runCountMap.get(depthKey) ?? 0;

  const liveChannelGuardrail = Boolean(engine.store.getChannelGuardrail(req.channelId, engine.orgId)?.armed);
  const inheritedGuardrail = Boolean(req.externalInputGuardrail) || liveChannelGuardrail;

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

  if (activeRunCount >= HANDOFF_MAX_PER_RUN) {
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
      summary: `Refused bot.handoff to ${req.targetBotId}: max per-run handoffs (${HANDOFF_MAX_PER_RUN}) reached`,
    });
    return { allowed: false, reason: 'HANDOFF_MAX_PER_RUN_EXCEEDED', inheritedGuardrail };
  }

  const channel = engine.store.getChannel(req.channelId, engine.orgId);
  if (!channel) {
    return { allowed: false, reason: 'CHANNEL_NOT_FOUND', inheritedGuardrail };
  }
  if (channel.permissions && channel.permissions.allowBotHandoffs === false) {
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

  const actor = engine.store.getUser(req.actorUserId, engine.orgId);
  if (!actor || !actor.active || !engine.kernel.canWriteWorkspace(actor)) {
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
      summary: `Refused bot.handoff: actor "${req.actorUserId}" has read-only or inactive role`,
    });
    return { allowed: false, reason: 'READ_ONLY_ROLE_DENIED', inheritedGuardrail };
  }

  const fromBot = engine.store.getBot(req.fromBotId, engine.orgId);
  const targetBot = engine.store.getBot(req.targetBotId, engine.orgId);
  if (fromBot && targetBot && fromBot.id === targetBot.id) {
    return { allowed: false, reason: 'HANDOFF_SELF_LOOP_DENIED', inheritedGuardrail };
  }
  const botsInChannel =
    channel.botIds.includes(req.fromBotId) && channel.botIds.includes(req.targetBotId);
  if (
    !channel.memberUserIds.includes(actor.id) ||
    !fromBot ||
    !targetBot ||
    !botsInChannel ||
    !engine.store.canUserAccessBot(actor, fromBot) ||
    !engine.store.canUserAccessBot(actor, targetBot)
  ) {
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
      summary: `Refused bot.handoff: target bot unavailable, not in channel, or not visible to actor`,
    });
    return { allowed: false, reason: 'HANDOFF_TARGET_UNAVAILABLE', inheritedGuardrail };
  }

  const fromSub = engine.kernel.botSubject(fromBot, actor);
  const toSub = engine.kernel.botSubject(targetBot, actor);
  // H-8: Strictly attenuate capabilities to the intersection of sourceBot ∩ targetBot
  // so targetBot can NEVER exercise capabilities the initiating sourceBot lacked.
  const fromExpanded = new Set(engine.kernel.expandBotCapabilityIds(fromBot));
  const targetExpanded = engine.kernel.expandBotCapabilityIds(targetBot);
  const attenuatedCapabilities = targetExpanded.filter((c) => fromExpanded.has(c));
  const sharedCap = attenuatedCapabilities[0];
  if (!sharedCap) {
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
      summary: `Refused bot.handoff: "${fromBot.id}" and "${targetBot.id}" share no delegatable capabilities`,
    });
    return { allowed: false, reason: 'DELEGATION_GRANT_DENIED', inheritedGuardrail };
  }

  let grantId: string;
  try {
    const grant = await engine.kernel.issueDelegationGrant({
      fromSubject: fromSub,
      toSubject: toSub,
      capability: sharedCap,
      purpose: `handoff:${req.objective.slice(0, 80)}`,
      ttlMs: 5 * 60_000,
      context: {
        orgId: engine.orgId,
        channel: req.channelId,
        fromBotId: fromBot.id,
        targetBotId: targetBot.id,
        actorUserId: actor.id,
        initiatorKind: 'handoff',
        handoffDepth: depth + 1,
        externalInputGuardrail: inheritedGuardrail,
      },
    });
    grantId = grant.id;
  } catch (err) {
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
      summary: `Refused bot.handoff: @grantbound/core rejected delegation (${err instanceof Error ? err.message : String(err)})`,
    });
    return { allowed: false, reason: 'DELEGATION_GRANT_DENIED', inheritedGuardrail };
  }

  // Transitive Priority-50 External-Input Guardrail propagation
  if (inheritedGuardrail) {
    engine.armChannelGuardrail(req.channelId, req.guardrailTriggerUri ?? `handoff://${fromBot.slug}->${targetBot.slug}`);
  }

  const nextDepth = depth + 1;
  depthMap.set(depthKey, nextDepth);
  runCountMap.set(depthKey, activeRunCount + 1);
  try {
    const prompt = [
      `@${targetBot.slug} [Handoff from ${fromBot.name} | depth=${nextDepth} | guardrail=${inheritedGuardrail}]`,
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
      targetBotId: targetBot.id,
      initiatorKind: 'handoff',
      credentialKind: 'system',
      handoffDepth: nextDepth,
      originBotId: fromBot.id,
      attenuatedCapabilities,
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
      summary: `Completed handoff ${fromBot.slug} -> ${targetBot.slug} (depth ${nextDepth}, grant ${grantId} revoked)`,
    });

    return {
      allowed: true,
      grantId,
      reply: res.botReplies[0],
      inheritedGuardrail,
    };
  } finally {
    const cur = depthMap.get(depthKey) ?? nextDepth;
    if (cur <= 1) {
      depthMap.delete(depthKey);
      runCountMap.delete(depthKey);
    } else {
      depthMap.set(depthKey, cur - 1);
    }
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
  const bot = engine.store.getBot(input.botId, engine.orgId);
  const msg: ChannelMessage = {
    id: `msg_${randomUUID()}`,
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
