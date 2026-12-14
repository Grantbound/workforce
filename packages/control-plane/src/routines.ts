import { randomUUID } from 'node:crypto';
import type { WorkforceEngine } from './runtime.js';

export interface RoutineDefinition {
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

/**
 * Proactive Routines & Webhook Scheduler.
 * Every scheduled run executes with `initiatorKind: 'routine'` (or `'webhook'`),
 * ensuring Priority-50 External-Input Guardrails and unattended-run audit attribution
 * are strictly enforced when nobody is watching.
 */
export class RoutineScheduler {
  private readonly routines = new Map<string, RoutineDefinition>();
  private timer?: ReturnType<typeof setInterval>;

  constructor(private readonly engine: WorkforceEngine) {}

  registerRoutine(input: {
    id?: string;
    name: string;
    botId: string;
    channelId: string;
    ownerUserId: string;
    triggerKind: 'interval' | 'webhook';
    intervalMs?: number;
    webhookSecret?: string;
    prompt: string;
    maxDailyUsd?: number;
  }): RoutineDefinition {
    const now = new Date();
    const routine: RoutineDefinition = {
      id: input.id ?? `rt_${randomUUID()}`,
      orgId: this.engine.orgId,
      name: input.name,
      botId: input.botId,
      channelId: input.channelId,
      ownerUserId: input.ownerUserId,
      triggerKind: input.triggerKind,
      intervalMs: input.intervalMs,
      webhookSecret: input.webhookSecret,
      prompt: input.prompt,
      enabled: true,
      maxDailyUsd: Number.isFinite(input.maxDailyUsd) && (input.maxDailyUsd ?? 0) > 0 ? input.maxDailyUsd! : 2.0,
      nextRunAt:
        input.triggerKind === 'interval' && input.intervalMs
          ? new Date(now.getTime() + input.intervalMs).toISOString()
          : undefined,
      createdAt: now.toISOString(),
    };
    this.routines.set(routine.id, routine);
    return routine;
  }

  getRoutine(routineId: string): RoutineDefinition | undefined {
    return this.routines.get(routineId);
  }

  listRoutines(): RoutineDefinition[] {
    return [...this.routines.values()];
  }

  setEnabled(routineId: string, enabled: boolean): void {
    const r = this.routines.get(routineId);
    if (!r) throw new Error(`ROUTINE_NOT_FOUND: ${routineId}`);
    r.enabled = enabled;
  }

  async fireRoutine(routineId: string, webhookPayload?: string): Promise<{ fired: boolean; reason?: string }> {
    const r = this.routines.get(routineId);
    if (!r) throw new Error(`ROUTINE_NOT_FOUND: ${routineId}`);
    if (!r.enabled) return { fired: false, reason: 'ROUTINE_DISABLED' };
    if (this.engine.killSwitch.isFrozen(r.orgId, r.botId)) {
      return { fired: false, reason: 'BOT_FROZEN_BY_KILL_SWITCH' };
    }

    // Invariant 2: Any webhook-triggered routine carries untrusted external input and MUST arm Priority-50 BEFORE execution.
    if (r.triggerKind === 'webhook' || webhookPayload !== undefined) {
      this.engine.armChannelGuardrail(r.channelId, `webhook://${r.id}`);
    }

    const content = webhookPayload ? `${r.prompt}\n\nWebhook payload:\n${webhookPayload}` : r.prompt;
    await this.engine.sendMessage({
      channelId: r.channelId,
      actorUserId: r.ownerUserId,
      content,
      initiatorKind: r.triggerKind === 'webhook' ? 'webhook' : 'routine',
      credentialKind: 'system',
      budgetPolicy: { maxDailyUsd: r.maxDailyUsd },
    });

    const now = new Date();
    r.lastRunAt = now.toISOString();
    if (r.triggerKind === 'interval' && r.intervalMs) {
      r.nextRunAt = new Date(now.getTime() + r.intervalMs).toISOString();
    }
    return { fired: true };
  }

  async sweepDue(now = new Date()): Promise<string[]> {
    const firedIds: string[] = [];
    for (const r of this.routines.values()) {
      if (!r.enabled || r.triggerKind !== 'interval' || !r.nextRunAt) continue;
      if (new Date(r.nextRunAt).getTime() <= now.getTime()) {
        const res = await this.fireRoutine(r.id);
        if (res.fired) firedIds.push(r.id);
      }
    }
    return firedIds;
  }

  start(pollIntervalMs = 5_000): void {
    if (this.timer) return;
    this.timer = setInterval(() => {
      void this.sweepDue();
    }, pollIntervalMs);
    this.timer.unref();
  }

  stop(): void {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = undefined;
    }
  }
}
