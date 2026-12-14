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
  private readonly inFlight = new Set<string>();
  private timer?: ReturnType<typeof setInterval>;

  constructor(private readonly engine: WorkforceEngine) {}

  hydrateFromStore(): void {
    for (const r of this.engine.store.listRoutines(this.engine.orgId)) {
      this.routines.set(r.id, { ...r });
    }
  }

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
    this.engine.store.saveRoutine(routine);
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
    this.engine.store.saveRoutine(r);
  }

  pauseRoutinesForUser(userId: string): number {
    let paused = 0;
    for (const r of this.routines.values()) {
      if (r.ownerUserId === userId && r.enabled) {
        r.enabled = false;
        this.engine.store.saveRoutine(r);
        paused++;
      }
    }
    return paused;
  }

  deleteRoutinesForBot(botId: string): number {
    let removed = 0;
    for (const [id, r] of [...this.routines.entries()]) {
      if (r.botId === botId) {
        this.routines.delete(id);
        this.engine.store.deleteRoutine(this.engine.orgId, id);
        removed++;
      }
    }
    return removed;
  }

  deleteRoutinesForChannel(channelId: string): number {
    let removed = 0;
    for (const [id, r] of [...this.routines.entries()]) {
      if (r.channelId === channelId) {
        this.routines.delete(id);
        this.engine.store.deleteRoutine(this.engine.orgId, id);
        removed++;
      }
    }
    return removed;
  }

  async fireRoutine(routineId: string, webhookPayload?: string): Promise<{ fired: boolean; reason?: string }> {
    const r = this.routines.get(routineId);
    if (!r) throw new Error(`ROUTINE_NOT_FOUND: ${routineId}`);
    if (!r.enabled) return { fired: false, reason: 'ROUTINE_DISABLED' };
    if (this.inFlight.has(r.id)) return { fired: false, reason: 'ROUTINE_ALREADY_RUNNING' };
    if (this.engine.killSwitch.isFrozen(r.orgId, r.botId)) {
      return { fired: false, reason: 'BOT_FROZEN_BY_KILL_SWITCH' };
    }

    // Invariant 2: Any webhook-triggered routine carries untrusted external input and MUST arm Priority-50 BEFORE execution.
    if (r.triggerKind === 'webhook' || webhookPayload !== undefined) {
      this.engine.armChannelGuardrail(r.channelId, `webhook://${r.id}`);
    }

    // Advance nextRunAt and mark inFlight BEFORE awaiting sendMessage to prevent concurrent duplicate fires
    this.inFlight.add(r.id);
    const startNow = new Date();
    if (r.triggerKind === 'interval' && r.intervalMs) {
      r.nextRunAt = new Date(startNow.getTime() + r.intervalMs).toISOString();
    }
    this.engine.store.saveRoutine(r);

    try {
      const content = webhookPayload ? `${r.prompt}\n\nWebhook payload:\n${webhookPayload}` : r.prompt;
      await this.engine.sendMessage({
        channelId: r.channelId,
        actorUserId: r.ownerUserId,
        content,
        initiatorKind: r.triggerKind === 'webhook' ? 'webhook' : 'routine',
        credentialKind: 'system',
        budgetPolicy: { maxDailyUsd: r.maxDailyUsd },
      });

      const finishNow = new Date();
      r.lastRunAt = finishNow.toISOString();
      if (r.triggerKind === 'interval' && r.intervalMs) {
        r.nextRunAt = new Date(finishNow.getTime() + r.intervalMs).toISOString();
      }
      this.engine.store.saveRoutine(r);
      return { fired: true };
    } finally {
      this.inFlight.delete(r.id);
    }
  }

  async sweepDue(now = new Date()): Promise<string[]> {
    const dueIds: string[] = [];
    for (const r of this.routines.values()) {
      if (!r.enabled || r.triggerKind !== 'interval' || !r.nextRunAt) continue;
      if (this.inFlight.has(r.id)) continue;
      if (new Date(r.nextRunAt).getTime() <= now.getTime()) {
        dueIds.push(r.id);
      }
    }
    const results = await Promise.allSettled(dueIds.map((id) => this.fireRoutine(id).then((res) => (res.fired ? id : null))));
    return results
      .filter((r): r is PromiseFulfilledResult<string | null> => r.status === 'fulfilled' && r.value !== null)
      .map((r) => r.value!);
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
