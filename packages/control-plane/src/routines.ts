import { createHmac, randomUUID, timingSafeEqual } from 'node:crypto';
import type { WorkforceEngine } from './runtime.js';

export type RoutineTriggerKind = 'interval' | 'cron' | 'webhook';

export interface RoutineDefinition {
  id: string;
  orgId: string;
  name: string;
  botId: string;
  channelId: string;
  ownerUserId: string;
  triggerKind: RoutineTriggerKind;
  intervalMs?: number;
  cronExpression?: string;
  timezone?: string;
  webhookSecret?: string;
  prompt: string;
  enabled: boolean;
  maxDailyUsd: number;
  lastRunAt?: string;
  nextRunAt?: string;
  lastStatus?: 'ok' | 'error' | 'blocked';
  lastError?: string;
  runCount?: number;
  createdAt: string;
}

interface ParsedCron {
  minutes: Set<number>;
  hours: Set<number>;
  daysOfMonth: Set<number>;
  months: Set<number>;
  daysOfWeek: Set<number>;
  domWildcard: boolean;
  dowWildcard: boolean;
}

function parseCronField(raw: string, min: number, max: number): { values: Set<number>; wildcard: boolean } {
  const trimmed = raw.trim();
  const values = new Set<number>();
  if (trimmed === '*') {
    for (let i = min; i <= max; i++) values.add(i);
    return { values, wildcard: true };
  }
  for (const part of trimmed.split(',')) {
    const seg = part.trim();
    if (!seg) throw new Error(`INVALID_CRON_EXPRESSION: empty segment in "${raw}"`);
    const [rangePart, stepPart] = seg.split('/');
    const step = stepPart !== undefined ? Number(stepPart) : 1;
    if (!Number.isInteger(step) || step <= 0) {
      throw new Error(`INVALID_CRON_EXPRESSION: invalid step "${stepPart}"`);
    }
    let start = min;
    let end = max;
    if (rangePart === '*') {
      start = min;
      end = max;
    } else if (rangePart && rangePart.includes('-')) {
      const [a, b] = rangePart.split('-').map(Number);
      if (a === undefined || b === undefined || !Number.isInteger(a) || !Number.isInteger(b) || a < min || b > max || a > b) {
        throw new Error(`INVALID_CRON_EXPRESSION: invalid range "${rangePart}"`);
      }
      start = a;
      end = b;
    } else {
      const single = Number(rangePart);
      if (!Number.isInteger(single) || single < min || single > max) {
        throw new Error(`INVALID_CRON_EXPRESSION: value "${rangePart}" out of bounds [${min}, ${max}]`);
      }
      start = single;
      end = stepPart !== undefined ? max : single;
    }
    for (let v = start; v <= end; v += step) {
      values.add(v);
    }
  }
  if (values.size === 0) throw new Error(`INVALID_CRON_EXPRESSION: no values for "${raw}"`);
  return { values, wildcard: false };
}

export function parseCronExpression(expr: string): ParsedCron {
  const normalized = expr.trim().replace(/\s+/g, ' ');
  const shortcuts: Record<string, string> = {
    '@hourly': '0 * * * *',
    '@daily': '0 0 * * *',
    '@midnight': '0 0 * * *',
    '@weekly': '0 0 * * 0',
    '@monthly': '0 0 1 * *',
  };
  const resolved = shortcuts[normalized.toLowerCase()] ?? normalized;
  const parts = resolved.split(' ');
  if (parts.length !== 5) {
    throw new Error(`INVALID_CRON_EXPRESSION: expected 5 fields (min hour dom mon dow), got "${expr}"`);
  }
  const min = parseCronField(parts[0]!, 0, 59);
  const hour = parseCronField(parts[1]!, 0, 23);
  const dom = parseCronField(parts[2]!, 1, 31);
  const mon = parseCronField(parts[3]!, 1, 12);
  const rawDow = parseCronField(parts[4]!, 0, 7);
  const dowValues = new Set<number>();
  for (const d of rawDow.values) dowValues.add(d === 7 ? 0 : d);

  return {
    minutes: min.values,
    hours: hour.values,
    daysOfMonth: dom.values,
    months: mon.values,
    daysOfWeek: dowValues,
    domWildcard: dom.wildcard,
    dowWildcard: rawDow.wildcard,
  };
}

function getZonedDateParts(date: Date, timezone?: string): {
  minute: number;
  hour: number;
  day: number;
  month: number;
  dow: number;
} {
  if (!timezone || timezone.toUpperCase() === 'UTC') {
    return {
      minute: date.getUTCMinutes(),
      hour: date.getUTCHours(),
      day: date.getUTCDate(),
      month: date.getUTCMonth() + 1,
      dow: date.getUTCDay(),
    };
  }
  const dtf = new Intl.DateTimeFormat('en-US', {
    timeZone: timezone,
    hour12: false,
    weekday: 'short',
    month: 'numeric',
    day: 'numeric',
    hour: 'numeric',
    minute: 'numeric',
  });
  const parts = dtf.formatToParts(date);
  const getNum = (t: string) => Number(parts.find((p) => p.type === t)?.value ?? 0);
  const wk = (parts.find((p) => p.type === 'weekday')?.value ?? 'Sun').slice(0, 3);
  const dowMap: Record<string, number> = { Sun: 0, Mon: 1, Tue: 2, Wed: 3, Thu: 4, Fri: 5, Sat: 6 };
  const rawHour = getNum('hour');
  return {
    minute: getNum('minute'),
    hour: rawHour === 24 ? 0 : rawHour,
    day: getNum('day'),
    month: getNum('month'),
    dow: dowMap[wk] ?? 0,
  };
}

/**
 * Computes the next firing Date strictly after `afterDate` for a 5-field cron expression
 * with optional IANA timezone support (zero external dependencies).
 */
export function computeNextCronRun(expr: string, afterDate = new Date(), timezone?: string): Date {
  const cron = parseCronExpression(expr);
  if (timezone) {
    // Validate timezone early
    new Intl.DateTimeFormat('en-US', { timeZone: timezone });
  }
  const cursor = new Date(afterDate.getTime());
  cursor.setUTCSeconds(0, 0);
  cursor.setUTCMinutes(cursor.getUTCMinutes() + 1);

  // Search up to 366 days ahead (527,040 minutes max, advancing by days/hours when non-matching)
  const limitMs = cursor.getTime() + 366 * 24 * 60 * 60_000;
  while (cursor.getTime() <= limitMs) {
    const p = getZonedDateParts(cursor, timezone);
    if (!cron.months.has(p.month)) {
      cursor.setUTCMinutes(cursor.getUTCMinutes() + 60 * 24);
      continue;
    }
    const domMatch = cron.daysOfMonth.has(p.day);
    const dowMatch = cron.daysOfWeek.has(p.dow);
    const dayMatches =
      cron.domWildcard && cron.dowWildcard
        ? true
        : cron.domWildcard
          ? dowMatch
          : cron.dowWildcard
            ? domMatch
            : domMatch || dowMatch;
    if (!dayMatches) {
      cursor.setUTCMinutes(cursor.getUTCMinutes() + 60);
      continue;
    }
    if (!cron.hours.has(p.hour)) {
      cursor.setUTCMinutes(cursor.getUTCMinutes() + 60 - p.minute);
      continue;
    }
    if (!cron.minutes.has(p.minute)) {
      cursor.setUTCMinutes(cursor.getUTCMinutes() + 1);
      continue;
    }
    return cursor;
  }
  throw new Error(`CRON_NO_NEXT_RUN: Could not find next run within 366 days for "${expr}"`);
}

/**
 * Proactive Routines, Cron & Webhook Scheduler.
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

  private computeNextRun(
    triggerKind: RoutineTriggerKind,
    now: Date,
    intervalMs?: number,
    cronExpression?: string,
    timezone?: string,
  ): string | undefined {
    if (triggerKind === 'cron' && cronExpression) {
      return computeNextCronRun(cronExpression, now, timezone).toISOString();
    }
    if (triggerKind === 'interval' && intervalMs && intervalMs > 0) {
      return new Date(now.getTime() + intervalMs).toISOString();
    }
    return undefined;
  }

  registerRoutine(input: {
    id?: string;
    name: string;
    botId: string;
    channelId: string;
    ownerUserId: string;
    triggerKind: RoutineTriggerKind;
    intervalMs?: number;
    cronExpression?: string;
    timezone?: string;
    webhookSecret?: string;
    prompt: string;
    maxDailyUsd?: number;
  }): RoutineDefinition {
    const now = new Date();
    if (input.triggerKind === 'cron') {
      if (!input.cronExpression?.trim()) {
        throw new Error('CRON_EXPRESSION_REQUIRED: cronExpression is required for cron routines.');
      }
      parseCronExpression(input.cronExpression);
    }
    const webhookSecret =
      input.triggerKind === 'webhook'
        ? input.webhookSecret?.trim() || `whsec_${randomUUID().replace(/-/g, '')}`
        : input.webhookSecret;

    const routine: RoutineDefinition = {
      id: input.id ?? `rt_${randomUUID()}`,
      orgId: this.engine.orgId,
      name: input.name,
      botId: input.botId,
      channelId: input.channelId,
      ownerUserId: input.ownerUserId,
      triggerKind: input.triggerKind,
      intervalMs: input.triggerKind === 'interval' ? input.intervalMs : undefined,
      cronExpression: input.triggerKind === 'cron' ? input.cronExpression?.trim() : undefined,
      timezone: input.timezone?.trim() || undefined,
      webhookSecret,
      prompt: input.prompt,
      enabled: true,
      maxDailyUsd: Number.isFinite(input.maxDailyUsd) && (input.maxDailyUsd ?? 0) > 0 ? input.maxDailyUsd! : 2.0,
      nextRunAt: this.computeNextRun(input.triggerKind, now, input.intervalMs, input.cronExpression, input.timezone),
      runCount: 0,
      createdAt: now.toISOString(),
    };
    this.routines.set(routine.id, routine);
    this.engine.store.saveRoutine(routine);
    return routine;
  }

  updateRoutine(
    routineId: string,
    patch: {
      name?: string;
      botId?: string;
      channelId?: string;
      triggerKind?: RoutineTriggerKind;
      intervalMs?: number;
      cronExpression?: string;
      timezone?: string;
      prompt?: string;
      maxDailyUsd?: number;
      enabled?: boolean;
    },
  ): RoutineDefinition {
    const existing = this.routines.get(routineId);
    if (!existing) throw new Error(`ROUTINE_NOT_FOUND: ${routineId}`);
    const nextTrigger = patch.triggerKind ?? existing.triggerKind;
    const nextCron = patch.cronExpression !== undefined ? patch.cronExpression.trim() : existing.cronExpression;
    const nextTz = patch.timezone !== undefined ? patch.timezone.trim() || undefined : existing.timezone;
    const nextInterval = patch.intervalMs !== undefined ? patch.intervalMs : existing.intervalMs;

    if (nextTrigger === 'cron') {
      if (!nextCron) throw new Error('CRON_EXPRESSION_REQUIRED: cronExpression is required for cron routines.');
      parseCronExpression(nextCron);
    }

    const now = new Date();
    const updated: RoutineDefinition = {
      ...existing,
      name: patch.name?.trim() || existing.name,
      botId: patch.botId ?? existing.botId,
      channelId: patch.channelId ?? existing.channelId,
      triggerKind: nextTrigger,
      intervalMs: nextTrigger === 'interval' ? nextInterval : undefined,
      cronExpression: nextTrigger === 'cron' ? nextCron : undefined,
      timezone: nextTz,
      prompt: patch.prompt !== undefined ? patch.prompt : existing.prompt,
      maxDailyUsd:
        patch.maxDailyUsd !== undefined && Number.isFinite(patch.maxDailyUsd) && patch.maxDailyUsd > 0
          ? patch.maxDailyUsd
          : existing.maxDailyUsd,
      enabled: patch.enabled !== undefined ? patch.enabled : existing.enabled,
      nextRunAt: this.computeNextRun(nextTrigger, now, nextInterval, nextCron, nextTz),
    };
    this.routines.set(updated.id, updated);
    this.engine.store.saveRoutine(updated);
    return updated;
  }

  deleteRoutine(routineId: string): boolean {
    const existed = this.routines.delete(routineId);
    if (existed) {
      this.engine.store.deleteRoutine(this.engine.orgId, routineId);
    }
    return existed;
  }

  verifyWebhookAuth(routineId: string, params: { secretHeader?: string; signatureHeader?: string; rawBody: string }): boolean {
    const r = this.routines.get(routineId);
    if (!r || !r.webhookSecret) return false;
    if (params.secretHeader) {
      const a = Buffer.from(r.webhookSecret, 'utf8');
      const b = Buffer.from(params.secretHeader, 'utf8');
      if (a.length === b.length && timingSafeEqual(a, b)) return true;
    }
    if (params.signatureHeader) {
      const expected = `sha256=${createHmac('sha256', r.webhookSecret).update(params.rawBody, 'utf8').digest('hex')}`;
      const a = Buffer.from(expected, 'utf8');
      const b = Buffer.from(params.signatureHeader, 'utf8');
      if (a.length === b.length && timingSafeEqual(a, b)) return true;
    }
    return false;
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
    if (enabled && (r.triggerKind === 'interval' || r.triggerKind === 'cron')) {
      r.nextRunAt = this.computeNextRun(r.triggerKind, new Date(), r.intervalMs, r.cronExpression, r.timezone);
    }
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
      r.lastStatus = 'blocked';
      r.lastError = 'BOT_FROZEN_BY_KILL_SWITCH';
      this.engine.store.saveRoutine(r);
      return { fired: false, reason: 'BOT_FROZEN_BY_KILL_SWITCH' };
    }

    // Invariant 2: Any webhook-triggered routine carries untrusted external input and MUST arm Priority-50 BEFORE execution.
    if (r.triggerKind === 'webhook' || webhookPayload !== undefined) {
      this.engine.armChannelGuardrail(r.channelId, `webhook://${r.id}`);
    }

    // Advance nextRunAt anchored on start time (zero schedule drift) and mark inFlight BEFORE awaiting sendMessage
    this.inFlight.add(r.id);
    const startNow = new Date();
    if (r.triggerKind === 'interval' || r.triggerKind === 'cron') {
      r.nextRunAt = this.computeNextRun(r.triggerKind, startNow, r.intervalMs, r.cronExpression, r.timezone);
    }
    this.engine.store.saveRoutine(r);

    const span = this.engine.tracer.startSpan('routine.fire', {
      orgId: r.orgId,
      routineId: r.id,
      botId: r.botId,
      triggerKind: r.triggerKind,
    });
    try {
      const content = webhookPayload ? `${r.prompt}\n\nWebhook payload:\n${webhookPayload}` : r.prompt;
      await this.engine.sendMessage({
        channelId: r.channelId,
        actorUserId: r.ownerUserId,
        content,
        targetBotId: r.botId,
        initiatorKind: r.triggerKind === 'webhook' ? 'webhook' : 'routine',
        credentialKind: 'system',
        budgetPolicy: { maxDailyUsd: r.maxDailyUsd },
      });

      r.lastRunAt = new Date().toISOString();
      r.lastStatus = 'ok';
      r.lastError = undefined;
      r.runCount = (r.runCount ?? 0) + 1;
      this.engine.store.saveRoutine(r);
      span.end('OK', { runCount: r.runCount });
      return { fired: true };
    } catch (err) {
      r.lastRunAt = new Date().toISOString();
      r.lastStatus = 'error';
      r.lastError = err instanceof Error ? err.message : String(err);
      this.engine.store.saveRoutine(r);
      span.end('ERROR', { error: r.lastError });
      throw err;
    } finally {
      this.inFlight.delete(r.id);
    }
  }

  async sweepDue(now = new Date()): Promise<string[]> {
    const dueRoutines: RoutineDefinition[] = [];
    for (const r of this.routines.values()) {
      if (!r.enabled || (r.triggerKind !== 'interval' && r.triggerKind !== 'cron') || !r.nextRunAt) continue;
      if (this.inFlight.has(r.id)) continue;
      if (new Date(r.nextRunAt).getTime() <= now.getTime()) {
        dueRoutines.push(r);
      }
    }
    if (dueRoutines.length === 0) return [];

    // Multi-replica safe scheduling: when PostgreSQL is active, enqueue idempotent ticks into
    // `ws_work_items` and claim atomically via `FOR UPDATE SKIP LOCKED` so >1 replica never double-fires.
    const pgStore = this.engine.pgStore;
    if (pgStore) {
      const workerId = `worker:${process.pid}:${this.engine.orgId}`;
      for (const r of dueRoutines) {
        const tickId = `routine:${r.orgId}:${r.id}:${r.nextRunAt}`;
        await pgStore.enqueueRoutineWorkItem({
          id: tickId,
          orgId: r.orgId,
          kind: 'routine_tick',
          payload: { routineId: r.id, nextRunAt: r.nextRunAt },
        });
      }
      const firedIds: string[] = [];
      for (let i = 0; i < dueRoutines.length; i += 1) {
        const claimed = await pgStore.claimNextRoutineWorkItem(workerId);
        if (!claimed) break;
        const routineId = String((claimed.payload as Record<string, unknown> | undefined)?.routineId ?? '');
        if (!routineId) {
          await pgStore.completeRoutineWorkItem(claimed.id, 'failed').catch(() => {});
          continue;
        }
        try {
          const res = await this.fireRoutine(routineId);
          await pgStore.completeRoutineWorkItem(claimed.id, res.fired ? 'done' : 'failed').catch(() => {});
          if (res.fired) firedIds.push(routineId);
        } catch {
          await pgStore.completeRoutineWorkItem(claimed.id, 'failed').catch(() => {});
        }
      }
      return firedIds;
    }

    const results = await Promise.allSettled(
      dueRoutines.map((r) => this.fireRoutine(r.id).then((res) => (res.fired ? r.id : null))),
    );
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
