import { createHmac, randomUUID, timingSafeEqual } from 'node:crypto';
import type { WorkforceEngine } from './runtime.js';
import { assertSafeRegexPattern } from './sandbox.js';
import type { RoutineMode, RoutineOnlyIfRule, RoutineThreadRouting } from './types.js';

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
  mode?: RoutineMode;
  untilCriteria?: string;
  goalCompletedAt?: string;
  onlyIf?: RoutineOnlyIfRule;
  threadRouting?: RoutineThreadRouting;
  lastRunAt?: string;
  nextRunAt?: string;
  lastStatus?: 'ok' | 'error' | 'blocked' | 'skipped';
  lastError?: string;
  runCount?: number;
  createdAt: string;
}

const FORBIDDEN_FIELD_SEGMENTS = new Set(['__proto__', 'constructor', 'prototype']);

function extractFieldValue(payload: unknown, field: string): unknown {
  if (!field || field === '*') {
    return typeof payload === 'string' ? payload : JSON.stringify(payload ?? '');
  }
  let obj: unknown = payload;
  if (typeof payload === 'string') {
    try {
      obj = JSON.parse(payload);
    } catch {
      return payload;
    }
  }
  if (!obj || typeof obj !== 'object') return undefined;
  const parts = field.split('.').filter(Boolean);
  let cur: unknown = obj;
  for (const part of parts) {
    if (FORBIDDEN_FIELD_SEGMENTS.has(part)) return undefined;
    if (cur && typeof cur === 'object' && Object.prototype.hasOwnProperty.call(cur, part)) {
      cur = (cur as Record<string, unknown>)[part];
    } else {
      return undefined;
    }
  }
  return cur;
}

/**
 * Deterministic `Only if` pre-execution gate with fail-closed timeout enforcement.
 * If the rule does not match, or an async evaluator times out / throws, returns `{ matched: false }`.
 */
export async function evaluateRoutineOnlyIf(
  rule: RoutineOnlyIfRule,
  payload: unknown,
  opts?: { asyncEvaluator?: () => Promise<boolean> },
): Promise<{ matched: boolean; reason: string }> {
  const timeoutMs = Math.max(50, Math.min(5_000, rule.failClosedTimeoutMs ?? 5_000));

  if (opts?.asyncEvaluator) {
    try {
      const matched = await new Promise<boolean>((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error('ONLY_IF_TIMEOUT_FAIL_CLOSED')), timeoutMs);
        opts
          .asyncEvaluator!()
          .then((res) => {
            clearTimeout(timer);
            resolve(Boolean(res));
          })
          .catch((err) => {
            clearTimeout(timer);
            reject(err);
          });
      });
      return { matched, reason: matched ? 'ONLY_IF_MATCHED' : 'ONLY_IF_FALSE' };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return {
        matched: false,
        reason: msg.includes('TIMEOUT') ? 'ONLY_IF_TIMEOUT_FAIL_CLOSED' : `ONLY_IF_ERROR_FAIL_CLOSED: ${msg}`,
      };
    }
  }

  const rawVal = extractFieldValue(payload, rule.field);
  if (rawVal === undefined || rawVal === null) {
    return { matched: false, reason: `ONLY_IF_FIELD_MISSING: ${rule.field}` };
  }
  const strVal = typeof rawVal === 'string' ? rawVal : String(rawVal);
  const target = String(rule.value ?? '');

  if (rule.operator === 'equals') {
    const matched = strVal.toLowerCase() === target.toLowerCase();
    return { matched, reason: matched ? 'ONLY_IF_MATCHED' : 'ONLY_IF_NOT_EQUAL' };
  }
  if (rule.operator === 'contains') {
    const matched = strVal.toLowerCase().includes(target.toLowerCase());
    return { matched, reason: matched ? 'ONLY_IF_MATCHED' : 'ONLY_IF_NOT_CONTAINS' };
  }
  if (rule.operator === 'not_contains') {
    const matched = !strVal.toLowerCase().includes(target.toLowerCase());
    return { matched, reason: matched ? 'ONLY_IF_MATCHED' : 'ONLY_IF_CONTAINED_EXCLUDED' };
  }
  if (rule.operator === 'gt' || rule.operator === 'lt') {
    const a = Number(rawVal);
    const b = Number(target);
    if (!Number.isFinite(a) || !Number.isFinite(b)) {
      return { matched: false, reason: 'ONLY_IF_NON_NUMERIC_FAIL_CLOSED' };
    }
    const matched = rule.operator === 'gt' ? a > b : a < b;
    return { matched, reason: matched ? 'ONLY_IF_MATCHED' : 'ONLY_IF_NUMERIC_FALSE' };
  }
  if (rule.operator === 'regex') {
    if (target.length > 160) {
      return { matched: false, reason: 'ONLY_IF_REGEX_TOO_LONG_FAIL_CLOSED' };
    }
    // H-16: Share hardened ReDoS detector with workspace_grep
    try {
      assertSafeRegexPattern(target);
    } catch {
      return { matched: false, reason: 'ONLY_IF_UNSAFE_REGEX_FAIL_CLOSED' };
    }
    try {
      const re = new RegExp(target, 'i');
      const matched = re.test(strVal.slice(0, 4096));
      return { matched, reason: matched ? 'ONLY_IF_MATCHED' : 'ONLY_IF_REGEX_FALSE' };
    } catch {
      return { matched: false, reason: 'ONLY_IF_INVALID_REGEX_FAIL_CLOSED' };
    }
  }
  return { matched: false, reason: 'ONLY_IF_UNKNOWN_OPERATOR_FAIL_CLOSED' };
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

const zonedDtfCache = new Map<string, Intl.DateTimeFormat>();

function getZonedDateFormatter(timezone: string): Intl.DateTimeFormat {
  let dtf = zonedDtfCache.get(timezone);
  if (!dtf) {
    dtf = new Intl.DateTimeFormat('en-US', {
      timeZone: timezone,
      hour12: false,
      weekday: 'short',
      month: 'numeric',
      day: 'numeric',
      hour: 'numeric',
      minute: 'numeric',
    });
    if (zonedDtfCache.size >= 128) {
      const oldest = zonedDtfCache.keys().next().value;
      if (oldest !== undefined) zonedDtfCache.delete(oldest);
    }
    zonedDtfCache.set(timezone, dtf);
  }
  return dtf;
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
  const dtf = getZonedDateFormatter(timezone);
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
  if (timezone && timezone.toUpperCase() !== 'UTC') {
    // Validate timezone early (cached)
    getZonedDateFormatter(timezone);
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
    mode?: RoutineMode;
    untilCriteria?: string;
    onlyIf?: RoutineOnlyIfRule;
    threadRouting?: RoutineThreadRouting;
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
      mode: input.mode ?? 'act',
      untilCriteria: input.untilCriteria?.trim() || undefined,
      onlyIf: input.onlyIf,
      threadRouting: input.threadRouting ?? 'same_thread',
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
      mode?: RoutineMode;
      untilCriteria?: string | null;
      onlyIf?: RoutineOnlyIfRule | null;
      threadRouting?: RoutineThreadRouting;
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
      mode: patch.mode ?? existing.mode ?? 'act',
      untilCriteria:
        patch.untilCriteria === null
          ? undefined
          : patch.untilCriteria !== undefined
            ? patch.untilCriteria.trim() || undefined
            : existing.untilCriteria,
      onlyIf: patch.onlyIf === null ? undefined : patch.onlyIf !== undefined ? patch.onlyIf : existing.onlyIf,
      threadRouting: patch.threadRouting ?? existing.threadRouting ?? 'same_thread',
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

  async fireRoutine(
    routineId: string,
    webhookPayload?: string,
    opts?: { asyncOnlyIfEvaluator?: () => Promise<boolean> },
  ): Promise<{ fired: boolean; reason?: string; skipped?: boolean; goalCompleted?: boolean }> {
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

    // Wave 7: Conditional `Only if` pre-execution gate (fail-closed, zero LLM spend on skip)
    if (r.onlyIf) {
      const check = await evaluateRoutineOnlyIf(r.onlyIf, webhookPayload ?? r.prompt, {
        asyncEvaluator: opts?.asyncOnlyIfEvaluator,
      });
      if (!check.matched) {
        r.lastRunAt = new Date().toISOString();
        r.lastStatus = 'skipped';
        r.lastError = check.reason;
        if (r.triggerKind === 'interval' || r.triggerKind === 'cron') {
          r.nextRunAt = this.computeNextRun(r.triggerKind, new Date(), r.intervalMs, r.cronExpression, r.timezone);
        }
        this.engine.store.saveRoutine(r);
        this.engine.store.appendAuditEvent({
          orgId: r.orgId,
          channelId: r.channelId,
          botId: r.botId,
          actorId: r.ownerUserId,
          initiatorKind: r.triggerKind === 'webhook' ? 'webhook' : 'routine',
          credentialKind: 'system',
          guardrailTriggered: false,
          capability: 'routine.only_if_gate',
          decision: 'denied',
          summary: `Skipped routine "${r.name}" (${check.reason})`,
        });
        return { fired: false, skipped: true, reason: check.reason };
      }
    }

    // Determine target channel based on Wave 7 threadRouting
    let targetChannelId = r.channelId;
    if (r.threadRouting === 'new_per_run') {
      const createdCh = this.engine.createChannel({
        name: `${r.name} · ${new Date().toISOString().slice(0, 16).replace('T', ' ')}`,
        kind: 'direct',
        createdByUserId: r.ownerUserId,
        memberUserIds: [r.ownerUserId],
        botIds: [r.botId],
      });
      targetChannelId = createdCh.id;
    }

    // Invariant 2: Any webhook-triggered routine carries untrusted external input and MUST arm Priority-50 BEFORE execution.
    if (r.triggerKind === 'webhook' || webhookPayload !== undefined) {
      this.engine.armChannelGuardrail(targetChannelId, `webhook://${r.id}`);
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
      const modeDirective =
        r.mode === 'notify_only'
          ? '[NOTIFY_ONLY MODE: Read and summarize only. Do NOT modify files, send emails, or invoke mutating actions.]\n\n'
          : '';
      const goalDirective = r.untilCriteria
        ? `\n\n[Goal completion criterion: "${r.untilCriteria}". If satisfied, include [GOAL_MET] in your response.]`
        : '';
      const baseContent = webhookPayload ? `${r.prompt}\n\nWebhook payload:\n${webhookPayload}` : r.prompt;
      const content = `${modeDirective}${baseContent}${goalDirective}`;
      const res = await this.engine.sendMessage({
        channelId: targetChannelId,
        actorUserId: r.ownerUserId,
        content,
        targetBotId: r.botId,
        initiatorKind: r.triggerKind === 'webhook' ? 'webhook' : 'routine',
        credentialKind: 'system',
        budgetPolicy: { maxDailyUsd: r.maxDailyUsd },
        readOnlyMode: r.mode === 'notify_only',
      });

      r.lastRunAt = new Date().toISOString();
      r.lastStatus = 'ok';
      r.lastError = undefined;
      r.runCount = (r.runCount ?? 0) + 1;

      let goalCompleted = false;
      if (r.untilCriteria) {
        const replyText = res.botReplies.map((m) => m.content).join('\n');
        const isTainted =
          r.triggerKind === 'webhook' ||
          webhookPayload !== undefined ||
          Boolean(this.engine.store.getChannelGuardrail(targetChannelId, r.orgId)?.armed);
        if (replyText.includes('[GOAL_MET]') && !isTainted) {
          goalCompleted = true;
          r.goalCompletedAt = new Date().toISOString();
          r.enabled = false;
        }
      }

      this.engine.store.saveRoutine(r);
      span.end('OK', { runCount: r.runCount, goalCompleted });
      return { fired: true, goalCompleted };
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
