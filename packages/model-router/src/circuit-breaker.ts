/**
 * Hard per-bot and per-routine token/USD spend circuit breakers + group-chat loop breaker.
 * Prevents runaway background routines and infinite multi-bot group chat loops.
 */

export interface BudgetPolicy {
  maxDailyUsd: number;
  maxDailyTokens: number;
  maxToolCallsPerRun: number;
  maxConsecutiveBotTurnsInGroup: number;
}

export const DEFAULT_BUDGET_POLICY: BudgetPolicy = {
  maxDailyUsd: 5.0,
  maxDailyTokens: 500_000,
  maxToolCallsPerRun: 30,
  maxConsecutiveBotTurnsInGroup: 4,
};

export interface UsageRecord {
  dateKey: string;
  inputTokens: number;
  outputTokens: number;
  estimatedUsd: number;
}

export interface CircuitBreakerCheck {
  allowed: boolean;
  reason?: string;
  code?: 'BUDGET_USD_EXCEEDED' | 'BUDGET_TOKENS_EXCEEDED' | 'TOOL_CALL_LIMIT_EXCEEDED' | 'GROUP_LOOP_DETECTED';
}

const DEFAULT_MAX_TRACKED_SCOPES = 5_000;
const DEFAULT_MAX_TRACKED_CHANNELS = 5_000;

export interface BudgetCircuitBreakerOptions {
  maxTrackedScopes?: number;
  maxTrackedChannels?: number;
}

export class BudgetCircuitBreaker {
  private readonly dailyUsage = new Map<string, UsageRecord>();
  private readonly groupBotStreak = new Map<string, number>();
  private readonly maxTrackedScopes: number;
  private readonly maxTrackedChannels: number;

  constructor(options: BudgetCircuitBreakerOptions = {}) {
    this.maxTrackedScopes = Math.max(1, options.maxTrackedScopes ?? DEFAULT_MAX_TRACKED_SCOPES);
    this.maxTrackedChannels = Math.max(1, options.maxTrackedChannels ?? DEFAULT_MAX_TRACKED_CHANNELS);
  }

  private todayKey(now = new Date()): string {
    return now.toISOString().slice(0, 10);
  }

  private touchUsage(scopeKey: string, rec: UsageRecord): void {
    this.dailyUsage.delete(scopeKey);
    this.dailyUsage.set(scopeKey, rec);
  }

  private isZeroSpend(rec: UsageRecord): boolean {
    return rec.estimatedUsd === 0 && rec.inputTokens === 0 && rec.outputTokens === 0;
  }

  private pruneStaleUsage(dateKey: string, protectKey?: string): void {
    if (this.dailyUsage.size <= this.maxTrackedScopes) return;

    // Pass 1: Evict stale days first (oldest dateKey first) so active today scopes are preserved.
    const staleDayEntries = [...this.dailyUsage.entries()]
      .filter(([k, rec]) => rec.dateKey !== dateKey && k !== protectKey)
      .sort(([, a], [, b]) => (a.dateKey < b.dateKey ? -1 : a.dateKey > b.dateKey ? 1 : 0));

    for (const [k, rec] of staleDayEntries) {
      if (rec.dateKey < dateKey || this.dailyUsage.size > this.maxTrackedScopes) {
        this.dailyUsage.delete(k);
      }
    }

    if (this.dailyUsage.size <= this.maxTrackedScopes) return;

    // Pass 2: Evict idle zero-spend scopes in LRU order before touching any scope with active daily spend.
    for (const [k, rec] of [...this.dailyUsage.entries()]) {
      if (this.dailyUsage.size <= this.maxTrackedScopes) return;
      if (k === protectKey) continue;
      if (this.isZeroSpend(rec)) {
        this.dailyUsage.delete(k);
      }
    }

    if (this.dailyUsage.size <= this.maxTrackedScopes) return;

    // Pass 3: Only if every remaining scope has active spend today, evict stalest (LRU) first.
    for (const k of [...this.dailyUsage.keys()]) {
      if (this.dailyUsage.size <= this.maxTrackedScopes) break;
      if (k === protectKey) continue;
      this.dailyUsage.delete(k);
    }
  }

  getUsage(scopeKey: string, now = new Date()): UsageRecord {
    const dateKey = this.todayKey(now);
    const existing = this.dailyUsage.get(scopeKey);
    if (existing && existing.dateKey === dateKey) {
      this.touchUsage(scopeKey, existing);
      return existing;
    }
    const fresh: UsageRecord = { dateKey, inputTokens: 0, outputTokens: 0, estimatedUsd: 0 };
    this.touchUsage(scopeKey, fresh);
    this.pruneStaleUsage(dateKey, scopeKey);
    return fresh;
  }

  recordUsage(
    scopeKey: string,
    inputTokens: number,
    outputTokens: number,
    estimatedUsd: number,
    now = new Date(),
  ): UsageRecord {
    const rec = this.getUsage(scopeKey, now);
    rec.inputTokens += Math.max(0, inputTokens);
    rec.outputTokens += Math.max(0, outputTokens);
    rec.estimatedUsd = Number((rec.estimatedUsd + Math.max(0, estimatedUsd)).toFixed(6));
    this.touchUsage(scopeKey, rec);
    this.pruneStaleUsage(rec.dateKey, scopeKey);
    return rec;
  }

  checkBudget(
    scopeKey: string,
    toolCallsInRun: number,
    policy: Partial<BudgetPolicy> = {},
    now = new Date(),
  ): CircuitBreakerCheck {
    const merged: BudgetPolicy = { ...DEFAULT_BUDGET_POLICY, ...policy };
    const dateKey = this.todayKey(now);
    const existing = this.dailyUsage.get(scopeKey);
    const usage: UsageRecord =
      existing && existing.dateKey === dateKey
        ? (this.touchUsage(scopeKey, existing), existing)
        : { dateKey, inputTokens: 0, outputTokens: 0, estimatedUsd: 0 };

    if (usage.estimatedUsd >= merged.maxDailyUsd) {
      return {
        allowed: false,
        code: 'BUDGET_USD_EXCEEDED',
        reason: `Daily spend cap reached ($${usage.estimatedUsd.toFixed(4)} / $${merged.maxDailyUsd.toFixed(2)})`,
      };
    }

    const totalTokens = usage.inputTokens + usage.outputTokens;
    if (totalTokens >= merged.maxDailyTokens) {
      return {
        allowed: false,
        code: 'BUDGET_TOKENS_EXCEEDED',
        reason: `Daily token cap reached (${totalTokens} / ${merged.maxDailyTokens})`,
      };
    }

    if (toolCallsInRun >= merged.maxToolCallsPerRun) {
      return {
        allowed: false,
        code: 'TOOL_CALL_LIMIT_EXCEEDED',
        reason: `Per-run tool call cap reached (${toolCallsInRun} / ${merged.maxToolCallsPerRun})`,
      };
    }

    return { allowed: true };
  }

  recordGroupTurn(channelId: string, authorType: 'human' | 'bot', policy: Partial<BudgetPolicy> = {}): CircuitBreakerCheck {
    const merged: BudgetPolicy = { ...DEFAULT_BUDGET_POLICY, ...policy };
    if (authorType === 'human') {
      this.groupBotStreak.delete(channelId);
      this.groupBotStreak.set(channelId, 0);
      return { allowed: true };
    }
    const next = (this.groupBotStreak.get(channelId) ?? 0) + 1;
    this.groupBotStreak.delete(channelId);
    this.groupBotStreak.set(channelId, next);
    while (this.groupBotStreak.size > this.maxTrackedChannels) {
      const oldest = this.groupBotStreak.keys().next().value;
      if (oldest === undefined || oldest === channelId) break;
      this.groupBotStreak.delete(oldest);
    }
    if (next > merged.maxConsecutiveBotTurnsInGroup) {
      return {
        allowed: false,
        code: 'GROUP_LOOP_DETECTED',
        reason: `Group-chat loop breaker tripped after ${merged.maxConsecutiveBotTurnsInGroup} consecutive bot turns without human input`,
      };
    }
    return { allowed: true };
  }

  snapshot(): Record<string, UsageRecord> {
    return Object.fromEntries(this.dailyUsage.entries());
  }

  importSnapshot(records: Record<string, UsageRecord>, now = new Date()): void {
    const today = this.todayKey(now);
    for (const [k, rec] of Object.entries(records)) {
      if (rec && rec.dateKey === today) {
        this.dailyUsage.set(k, {
          dateKey: rec.dateKey,
          inputTokens: Math.max(0, Number(rec.inputTokens) || 0),
          outputTokens: Math.max(0, Number(rec.outputTokens) || 0),
          estimatedUsd: Math.max(0, Number(rec.estimatedUsd) || 0),
        });
      }
    }
    this.pruneStaleUsage(today);
  }
}
