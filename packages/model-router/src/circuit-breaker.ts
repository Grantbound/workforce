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

const MAX_TRACKED_SCOPES = 5_000;
const MAX_TRACKED_CHANNELS = 5_000;

export class BudgetCircuitBreaker {
  private readonly dailyUsage = new Map<string, UsageRecord>();
  private readonly groupBotStreak = new Map<string, number>();

  private todayKey(now = new Date()): string {
    return now.toISOString().slice(0, 10);
  }

  private pruneStaleUsage(dateKey: string): void {
    if (this.dailyUsage.size <= MAX_TRACKED_SCOPES) return;
    for (const [k, rec] of this.dailyUsage.entries()) {
      if (rec.dateKey !== dateKey) this.dailyUsage.delete(k);
    }
    while (this.dailyUsage.size > MAX_TRACKED_SCOPES) {
      const oldest = this.dailyUsage.keys().next().value;
      if (oldest === undefined) break;
      this.dailyUsage.delete(oldest);
    }
  }

  getUsage(scopeKey: string, now = new Date()): UsageRecord {
    const dateKey = this.todayKey(now);
    const existing = this.dailyUsage.get(scopeKey);
    if (existing && existing.dateKey === dateKey) {
      return existing;
    }
    const fresh: UsageRecord = { dateKey, inputTokens: 0, outputTokens: 0, estimatedUsd: 0 };
    this.dailyUsage.set(scopeKey, fresh);
    this.pruneStaleUsage(dateKey);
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
    return rec;
  }

  checkBudget(
    scopeKey: string,
    toolCallsInRun: number,
    policy: Partial<BudgetPolicy> = {},
    now = new Date(),
  ): CircuitBreakerCheck {
    const merged: BudgetPolicy = { ...DEFAULT_BUDGET_POLICY, ...policy };
    const usage = this.getUsage(scopeKey, now);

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
      this.groupBotStreak.set(channelId, 0);
      return { allowed: true };
    }
    const next = (this.groupBotStreak.get(channelId) ?? 0) + 1;
    this.groupBotStreak.set(channelId, next);
    while (this.groupBotStreak.size > MAX_TRACKED_CHANNELS) {
      const oldest = this.groupBotStreak.keys().next().value;
      if (oldest === undefined) break;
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
  }
}
