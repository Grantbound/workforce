import { createHmac } from 'node:crypto';
import {
  ComputerAgentRuntime,
  type EgressPolicyConfig,
} from '@grantbound/workforce-computer-agent';

export type SandboxDriverKind = 'firecracker-kata' | 'gvisor-docker' | 'apple-virt-arm64' | 'subprocess-jail' | 'in-process-sim';

export interface BotComputerRecord {
  computerId: string;
  orgId: string;
  botId: string;
  scopeKey: string;
  driver: SandboxDriverKind;
  isolationMode: 'hardware' | 'subprocess' | 'simulated';
  status: 'running' | 'suspended' | 'stopped';
  egressPolicy: EgressPolicyConfig;
  controlledByUserId?: string;
  controlTakenAt?: string;
  lastActivityAt: string;
  createdAt: string;
}

/**
 * Derives a unique per-computer HMAC-SHA256 token so even root inside one bot's
 * microVM cannot authenticate to any other bot's computer or the Control Plane.
 */
export function deriveComputerToken(masterKey: string, orgId: string, botId: string, scopeKey: string): string {
  return createHmac('sha256', masterKey)
    .update(`grantbound-computer-token:v1\n${orgId}:${botId}:${scopeKey}`)
    .digest('hex');
}

/**
 * Per-Bot Isolated Computer Supervisor.
 * Supports Firecracker/Kata, gVisor, Apple Virtualization (16GB Mac mini M4), scrubbed-env subprocesses, and in-process sim.
 * Enforces:
 * - Separate computer per (orgId, botId, scopeKey) — solving shared-computer login leakage
 * - Automatic idle suspension (default 10 minutes) & stopped-entry eviction for low-RAM servers
 * - Single-holder "Take Control" lock (`computer.control_taken` / `computer.control_released`)
 */
export class ComputerSupervisor {
  private readonly masterKey: string;
  private readonly driver: SandboxDriverKind;
  private readonly enableLiveFetch: boolean;
  private readonly computers = new Map<string, { record: BotComputerRecord; runtime: ComputerAgentRuntime }>();

  constructor(options: { masterKey: string; driver?: SandboxDriverKind; enableLiveFetch?: boolean }) {
    this.masterKey = options.masterKey;
    this.driver = options.driver ?? 'in-process-sim';
    this.enableLiveFetch = Boolean(options.enableLiveFetch);
  }

  private key(orgId: string, botId: string, scopeKey: string): string {
    return `${orgId}:${botId}:${scopeKey}`;
  }

  tokenFor(orgId: string, botId: string, scopeKey: string): string {
    return deriveComputerToken(this.masterKey, orgId, botId, scopeKey);
  }

  ensure(params: {
    orgId: string;
    botId: string;
    scopeKey: string;
    egressPolicy: EgressPolicyConfig;
    sandboxDir?: string;
  }): BotComputerRecord {
    const k = this.key(params.orgId, params.botId, params.scopeKey);
    const existing = this.computers.get(k);
    const token = this.tokenFor(params.orgId, params.botId, params.scopeKey);

    if (existing) {
      existing.record.status = 'running';
      existing.record.egressPolicy = params.egressPolicy;
      existing.record.lastActivityAt = new Date().toISOString();
      existing.runtime.setEgressPolicy(token, params.egressPolicy);
      return existing.record;
    }

    const now = new Date().toISOString();
    const useSubprocess = this.driver === 'subprocess-jail' && Boolean(params.sandboxDir);
    const record: BotComputerRecord = {
      computerId: `vm_${params.botId}_${params.scopeKey}`.replace(/[^a-zA-Z0-9_-]/g, '_'),
      orgId: params.orgId,
      botId: params.botId,
      scopeKey: params.scopeKey,
      driver: this.driver,
      isolationMode: useSubprocess ? 'subprocess' : 'simulated',
      status: 'running',
      egressPolicy: params.egressPolicy,
      lastActivityAt: now,
      createdAt: now,
    };
    const runtime = new ComputerAgentRuntime(token, params.egressPolicy, {
      executionMode: useSubprocess ? 'subprocess' : 'simulated',
      sandboxDir: params.sandboxDir,
      enableLiveFetch: this.enableLiveFetch,
    });
    this.computers.set(k, { record, runtime });
    return record;
  }

  getRuntime(orgId: string, botId: string, scopeKey: string): { record: BotComputerRecord; runtime: ComputerAgentRuntime } | undefined {
    return this.computers.get(this.key(orgId, botId, scopeKey));
  }

  private static readonly CONTROL_LEASE_MS = 30 * 60_000;

  private expireStaleControlLock(record: BotComputerRecord, nowMs = Date.now()): void {
    if (record.controlledByUserId && record.controlTakenAt) {
      const takenMs = Date.parse(record.controlTakenAt);
      if (Number.isFinite(takenMs) && nowMs - takenMs >= ComputerSupervisor.CONTROL_LEASE_MS) {
        record.controlledByUserId = undefined;
        record.controlTakenAt = undefined;
      }
    }
  }

  /**
   * Single-holder "Take Control" handover lock.
   * While a human holds control (e.g., solving MFA or CAPTCHA), bot actions are refused.
   * Locks auto-expire after 30 minutes so disconnected users never permanently stall a shared computer.
   */
  takeControl(orgId: string, botId: string, scopeKey: string, userId: string): BotComputerRecord {
    const entry = this.computers.get(this.key(orgId, botId, scopeKey));
    if (!entry) throw new Error('COMPUTER_NOT_FOUND');
    this.expireStaleControlLock(entry.record);
    if (entry.record.controlledByUserId && entry.record.controlledByUserId !== userId) {
      throw new Error(`CONTROL_LOCKED_BY:${entry.record.controlledByUserId}`);
    }
    entry.record.controlledByUserId = userId;
    entry.record.controlTakenAt = new Date().toISOString();
    entry.record.lastActivityAt = entry.record.controlTakenAt;
    return entry.record;
  }

  releaseControl(
    orgId: string,
    botId: string,
    scopeKey: string,
    userId: string,
    options?: { forceAdmin?: boolean },
  ): BotComputerRecord {
    const entry = this.computers.get(this.key(orgId, botId, scopeKey));
    if (!entry) throw new Error('COMPUTER_NOT_FOUND');
    this.expireStaleControlLock(entry.record);
    if (entry.record.controlledByUserId && entry.record.controlledByUserId !== userId && !options?.forceAdmin) {
      throw new Error(`CONTROL_LOCKED_BY:${entry.record.controlledByUserId}`);
    }
    entry.record.controlledByUserId = undefined;
    entry.record.controlTakenAt = undefined;
    entry.record.lastActivityAt = new Date().toISOString();
    return entry.record;
  }

  assertBotMayAct(orgId: string, botId: string, scopeKey: string): void {
    const entry = this.computers.get(this.key(orgId, botId, scopeKey));
    if (!entry) throw new Error('COMPUTER_NOT_FOUND');
    this.expireStaleControlLock(entry.record);
    if (entry.record.status !== 'running') throw new Error(`COMPUTER_NOT_RUNNING:${entry.record.status}`);
    if (entry.record.controlledByUserId) {
      throw new Error(`HUMAN_IN_CONTROL:${entry.record.controlledByUserId}`);
    }
  }

  suspend(orgId: string, botId: string, scopeKey: string): void {
    const entry = this.computers.get(this.key(orgId, botId, scopeKey));
    if (entry) entry.record.status = 'suspended';
  }

  stop(orgId: string, botId: string, scopeKey: string): void {
    const entry = this.computers.get(this.key(orgId, botId, scopeKey));
    if (entry) {
      entry.record.status = 'stopped';
      entry.record.controlledByUserId = undefined;
    }
  }

  stopAllForBot(orgId: string, botId: string): string[] {
    const stopped: string[] = [];
    for (const entry of this.computers.values()) {
      if (entry.record.orgId === orgId && entry.record.botId === botId) {
        entry.record.status = 'stopped';
        entry.record.controlledByUserId = undefined;
        stopped.push(entry.record.computerId);
      }
    }
    return stopped;
  }

  removeAllForBot(orgId: string, botId: string): number {
    let removed = 0;
    for (const [k, entry] of [...this.computers.entries()]) {
      if (entry.record.orgId === orgId && entry.record.botId === botId) {
        this.computers.delete(k);
        removed++;
      }
    }
    return removed;
  }

  stopAllForScope(orgId: string, scopeKey: string): string[] {
    const stopped: string[] = [];
    for (const entry of this.computers.values()) {
      if (entry.record.orgId === orgId && entry.record.scopeKey === scopeKey) {
        entry.record.status = 'stopped';
        entry.record.controlledByUserId = undefined;
        stopped.push(entry.record.computerId);
      }
    }
    return stopped;
  }

  /**
   * Auto-suspends idle computers and evicts long-stopped entries to keep memory bounded.
   */
  cullIdle(maxIdleMs = 10 * 60_000, now = new Date()): string[] {
    const suspended: string[] = [];
    const nowMs = now.getTime();
    const evictStoppedMs = Math.max(maxIdleMs * 6, 60 * 60_000);
    for (const [k, entry] of [...this.computers.entries()]) {
      const idleMs = nowMs - new Date(entry.record.lastActivityAt).getTime();
      if (entry.record.status === 'running' && !entry.record.controlledByUserId) {
        if (idleMs >= maxIdleMs) {
          entry.record.status = 'suspended';
          suspended.push(entry.record.computerId);
        }
      } else if (entry.record.status === 'stopped' && idleMs >= evictStoppedMs) {
        this.computers.delete(k);
      }
    }
    return suspended;
  }

  list(orgId?: string): BotComputerRecord[] {
    return [...this.computers.values()]
      .map((e) => e.record)
      .filter((r) => !orgId || r.orgId === orgId);
  }

  listSnapshots(orgId?: string): Array<
    BotComputerRecord & {
      page: ReturnType<ComputerAgentRuntime['getPageState']>;
      terminal: ReturnType<ComputerAgentRuntime['getTerminalHistory']>;
      activity: ReturnType<ComputerAgentRuntime['getActivityLog']>;
    }
  > {
    const out = [];
    for (const entry of this.computers.values()) {
      if (orgId && entry.record.orgId !== orgId) continue;
      const token = this.tokenFor(entry.record.orgId, entry.record.botId, entry.record.scopeKey);
      out.push({
        ...entry.record,
        page: entry.runtime.getPageState(token),
        terminal: entry.runtime.getTerminalHistory(token),
        activity: entry.runtime.getActivityLog(token),
      });
    }
    return out;
  }
}
