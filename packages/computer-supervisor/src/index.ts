import { spawnSync, type SpawnSyncOptionsWithStringEncoding, type SpawnSyncReturns } from 'node:child_process';
import { createHash, createHmac } from 'node:crypto';
import { existsSync } from 'node:fs';
import {
  ComputerAgentRuntime,
  detectAppleVirt,
  detectFirecrackerKata,
  detectGvisorDocker,
  detectOsJail,
  type ComputerExecutionMode,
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

export type ComputerRecord = BotComputerRecord;

export interface DriverPreflightResult {
  driver: SandboxDriverKind;
  available: boolean;
  isolationMode: 'hardware' | 'subprocess' | 'simulated';
  errorCode?: 'SANDBOX_DRIVER_UNAVAILABLE' | 'SIMULATED_SANDBOX_DISABLED';
  reason?: string;
}

export interface PreflightDriverOptions {
  allowSimulated?: boolean;
  allowUnsandboxedSubprocess?: boolean;
  strictMode?: boolean;
  platform?: NodeJS.Platform;
  arch?: string;
  env?: Record<string, string | undefined>;
  existsSyncImpl?: (path: string) => boolean;
  spawnSyncImpl?: (
    command: string,
    args: readonly string[],
    options: SpawnSyncOptionsWithStringEncoding,
  ) => SpawnSyncReturns<string>;
}

export interface ComputerSupervisorOptions {
  masterKey: string;
  driver?: SandboxDriverKind;
  enableLiveFetch?: boolean;
  enableLiveBrowser?: boolean;
  cdpEndpoint?: string;
  containerImage?: string;
  kataContainerId?: string;
  appleVirtVmName?: string;
  appleVirtHelperPath?: string;
  /** Explicitly allow or forbid `in-process-sim`. When false, throws `SIMULATED_SANDBOX_DISABLED`. */
  allowSimulated?: boolean;
  /** Allow `subprocess-jail` to run without OS-level `bwrap`/`sandbox-exec` confinement. Default: false. */
  allowUnsandboxedSubprocess?: boolean;
  /** When true, require explicit `allowSimulated`, `GRANTBOUND_ALLOW_SIMULATED=true`, or `NODE_ENV=test` for `in-process-sim`. */
  strictMode?: boolean;
  /** Optional policy hook authorizing `forceAdmin` release of another user's control lock. */
  authorizeForceRelease?: (actorUserId: string, record: BotComputerRecord) => boolean;
  /** Optional injectable preflight override for deterministic tests. */
  preflightOverride?: (driver: SandboxDriverKind) => DriverPreflightResult;
}

function hasBinary(
  name: string,
  spawnFn: (
    command: string,
    args: readonly string[],
    options: SpawnSyncOptionsWithStringEncoding,
  ) => SpawnSyncReturns<string> = spawnSync,
): boolean {
  const res = spawnFn('which', [name], { encoding: 'utf8', timeout: 3_000 });
  return !res.error && res.status === 0 && Boolean((res.stdout ?? '').trim());
}

/**
 * Fail-closed preflight verification for a configured sandbox driver.
 * Hardware drivers (`firecracker-kata`, `gvisor-docker`, `apple-virt-arm64`) never silently downgrade to simulation.
 */
export function preflightDriver(
  driver: SandboxDriverKind,
  options: PreflightDriverOptions = {},
): DriverPreflightResult {
  const platform = options.platform ?? process.platform;
  const arch = options.arch ?? process.arch;
  const env = options.env ?? process.env;
  const checkExists = options.existsSyncImpl ?? existsSync;
  const spawnFn = options.spawnSyncImpl ?? spawnSync;

  if (driver === 'gvisor-docker') {
    const gvisor = detectGvisorDocker(spawnFn);
    if (!gvisor.available) {
      return {
        driver,
        available: false,
        isolationMode: 'hardware',
        errorCode: 'SANDBOX_DRIVER_UNAVAILABLE',
        reason: `gvisor-docker requires Docker with the runsc runtime.${gvisor.reason ? ` (${gvisor.reason})` : ''}`,
      };
    }
    return { driver, available: true, isolationMode: 'hardware' };
  }

  if (driver === 'firecracker-kata') {
    const kata = detectFirecrackerKata(platform, spawnFn, checkExists);
    const hasKvmFirecracker = platform === 'linux' && checkExists('/dev/kvm') && hasBinary('firecracker', spawnFn);
    if (!kata.available && !hasKvmFirecracker) {
      return {
        driver,
        available: false,
        isolationMode: 'hardware',
        errorCode: 'SANDBOX_DRIVER_UNAVAILABLE',
        reason:
          kata.reason ??
          'firecracker-kata requires Linux with Docker Kata runtime or /dev/kvm with kata-runtime/firecracker installed.',
      };
    }
    return { driver, available: true, isolationMode: 'hardware' };
  }

  if (driver === 'apple-virt-arm64') {
    const appleVirt = detectAppleVirt({
      platform,
      arch,
      env,
      spawnFn,
      existsSyncImpl: checkExists,
    });
    const isAppleSilicon = platform === 'darwin' && arch === 'arm64';
    const hasVirtHelper =
      appleVirt.available ||
      (isAppleSilicon && (hasBinary('vfkit', spawnFn) || hasBinary('tart', spawnFn)));
    if (!isAppleSilicon || !hasVirtHelper) {
      return {
        driver,
        available: false,
        isolationMode: 'hardware',
        errorCode: 'SANDBOX_DRIVER_UNAVAILABLE',
        reason:
          appleVirt.reason ??
          'apple-virt-arm64 requires macOS on Apple Silicon (darwin/arm64) with vfkit, tart, or the Apple Virtualization helper installed.',
      };
    }
    return { driver, available: true, isolationMode: 'hardware' };
  }

  if (driver === 'subprocess-jail') {
    const jail = detectOsJail(platform, spawnFn);
    if (!jail.available && !options.allowUnsandboxedSubprocess) {
      return {
        driver,
        available: false,
        isolationMode: 'subprocess',
        errorCode: 'SANDBOX_DRIVER_UNAVAILABLE',
        reason: `subprocess-jail requires Linux bwrap or macOS sandbox-exec (${jail.reason ?? 'not detected'}). Pass allowUnsandboxedSubprocess: true to explicitly opt out.`,
      };
    }
    return { driver, available: true, isolationMode: 'subprocess' };
  }

  // in-process-sim
  if (options.allowSimulated === false) {
    return {
      driver,
      available: false,
      isolationMode: 'simulated',
      errorCode: 'SIMULATED_SANDBOX_DISABLED',
      reason: 'Pass --demo or set GRANTBOUND_ALLOW_SIMULATED=true to use in-process-sim.',
    };
  }
  if (options.strictMode === true) {
    const allowed =
      options.allowSimulated === true ||
      env.GRANTBOUND_ALLOW_SIMULATED === 'true' ||
      env.NODE_ENV === 'test';
    if (!allowed) {
      return {
        driver,
        available: false,
        isolationMode: 'simulated',
        errorCode: 'SIMULATED_SANDBOX_DISABLED',
        reason: 'Pass --demo or set GRANTBOUND_ALLOW_SIMULATED=true to use in-process-sim.',
      };
    }
  }
  return { driver, available: true, isolationMode: 'simulated' };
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

function buildComputerId(orgId: string, botId: string, scopeKey: string): string {
  const digest = createHash('sha256')
    .update(`${orgId}\0${botId}\0${scopeKey}`)
    .digest('hex')
    .slice(0, 8);
  return `vm_${orgId}_${botId}_${scopeKey}_${digest}`.replace(/[^a-zA-Z0-9_-]/g, '_');
}

function driverToExecutionMode(driver: SandboxDriverKind): ComputerExecutionMode {
  switch (driver) {
    case 'gvisor-docker':
      return 'gvisor-docker';
    case 'firecracker-kata':
      return 'firecracker-kata';
    case 'apple-virt-arm64':
      return 'apple-virt-arm64';
    case 'subprocess-jail':
      return 'subprocess';
    case 'in-process-sim':
      return 'simulated';
  }
}

/**
 * Per-Bot Isolated Computer Supervisor.
 * Supports Firecracker/Kata, gVisor, Apple Virtualization (16GB Mac mini M4), scrubbed-env OS-jailed subprocesses, and in-process sim.
 * Enforces:
 * - Fail-closed driver preflight (never silently downgrades hardware drivers to simulation)
 * - Separate computer per (orgId, botId, scopeKey) — solving shared-computer login leakage
 * - Automatic idle suspension (default 10 minutes) & stopped-entry eviction for low-RAM servers
 * - Single-holder "Take Control" lock (`computer.control_taken` / `computer.control_released`)
 */
export class ComputerSupervisor {
  private readonly masterKey: string;
  private readonly driver: SandboxDriverKind;
  private readonly enableLiveFetch: boolean;
  private readonly enableLiveBrowser: boolean;
  private readonly cdpEndpoint?: string;
  private readonly containerImage?: string;
  private readonly kataContainerId?: string;
  private readonly appleVirtVmName?: string;
  private readonly appleVirtHelperPath?: string;
  private readonly allowSimulated?: boolean;
  private readonly allowUnsandboxedSubprocess: boolean;
  private readonly strictMode: boolean;
  private readonly authorizeForceRelease?: (actorUserId: string, record: BotComputerRecord) => boolean;
  private readonly preflightOverride?: (driver: SandboxDriverKind) => DriverPreflightResult;
  private readonly computers = new Map<string, { record: BotComputerRecord; runtime: ComputerAgentRuntime }>();

  constructor(options: ComputerSupervisorOptions) {
    this.masterKey = options.masterKey;
    this.driver = options.driver ?? 'in-process-sim';
    this.enableLiveFetch = Boolean(options.enableLiveFetch);
    this.enableLiveBrowser = Boolean(options.enableLiveBrowser);
    this.cdpEndpoint = options.cdpEndpoint;
    this.containerImage = options.containerImage;
    this.kataContainerId = options.kataContainerId;
    this.appleVirtVmName = options.appleVirtVmName;
    this.appleVirtHelperPath = options.appleVirtHelperPath;
    this.allowSimulated = options.allowSimulated;
    this.allowUnsandboxedSubprocess = Boolean(options.allowUnsandboxedSubprocess);
    this.strictMode = Boolean(options.strictMode);
    this.authorizeForceRelease = options.authorizeForceRelease;
    this.preflightOverride = options.preflightOverride;
  }

  private key(orgId: string, botId: string, scopeKey: string): string {
    return `${orgId}:${botId}:${scopeKey}`;
  }

  tokenFor(orgId: string, botId: string, scopeKey: string): string {
    return deriveComputerToken(this.masterKey, orgId, botId, scopeKey);
  }

  preflight(): DriverPreflightResult {
    if (this.preflightOverride) {
      return this.preflightOverride(this.driver);
    }
    return preflightDriver(this.driver, {
      allowSimulated: this.allowSimulated,
      allowUnsandboxedSubprocess: this.allowUnsandboxedSubprocess,
      strictMode: this.strictMode,
    });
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

    const check = this.preflight();
    if (!check.available) {
      const code = check.errorCode ?? (this.driver === 'in-process-sim' ? 'SIMULATED_SANDBOX_DISABLED' : 'SANDBOX_DRIVER_UNAVAILABLE');
      throw new Error(`${code}: ${check.reason ?? `Driver "${this.driver}" is unavailable.`}`);
    }

    if (
      (this.driver === 'subprocess-jail' ||
        this.driver === 'gvisor-docker' ||
        this.driver === 'firecracker-kata' ||
        this.driver === 'apple-virt-arm64') &&
      !params.sandboxDir
    ) {
      throw new Error(`SANDBOX_DRIVER_UNAVAILABLE: ${this.driver} requires a sandboxDir path.`);
    }

    const executionMode = driverToExecutionMode(this.driver);

    const now = new Date().toISOString();
    const record: BotComputerRecord = {
      computerId: buildComputerId(params.orgId, params.botId, params.scopeKey),
      orgId: params.orgId,
      botId: params.botId,
      scopeKey: params.scopeKey,
      driver: this.driver,
      isolationMode: check.isolationMode,
      status: 'running',
      egressPolicy: params.egressPolicy,
      lastActivityAt: now,
      createdAt: now,
    };
    const runtime = new ComputerAgentRuntime(token, params.egressPolicy, {
      executionMode,
      sandboxDir: params.sandboxDir,
      enableLiveFetch: this.enableLiveFetch,
      enableLiveBrowser: this.enableLiveBrowser,
      cdpEndpoint: this.cdpEndpoint,
      containerImage: this.containerImage,
      kataContainerId: this.kataContainerId,
      appleVirtVmName: this.appleVirtVmName,
      appleVirtHelperPath: this.appleVirtHelperPath,
      allowUnsandboxedSubprocess: this.allowUnsandboxedSubprocess,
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

  private clearControlLock(record: BotComputerRecord): void {
    record.controlledByUserId = undefined;
    record.controlTakenAt = undefined;
  }

  private disposeRuntimeSafe(runtime: ComputerAgentRuntime): void {
    void runtime.dispose().catch(() => undefined);
  }

  /**
   * Single-holder "Take Control" handover lock.
   * While a human holds control (e.g., solving MFA or CAPTCHA), bot actions are refused.
   * Locks auto-expire after 30 minutes so disconnected users never permanently stall a shared computer.
   */
  takeControl(orgId: string, botId: string, scopeKey: string, userId: string, nowMs = Date.now()): BotComputerRecord {
    const entry = this.computers.get(this.key(orgId, botId, scopeKey));
    if (!entry) throw new Error('COMPUTER_NOT_FOUND');
    this.expireStaleControlLock(entry.record, nowMs);
    if (entry.record.controlledByUserId && entry.record.controlledByUserId !== userId) {
      throw new Error(`CONTROL_LOCKED_BY:${entry.record.controlledByUserId}`);
    }
    entry.record.controlledByUserId = userId;
    entry.record.controlTakenAt = new Date(nowMs).toISOString();
    entry.record.lastActivityAt = entry.record.controlTakenAt;
    return entry.record;
  }

  releaseControl(
    orgId: string,
    botId: string,
    scopeKey: string,
    userId: string,
    options?: { forceAdmin?: boolean; nowMs?: number },
  ): BotComputerRecord {
    const entry = this.computers.get(this.key(orgId, botId, scopeKey));
    if (!entry) throw new Error('COMPUTER_NOT_FOUND');
    const nowMs = options?.nowMs ?? Date.now();
    this.expireStaleControlLock(entry.record, nowMs);
    if (entry.record.controlledByUserId && entry.record.controlledByUserId !== userId) {
      if (!options?.forceAdmin) {
        throw new Error(`CONTROL_LOCKED_BY:${entry.record.controlledByUserId}`);
      }
      if (this.authorizeForceRelease && !this.authorizeForceRelease(userId, entry.record)) {
        throw new Error(`FORCE_RELEASE_DENIED:${userId}`);
      }
    }
    this.clearControlLock(entry.record);
    entry.record.lastActivityAt = new Date(nowMs).toISOString();
    return entry.record;
  }

  assertBotMayAct(orgId: string, botId: string, scopeKey: string, nowMs = Date.now()): void {
    const entry = this.computers.get(this.key(orgId, botId, scopeKey));
    if (!entry) throw new Error('COMPUTER_NOT_FOUND');
    this.expireStaleControlLock(entry.record, nowMs);
    if (entry.record.status !== 'running') throw new Error(`COMPUTER_NOT_RUNNING:${entry.record.status}`);
    if (entry.record.controlledByUserId) {
      throw new Error(`HUMAN_IN_CONTROL:${entry.record.controlledByUserId}`);
    }
  }

  suspend(orgId: string, botId: string, scopeKey: string): void {
    const entry = this.computers.get(this.key(orgId, botId, scopeKey));
    if (entry) {
      entry.record.status = 'suspended';
      this.clearControlLock(entry.record);
      this.disposeRuntimeSafe(entry.runtime);
    }
  }

  stop(orgId: string, botId: string, scopeKey: string): void {
    const entry = this.computers.get(this.key(orgId, botId, scopeKey));
    if (entry) {
      entry.record.status = 'stopped';
      this.clearControlLock(entry.record);
      this.disposeRuntimeSafe(entry.runtime);
    }
  }

  stopAllForBot(orgId: string, botId: string): string[] {
    const stopped: string[] = [];
    for (const entry of this.computers.values()) {
      if (entry.record.orgId === orgId && entry.record.botId === botId) {
        entry.record.status = 'stopped';
        this.clearControlLock(entry.record);
        this.disposeRuntimeSafe(entry.runtime);
        stopped.push(entry.record.computerId);
      }
    }
    return stopped;
  }

  removeAllForBot(orgId: string, botId: string): number {
    let removed = 0;
    for (const [k, entry] of [...this.computers.entries()]) {
      if (entry.record.orgId === orgId && entry.record.botId === botId) {
        this.clearControlLock(entry.record);
        this.disposeRuntimeSafe(entry.runtime);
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
        this.clearControlLock(entry.record);
        this.disposeRuntimeSafe(entry.runtime);
        stopped.push(entry.record.computerId);
      }
    }
    return stopped;
  }

  /**
   * Stops and disposes all active computer sandboxes (used during graceful control-plane shutdown).
   */
  stopAll(): string[] {
    const stopped: string[] = [];
    for (const entry of this.computers.values()) {
      entry.record.status = 'stopped';
      this.clearControlLock(entry.record);
      this.disposeRuntimeSafe(entry.runtime);
      stopped.push(entry.record.computerId);
    }
    this.computers.clear();
    return stopped;
  }

  /**
   * Auto-suspends idle computers and evicts long-stopped/suspended entries to keep memory bounded.
   * Expires stale human control locks (>30m) first so abandoned locks never block culling.
   */
  cullIdle(maxIdleMs = 10 * 60_000, now = new Date(), maxEntries = 256): string[] {
    const suspended: string[] = [];
    const nowMs = now.getTime();
    const evictIdleMs = Math.max(maxIdleMs * 6, 60 * 60_000);
    for (const [k, entry] of [...this.computers.entries()]) {
      this.expireStaleControlLock(entry.record, nowMs);
      const idleMs = nowMs - new Date(entry.record.lastActivityAt).getTime();
      if (entry.record.status === 'running' && !entry.record.controlledByUserId) {
        if (idleMs >= maxIdleMs) {
          entry.record.status = 'suspended';
          this.clearControlLock(entry.record);
          this.disposeRuntimeSafe(entry.runtime);
          suspended.push(entry.record.computerId);
        }
      } else if ((entry.record.status === 'stopped' || entry.record.status === 'suspended') && idleMs >= evictIdleMs) {
        this.disposeRuntimeSafe(entry.runtime);
        this.computers.delete(k);
      }
    }
    if (this.computers.size > maxEntries) {
      const evictable = [...this.computers.entries()]
        .filter(([, entry]) => entry.record.status !== 'running')
        .sort(([, a], [, b]) => Date.parse(a.record.lastActivityAt) - Date.parse(b.record.lastActivityAt));
      for (const [k, entry] of evictable) {
        if (this.computers.size <= maxEntries) break;
        this.disposeRuntimeSafe(entry.runtime);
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
