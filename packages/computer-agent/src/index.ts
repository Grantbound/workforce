import { spawnSync, type SpawnSyncOptionsWithStringEncoding, type SpawnSyncReturns } from 'node:child_process';
import { timingSafeEqual } from 'node:crypto';
import { existsSync } from 'node:fs';
import { homedir } from 'node:os';
import { resolve } from 'node:path';
import { evaluateEgressUrl, evaluateEgressUrlWithDns, type EgressDecision, type EgressPolicyConfig } from './egress-proxy.js';

export * from './egress-proxy.js';

/** Ambient environment allowlist passed to bot sandbox shells (zero enterprise secrets). */
const SAFE_SHELL_ENV_KEYS = new Set(['PATH', 'HOME', 'LANG', 'LC_ALL', 'TERM', 'HTTP_PROXY', 'HTTPS_PROXY', 'NO_PROXY']);

function sanitizeProxyEnvValue(raw: string): string | undefined {
  try {
    const parsed = new URL(raw);
    parsed.username = '';
    parsed.password = '';
    return parsed.toString().replace(/\/$/, '');
  } catch {
    if (raw.includes('@')) return undefined;
    return raw;
  }
}

export function scrubSandboxEnv(env: Record<string, string | undefined>): Record<string, string> {
  const clean: Record<string, string> = {};
  for (const [k, v] of Object.entries(env)) {
    if (v !== undefined && SAFE_SHELL_ENV_KEYS.has(k)) {
      if (k === 'HTTP_PROXY' || k === 'HTTPS_PROXY') {
        const sanitized = sanitizeProxyEnvValue(v);
        if (sanitized) clean[k] = sanitized;
      } else {
        clean[k] = v;
      }
    }
  }
  return clean;
}

export interface OsJailDetection {
  available: boolean;
  mechanism: 'bwrap' | 'sandbox-exec' | 'none';
  binaryPath?: string;
  reason?: string;
}

export interface GvisorDockerDetection {
  available: boolean;
  dockerPath?: string;
  runscConfigured: boolean;
  reason?: string;
}

type SpawnSyncFn = (
  command: string,
  args: readonly string[],
  options: SpawnSyncOptionsWithStringEncoding,
) => SpawnSyncReturns<string>;

function resolveBinaryInPath(binary: string, spawnFn: SpawnSyncFn = spawnSync): string | undefined {
  const res = spawnFn('which', [binary], { encoding: 'utf8', timeout: 3_000 });
  if (res.error || res.status !== 0) return undefined;
  const resolved = (res.stdout ?? '').trim().split('\n')[0]?.trim();
  return resolved || undefined;
}

/**
 * Preflight check for OS-level subprocess sandboxing (`bwrap` on Linux, `sandbox-exec` on macOS).
 */
export function detectOsJail(
  platform: NodeJS.Platform = process.platform,
  spawnFn: SpawnSyncFn = spawnSync,
): OsJailDetection {
  if (platform === 'linux') {
    const bin = resolveBinaryInPath('bwrap', spawnFn);
    if (bin) {
      const ver = spawnFn(bin, ['--version'], { encoding: 'utf8', timeout: 3_000 });
      if (!ver.error && ver.status === 0) {
        return { available: true, mechanism: 'bwrap', binaryPath: bin };
      }
    }
    return {
      available: false,
      mechanism: 'none',
      reason: 'Linux bubblewrap (bwrap) binary not found in PATH.',
    };
  }
  if (platform === 'darwin') {
    const bin = existsSync('/usr/bin/sandbox-exec')
      ? '/usr/bin/sandbox-exec'
      : resolveBinaryInPath('sandbox-exec', spawnFn);
    if (bin) {
      return { available: true, mechanism: 'sandbox-exec', binaryPath: bin };
    }
    return {
      available: false,
      mechanism: 'none',
      reason: 'macOS sandbox-exec binary not found.',
    };
  }
  return {
    available: false,
    mechanism: 'none',
    reason: `No supported OS jail mechanism on platform "${platform}".`,
  };
}

/**
 * Preflight check for Docker + gVisor (`runsc`) container runtime.
 */
export function detectGvisorDocker(spawnFn: SpawnSyncFn = spawnSync): GvisorDockerDetection {
  const dockerPath = resolveBinaryInPath('docker', spawnFn);
  if (!dockerPath) {
    return {
      available: false,
      runscConfigured: false,
      reason: 'docker CLI not found in PATH.',
    };
  }
  const info = spawnFn(dockerPath, ['info', '--format', '{{json .Runtimes}}'], {
    encoding: 'utf8',
    timeout: 5_000,
  });
  if (info.error || info.status !== 0) {
    const detail = info.error?.message ?? info.stderr?.trim() ?? 'Docker daemon is not reachable.';
    return {
      available: false,
      dockerPath,
      runscConfigured: false,
      reason: detail,
    };
  }
  try {
    const parsed = JSON.parse((info.stdout ?? '').trim() || '{}') as Record<string, unknown>;
    const hasRunsc = Object.prototype.hasOwnProperty.call(parsed, 'runsc');
    if (hasRunsc) {
      return { available: true, dockerPath, runscConfigured: true };
    }
    return {
      available: false,
      dockerPath,
      runscConfigured: false,
      reason: 'Docker daemon is reachable, but gVisor "runsc" runtime is not configured.',
    };
  } catch {
    return {
      available: false,
      dockerPath,
      runscConfigured: false,
      reason: 'Failed to parse `docker info` runtimes output.',
    };
  }
}

/**
 * Wraps a shell command with POSIX CPU-time (15s) and open-file-descriptor (256) limits.
 * Uses two separate `ulimit` invocations for POSIX `/bin/sh` (`dash`) compatibility.
 */
export function wrapWithPosixUlimit(command: string): string {
  return `ulimit -t 15 && ulimit -n 256 && {\n${command}\n}`;
}

/**
 * Builds Linux bubblewrap (`bwrap`) confinement arguments restricting writes to `sandboxDir` and `/tmp`.
 */
export function buildBwrapArgs(
  sandboxDir: string,
  command: string,
  hasLib64: boolean = existsSync('/lib64'),
): string[] {
  const absSandbox = resolve(sandboxDir);
  const args: string[] = [
    '--unshare-all',
    '--die-with-parent',
    '--ro-bind', '/usr', '/usr',
    '--ro-bind', '/bin', '/bin',
    '--ro-bind', '/lib', '/lib',
  ];
  if (hasLib64) {
    args.push('--ro-bind', '/lib64', '/lib64');
  }
  args.push(
    '--proc', '/proc',
    '--dev', '/dev',
    '--tmpfs', '/tmp',
    '--bind', absSandbox, absSandbox,
    '--chdir', absSandbox,
    '/bin/sh', '-c', wrapWithPosixUlimit(command),
  );
  return args;
}

/**
 * Builds a macOS Seatbelt (SBPL) profile restricting writes exclusively to `sandboxDir` and `/tmp`
 * and denying access to sensitive credential directories and `/etc/shadow`.
 */
export function buildMacOsSbplProfile(sandboxDir: string, homeDir: string = homedir()): string {
  const esc = (p: string) => p.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
  const sb = esc(resolve(sandboxDir));
  const home = esc(resolve(homeDir));
  return [
    '(version 1)',
    '(allow default)',
    '(deny network*)',
    '(deny file-write*)',
    `(allow file-write* (subpath "${sb}") (subpath "/tmp") (subpath "/private/tmp") (literal "/dev/null") (literal "/dev/tty"))`,
    `(deny file-read* file-write* (subpath "${home}/.ssh") (subpath "${home}/.aws") (subpath "${home}/.kube") (subpath "${home}/.gnupg") (subpath "${home}/.docker") (literal "/etc/shadow") (literal "/private/etc/shadow"))`,
  ].join('\n');
}

/**
 * Builds hardened `docker run --runtime=runsc` arguments for `gvisor-docker` execution mode.
 */
export function buildGvisorDockerArgs(
  sandboxDir: string,
  command: string,
  containerImage = 'alpine:3.20',
  cleanEnv: Record<string, string> = {},
): string[] {
  const absSandbox = resolve(sandboxDir);
  const args: string[] = [
    'run',
    '--rm',
    '--runtime=runsc',
    '--network=none',
    '--read-only',
    '--cap-drop=ALL',
    '--security-opt=no-new-privileges',
    '--pids-limit=64',
    '--memory=256m',
    '--cpus=1',
    '-v', `${absSandbox}:/workspace:rw`,
    '-w', '/workspace',
  ];
  for (const [k, v] of Object.entries(cleanEnv)) {
    args.push('-e', `${k}=${v}`);
  }
  args.push(containerImage, '/bin/sh', '-c', wrapWithPosixUlimit(command));
  return args;
}

export interface BrowserPageState {
  url: string;
  title: string;
  lastUpdatedAt: string;
  trust: 'untrusted' | 'internal';
  simulated?: boolean;
  previewLines?: string[];
}

export interface TerminalEntry {
  id: string;
  command: string;
  output: string;
  exitCode: number;
  scrubbedEnvKeys: string[];
  simulated?: boolean;
  at: string;
}

export interface ComputerActivityEntry {
  at: string;
  kind: 'navigate' | 'egress_blocked' | 'shell' | 'policy_updated';
  summary: string;
}

export type ComputerExecutionMode = 'simulated' | 'subprocess' | 'gvisor-docker';

export interface ComputerAgentOptions {
  executionMode?: ComputerExecutionMode;
  sandboxDir?: string;
  enableLiveFetch?: boolean;
  /** Explicit escape hatch allowing unsandboxed `/bin/sh` when neither bwrap nor sandbox-exec exists. Default: false (fail closed). */
  allowUnsandboxedSubprocess?: boolean;
  /** Container image used when `executionMode === 'gvisor-docker'`. Default: `'alpine:3.20'`. */
  containerImage?: string;
  /** Enable real CDP/Playwright browser navigation in `navigateAsync`. Fails closed with `LIVE_BROWSER_UNAVAILABLE` if unreachable. */
  enableLiveBrowser?: boolean;
  /** Optional Chrome DevTools Protocol HTTP/WS endpoint (e.g. `http://127.0.0.1:9222`). */
  cdpEndpoint?: string;
  /** Optional injectable hooks for deterministic unit tests. */
  osJailDetector?: () => OsJailDetection;
  gvisorDetector?: () => GvisorDockerDetection;
  spawnSyncImpl?: SpawnSyncFn;
  fetchImpl?: typeof fetch;
}

interface PlaywrightBrowserLike {
  newContext?: () => Promise<{
    newPage: () => Promise<PlaywrightPageLike>;
    close: () => Promise<void>;
  }>;
  newPage?: () => Promise<PlaywrightPageLike>;
  contexts?: () => Array<{ newPage: () => Promise<PlaywrightPageLike> }>;
  close: () => Promise<void>;
}

interface PlaywrightPageLike {
  goto: (url: string, opts?: { waitUntil?: string; timeout?: number }) => Promise<unknown>;
  title: () => Promise<string>;
  evaluate: <T>(fn: () => T) => Promise<T>;
  close: () => Promise<void>;
}

interface PlaywrightModuleLike {
  chromium?: {
    connectOverCDP: (endpoint: string, opts?: { timeout?: number }) => Promise<PlaywrightBrowserLike>;
    launch: (opts?: { headless?: boolean; args?: string[]; timeout?: number }) => Promise<PlaywrightBrowserLike>;
  };
}

/**
 * Per-bot isolated Computer Agent runtime.
 * Authenticates every control call with its per-bot derived HMAC token and enforces egress policy.
 * Supports safe in-process simulation (default), OS-jailed subprocess execution (`bwrap` / `sandbox-exec`),
 * and hardened gVisor (`runsc`) Docker container execution.
 */
export class ComputerAgentRuntime {
  private readonly computerToken: string;
  private egressPolicy: EgressPolicyConfig;
  private readonly executionMode: ComputerExecutionMode;
  private readonly sandboxDir?: string;
  private readonly enableLiveFetch: boolean;
  private readonly allowUnsandboxedSubprocess: boolean;
  private readonly containerImage: string;
  private readonly enableLiveBrowser: boolean;
  private readonly cdpEndpoint?: string;
  private readonly osJailDetector: () => OsJailDetection;
  private readonly gvisorDetector: () => GvisorDockerDetection;
  private readonly spawnSyncImpl: SpawnSyncFn;
  private readonly fetchImpl: typeof fetch;
  private currentPage: BrowserPageState = {
    url: 'about:blank',
    title: 'New Isolated Sandbox Tab',
    lastUpdatedAt: new Date().toISOString(),
    trust: 'internal',
    simulated: true,
    previewLines: ['Isolated per-bot sandbox ready.', 'Zero ambient credentials · IMDS blocked · Egress filtered.'],
  };
  private readonly terminalHistory: TerminalEntry[] = [];
  private readonly activityLog: ComputerActivityEntry[] = [];
  private static readonly MAX_ACTIVITY_ENTRIES = 500;

  constructor(
    computerToken: string,
    initialPolicy: EgressPolicyConfig = { mode: 'deny_all', allowlistHosts: [] },
    options: ComputerAgentOptions = {},
  ) {
    this.computerToken = computerToken;
    this.egressPolicy = initialPolicy;
    this.executionMode = options.executionMode ?? 'simulated';
    this.sandboxDir = options.sandboxDir;
    this.enableLiveFetch = Boolean(options.enableLiveFetch);
    this.allowUnsandboxedSubprocess = Boolean(options.allowUnsandboxedSubprocess);
    this.containerImage = options.containerImage ?? 'alpine:3.20';
    this.enableLiveBrowser = Boolean(options.enableLiveBrowser);
    this.cdpEndpoint = options.cdpEndpoint;
    this.spawnSyncImpl = options.spawnSyncImpl ?? spawnSync;
    this.osJailDetector = options.osJailDetector ?? (() => detectOsJail(process.platform, this.spawnSyncImpl));
    this.gvisorDetector = options.gvisorDetector ?? (() => detectGvisorDocker(this.spawnSyncImpl));
    this.fetchImpl = options.fetchImpl ?? fetch;
  }

  private pushActivity(entry: ComputerActivityEntry): void {
    this.activityLog.push(entry);
    if (this.activityLog.length > ComputerAgentRuntime.MAX_ACTIVITY_ENTRIES) {
      this.activityLog.splice(0, this.activityLog.length - ComputerAgentRuntime.MAX_ACTIVITY_ENTRIES);
    }
  }

  verifyToken(provided: string): boolean {
    if (provided.length !== this.computerToken.length) return false;
    return timingSafeEqual(Buffer.from(provided, 'utf8'), Buffer.from(this.computerToken, 'utf8'));
  }

  setEgressPolicy(token: string, policy: EgressPolicyConfig): void {
    if (!this.verifyToken(token)) throw new Error('COMPUTER_AUTH_DENIED');
    this.egressPolicy = policy;
    this.pushActivity({
      at: new Date().toISOString(),
      kind: 'policy_updated',
      summary: `Egress policy set to ${policy.mode} (${policy.allowlistHosts.join(', ') || 'none'})`,
    });
  }

  navigate(token: string, url: string): { decision: EgressDecision; page?: BrowserPageState } {
    if (!this.verifyToken(token)) throw new Error('COMPUTER_AUTH_DENIED');
    const decision = evaluateEgressUrl(url, this.egressPolicy);
    if (!decision.allowed) {
      this.pushActivity({
        at: new Date().toISOString(),
        kind: 'egress_blocked',
        summary: `Blocked ${url} (${decision.reason})`,
      });
      return { decision };
    }
    const trust = this.egressPolicy.mode === 'internal_only' ? 'internal' : 'untrusted';
    this.currentPage = {
      url,
      title: `Sandbox View: ${decision.host}`,
      lastUpdatedAt: new Date().toISOString(),
      trust,
      simulated: true,
      previewLines: [
        `[Simulated Preview] Connected over egress proxy -> ${url}`,
        `Trust level: ${trust === 'untrusted' ? 'UNTRUSTED (arms Priority-50 Guardrail)' : 'INTERNAL'}`,
        `Host allowlist match: ${decision.reason}`,
      ],
    };
    this.pushActivity({
      at: this.currentPage.lastUpdatedAt,
      kind: 'navigate',
      summary: `Navigated to ${url} [${trust}]`,
    });
    return { decision, page: this.currentPage };
  }

  private async navigateViaLiveBrowser(url: string): Promise<{ title: string; textPreview: string; backend: string }> {
    const endpoint = this.cdpEndpoint ?? process.env.GRANTBOUND_CDP_ENDPOINT;

    // 1. If a CDP HTTP endpoint is configured, probe /json/version first to verify reachability
    if (endpoint && /^https?:\/\//i.test(endpoint)) {
      const versionUrl = `${endpoint.replace(/\/$/, '')}/json/version`;
      let probeOk = false;
      try {
        const res = await this.fetchImpl(versionUrl, {
          method: 'GET',
          redirect: 'error',
          signal: AbortSignal.timeout(3_000),
        });
        probeOk = res.ok;
      } catch {
        probeOk = false;
      }
      if (!probeOk) {
        throw new Error(`LIVE_BROWSER_UNAVAILABLE: CDP endpoint "${endpoint}" is not reachable.`);
      }
    }

    // 2. Attempt Playwright (either over CDP endpoint or local headless Chromium)
    let pw: PlaywrightModuleLike | undefined;
    for (const pkg of ['playwright', 'playwright-core']) {
      try {
        pw = (await import(pkg)) as unknown as PlaywrightModuleLike;
        if (pw?.chromium) break;
      } catch {
        // try next package
      }
    }

    if (!pw?.chromium) {
      throw new Error(
        'LIVE_BROWSER_UNAVAILABLE: Neither Playwright nor a controllable CDP browser driver is installed/reachable.',
      );
    }

    let browser: PlaywrightBrowserLike | undefined;
    let shouldCloseBrowser = false;
    try {
      if (endpoint) {
        browser = await pw.chromium.connectOverCDP(endpoint, { timeout: 5_000 });
      } else {
        browser = await pw.chromium.launch({
          headless: true,
          args: ['--no-sandbox', '--disable-dev-shm-usage'],
          timeout: 10_000,
        });
        shouldCloseBrowser = true;
      }

      const context = browser.newContext ? await browser.newContext() : undefined;
      const page = context
        ? await context.newPage()
        : browser.newPage
          ? await browser.newPage()
          : await browser.contexts?.()[0]?.newPage();
      if (!page) {
        throw new Error('LIVE_BROWSER_UNAVAILABLE: Browser driver did not yield a controllable page.');
      }

      try {
        await page.goto(url, { waitUntil: 'domcontentloaded', timeout: 15_000 });
        const title = ((await page.title()) || url).slice(0, 120);
        const rawText = await page.evaluate(() => {
          const doc = (globalThis as { document?: { body?: { innerText?: string } } }).document;
          return doc?.body?.innerText ?? '';
        });
        const textPreview = String(rawText).replace(/\s+/g, ' ').trim().slice(0, 400);
        return { title, textPreview, backend: endpoint ? 'cdp-playwright' : 'playwright-chromium' };
      } finally {
        await page.close().catch(() => undefined);
        if (context) await context.close().catch(() => undefined);
      }
    } catch (err) {
      if (err instanceof Error && err.message.startsWith('LIVE_BROWSER_UNAVAILABLE')) {
        throw err;
      }
      throw new Error(
        `LIVE_BROWSER_UNAVAILABLE: Live browser navigation failed (${err instanceof Error ? err.message : String(err)}).`,
      );
    } finally {
      if (shouldCloseBrowser && browser) {
        await browser.close().catch(() => undefined);
      }
    }
  }

  async navigateAsync(token: string, url: string): Promise<{ decision: EgressDecision; page?: BrowserPageState }> {
    if (!this.enableLiveBrowser && !this.enableLiveFetch) {
      return this.navigate(token, url);
    }
    if (!this.verifyToken(token)) throw new Error('COMPUTER_AUTH_DENIED');
    const decision = await evaluateEgressUrlWithDns(url, this.egressPolicy);
    if (!decision.allowed) {
      this.pushActivity({
        at: new Date().toISOString(),
        kind: 'egress_blocked',
        summary: `Blocked ${url} (${decision.reason})`,
      });
      return { decision };
    }
    const trust = this.egressPolicy.mode === 'internal_only' ? 'internal' : 'untrusted';

    if (this.enableLiveBrowser) {
      // Fail closed: never pretend a live browser ran if CDP/Playwright is unavailable.
      const live = await this.navigateViaLiveBrowser(url);
      this.currentPage = {
        url,
        title: live.title || `Sandbox View: ${decision.host}`,
        lastUpdatedAt: new Date().toISOString(),
        trust,
        simulated: false,
        previewLines: [
          `[${live.backend}] ${url}`,
          live.textPreview || '(empty rendered page)',
          `Trust level: ${trust === 'untrusted' ? 'UNTRUSTED (arms Priority-50 Guardrail)' : 'INTERNAL'}`,
        ],
      };
      this.pushActivity({
        at: this.currentPage.lastUpdatedAt,
        kind: 'navigate',
        summary: `Navigated to ${url} [${trust}, ${live.backend}]`,
      });
      return { decision, page: this.currentPage };
    }

    let title = `Sandbox View: ${decision.host}`;
    let previewLines: string[];
    let simulated = false;
    try {
      const res = await this.fetchImpl(url, {
        method: 'GET',
        redirect: 'error',
        signal: AbortSignal.timeout(10_000),
        headers: { 'User-Agent': 'GrantboundWorkforceSandbox/1.0' },
      });
      const raw = (await res.text()).slice(0, 8192);
      const titleMatch = raw.match(/<title[^>]*>([^<]{1,120})<\/title>/i);
      if (titleMatch?.[1]) title = titleMatch[1].trim();
      const plain = raw
        .replace(/<script[\s\S]*?<\/script>/gi, ' ')
        .replace(/<style[\s\S]*?<\/style>/gi, ' ')
        .replace(/<[^>]+>/g, ' ')
        .replace(/\s+/g, ' ')
        .trim()
        .slice(0, 400);
      previewLines = [
        `HTTP ${res.status} · ${url}`,
        plain || '(empty response body)',
        `Trust level: ${trust === 'untrusted' ? 'UNTRUSTED (arms Priority-50 Guardrail)' : 'INTERNAL'}`,
      ];
    } catch (err) {
      simulated = true;
      previewLines = [
        `Live fetch unavailable (${err instanceof Error ? err.message : String(err)})`,
        `Host allowlist match: ${decision.reason}`,
      ];
    }
    this.currentPage = {
      url,
      title,
      lastUpdatedAt: new Date().toISOString(),
      trust,
      simulated,
      previewLines,
    };
    this.pushActivity({
      at: this.currentPage.lastUpdatedAt,
      kind: 'navigate',
      summary: `Navigated to ${url} [${trust}${simulated ? ', simulated' : ', live'}]`,
    });
    return { decision, page: this.currentPage };
  }

  executeShell(
    token: string,
    command: string,
    ambientEnv: Record<string, string | undefined> = process.env,
  ): TerminalEntry {
    if (!this.verifyToken(token)) throw new Error('COMPUTER_AUTH_DENIED');
    const cleanEnv = scrubSandboxEnv(ambientEnv);
    const trimmed = command.trim();
    let output = `[sandbox-pty:simulated] $ ${trimmed}\nExecuted in simulated workspace sandbox (ambient secrets stripped).`;
    let exitCode = 0;
    let simulated = true;

    if (this.executionMode === 'gvisor-docker') {
      if (!this.sandboxDir) {
        throw new Error('SANDBOX_DIR_REQUIRED: gvisor-docker execution requires sandboxDir.');
      }
      const gvisor = this.gvisorDetector();
      if (!gvisor.available) {
        throw new Error(
          `GVISOR_DOCKER_UNAVAILABLE: ${gvisor.reason ?? 'Docker with the gVisor runsc runtime is required.'}`,
        );
      }
      simulated = false;
      const args = buildGvisorDockerArgs(this.sandboxDir, trimmed, this.containerImage, cleanEnv);
      const res = this.spawnSyncImpl(gvisor.dockerPath ?? 'docker', args, {
        cwd: this.sandboxDir,
        env: cleanEnv,
        encoding: 'utf8',
        timeout: 20_000,
        maxBuffer: 512 * 1024,
      });
      const stdout = res.stdout ?? '';
      const stderr = res.stderr ?? '';
      output = `${stdout}${stderr ? (stdout ? '\n' : '') + stderr : ''}`.trim() || '(no output)';
      exitCode = typeof res.status === 'number' ? res.status : res.error ? 1 : 0;
    } else if (this.executionMode === 'subprocess' && this.sandboxDir) {
      const jail = this.osJailDetector();
      let res: SpawnSyncReturns<string>;
      if (jail.available && jail.mechanism === 'bwrap') {
        simulated = false;
        const args = buildBwrapArgs(this.sandboxDir, trimmed);
        res = this.spawnSyncImpl(jail.binaryPath ?? 'bwrap', args, {
          cwd: this.sandboxDir,
          env: cleanEnv,
          encoding: 'utf8',
          timeout: 15_000,
          maxBuffer: 512 * 1024,
        });
      } else if (jail.available && jail.mechanism === 'sandbox-exec') {
        simulated = false;
        const profile = buildMacOsSbplProfile(this.sandboxDir);
        res = this.spawnSyncImpl(jail.binaryPath ?? 'sandbox-exec', ['-p', profile, '/bin/sh', '-c', wrapWithPosixUlimit(trimmed)], {
          cwd: this.sandboxDir,
          env: cleanEnv,
          encoding: 'utf8',
          timeout: 15_000,
          maxBuffer: 512 * 1024,
        });
      } else {
        if (!this.allowUnsandboxedSubprocess) {
          throw new Error(
            `OS_SANDBOX_UNAVAILABLE: Neither Linux bwrap nor macOS sandbox-exec is available (${jail.reason ?? 'no OS jail detected'}). Install bubblewrap or explicitly pass allowUnsandboxedSubprocess: true.`,
          );
        }
        simulated = false;
        res = this.spawnSyncImpl('/bin/sh', ['-c', wrapWithPosixUlimit(trimmed)], {
          cwd: this.sandboxDir,
          env: cleanEnv,
          encoding: 'utf8',
          timeout: 15_000,
          maxBuffer: 512 * 1024,
        });
      }
      const stdout = res.stdout ?? '';
      const stderr = res.stderr ?? '';
      output = `${stdout}${stderr ? (stdout ? '\n' : '') + stderr : ''}`.trim() || '(no output)';
      exitCode = typeof res.status === 'number' ? res.status : res.error ? 1 : 0;
    } else if (trimmed === 'env' || trimmed === 'printenv') {
      output = Object.entries(cleanEnv)
        .map(([k, v]) => `${k}=${v}`)
        .join('\n') || '(no allowlisted env vars)';
    } else if (trimmed.startsWith('echo ')) {
      output = trimmed.slice(5);
    } else if (trimmed === 'whoami') {
      output = 'sandbox-agent (uid=10001, non-root, no-new-privileges)';
    }

    const entry: TerminalEntry = {
      id: `pty_${Date.now()}_${this.terminalHistory.length}`,
      command: trimmed,
      output,
      exitCode,
      scrubbedEnvKeys: Object.keys(cleanEnv).sort(),
      simulated,
      at: new Date().toISOString(),
    };
    this.terminalHistory.push(entry);
    if (this.terminalHistory.length > 50) this.terminalHistory.shift();
    this.pushActivity({
      at: entry.at,
      kind: 'shell',
      summary: `Executed PTY command${simulated ? ' (sim)' : ''}: ${trimmed.slice(0, 60)}`,
    });
    return entry;
  }

  getPageState(token: string): BrowserPageState {
    if (!this.verifyToken(token)) throw new Error('COMPUTER_AUTH_DENIED');
    return this.currentPage;
  }

  getTerminalHistory(token: string): TerminalEntry[] {
    if (!this.verifyToken(token)) throw new Error('COMPUTER_AUTH_DENIED');
    return [...this.terminalHistory];
  }

  getActivityLog(token: string): ComputerActivityEntry[] {
    if (!this.verifyToken(token)) throw new Error('COMPUTER_AUTH_DENIED');
    return [...this.activityLog];
  }
}
