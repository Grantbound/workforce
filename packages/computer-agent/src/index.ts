import {
  spawn,
  spawnSync,
  type ChildProcess,
  type SpawnSyncOptionsWithStringEncoding,
  type SpawnSyncReturns,
} from 'node:child_process';
import { randomUUID, timingSafeEqual } from 'node:crypto';
import { existsSync, realpathSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { isAbsolute, posix, relative, resolve } from 'node:path';
import {
  EgressFilterProxyServer,
  evaluateEgressUrl,
  evaluateEgressUrlWithDns,
  pinnedEgressFetch,
  type DnsLookupFn,
  type EgressDecision,
  type EgressPolicyConfig,
} from './egress-proxy.js';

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

export interface FirecrackerKataDetection {
  available: boolean;
  mechanism: 'docker-kata' | 'kata-runtime' | 'none';
  dockerPath?: string;
  binaryPath?: string;
  runtimeName?: string;
  reason?: string;
}

export interface AppleVirtDetection {
  available: boolean;
  mechanism: 'tart' | 'vfkit-helper' | 'none';
  binaryPath?: string;
  vmName?: string;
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

const osJailCache = new Map<NodeJS.Platform, OsJailDetection>();
let gvisorDockerCache: GvisorDockerDetection | undefined;
const firecrackerKataCache = new Map<NodeJS.Platform, FirecrackerKataDetection>();

export function clearDriverDetectionCache(): void {
  osJailCache.clear();
  gvisorDockerCache = undefined;
  firecrackerKataCache.clear();
}

/**
 * Preflight check for OS-level subprocess sandboxing (`bwrap` on Linux, `sandbox-exec` on macOS).
 */
export function detectOsJail(
  platform: NodeJS.Platform = process.platform,
  spawnFn: SpawnSyncFn = spawnSync,
): OsJailDetection {
  const useCache = spawnFn === spawnSync;
  if (useCache) {
    const cached = osJailCache.get(platform);
    if (cached) return cached;
  }

  let result: OsJailDetection;
  if (platform === 'linux') {
    const bin = resolveBinaryInPath('bwrap', spawnFn);
    if (bin) {
      const probe = spawnFn(bin, ['--unshare-all', '--ro-bind', '/', '/', 'true'], {
        encoding: 'utf8',
        timeout: 3_000,
      });
      if (!probe.error && probe.status === 0) {
        result = { available: true, mechanism: 'bwrap', binaryPath: bin };
      } else {
        const detail = probe.stderr?.trim() || probe.error?.message || `exit ${probe.status ?? 'unknown'}`;
        result = {
          available: false,
          mechanism: 'none',
          binaryPath: bin,
          reason: `Linux bubblewrap (bwrap) cannot create isolated namespaces in this environment (${detail}).`,
        };
      }
    } else {
      result = {
        available: false,
        mechanism: 'none',
        reason: 'Linux bubblewrap (bwrap) binary not found in PATH.',
      };
    }
  } else if (platform === 'darwin') {
    const bin = existsSync('/usr/bin/sandbox-exec')
      ? '/usr/bin/sandbox-exec'
      : resolveBinaryInPath('sandbox-exec', spawnFn);
    result = bin
      ? { available: true, mechanism: 'sandbox-exec', binaryPath: bin }
      : { available: false, mechanism: 'none', reason: 'macOS sandbox-exec binary not found.' };
  } else {
    result = {
      available: false,
      mechanism: 'none',
      reason: `No supported OS jail mechanism on platform "${platform}".`,
    };
  }

  if (useCache) osJailCache.set(platform, result);
  return result;
}

/**
 * Preflight check for Docker + gVisor (`runsc`) container runtime.
 */
export function detectGvisorDocker(spawnFn: SpawnSyncFn = spawnSync): GvisorDockerDetection {
  const useCache = spawnFn === spawnSync;
  if (useCache && gvisorDockerCache) return gvisorDockerCache;

  const dockerPath = resolveBinaryInPath('docker', spawnFn);
  let result: GvisorDockerDetection;
  if (!dockerPath) {
    result = {
      available: false,
      runscConfigured: false,
      reason: 'docker CLI not found in PATH.',
    };
  } else {
    const info = spawnFn(dockerPath, ['info', '--format', '{{json .Runtimes}}'], {
      encoding: 'utf8',
      timeout: 5_000,
    });
    if (info.error || info.status !== 0) {
      const detail = info.error?.message ?? info.stderr?.trim() ?? 'Docker daemon is not reachable.';
      result = {
        available: false,
        dockerPath,
        runscConfigured: false,
        reason: detail,
      };
    } else {
      try {
        const parsed = JSON.parse((info.stdout ?? '').trim() || '{}') as Record<string, unknown>;
        const hasRunsc = Object.prototype.hasOwnProperty.call(parsed, 'runsc');
        result = hasRunsc
          ? { available: true, dockerPath, runscConfigured: true }
          : {
              available: false,
              dockerPath,
              runscConfigured: false,
              reason: 'Docker daemon is reachable, but gVisor "runsc" runtime is not configured.',
            };
      } catch {
        result = {
          available: false,
          dockerPath,
          runscConfigured: false,
          reason: 'Failed to parse `docker info` runtimes output.',
        };
      }
    }
  }

  if (useCache) gvisorDockerCache = result;
  return result;
}

/**
 * Preflight check for Firecracker / Kata Containers hypervisor execution.
 * Prefers Docker configured with a `kata` / `kata-runtime` runtime, or falls back to `kata-runtime` binary on Linux KVM.
 */
export function detectFirecrackerKata(
  platform: NodeJS.Platform = process.platform,
  spawnFn: SpawnSyncFn = spawnSync,
  existsSyncImpl: (path: string) => boolean = existsSync,
): FirecrackerKataDetection {
  const useCache = spawnFn === spawnSync && existsSyncImpl === existsSync;
  if (useCache) {
    const cached = firecrackerKataCache.get(platform);
    if (cached) return cached;
  }

  let result: FirecrackerKataDetection | undefined;
  if (platform !== 'linux') {
    result = {
      available: false,
      mechanism: 'none',
      reason: `firecracker-kata requires Linux with KVM (current platform: "${platform}").`,
    };
  } else {
    const dockerPath = resolveBinaryInPath('docker', spawnFn);
    if (dockerPath) {
      const info = spawnFn(dockerPath, ['info', '--format', '{{json .Runtimes}}'], {
        encoding: 'utf8',
        timeout: 5_000,
      });
      if (!info.error && info.status === 0) {
        try {
          const parsed = JSON.parse((info.stdout ?? '').trim() || '{}') as Record<string, unknown>;
          for (const candidate of ['kata', 'kata-runtime', 'kata-fc']) {
            if (Object.prototype.hasOwnProperty.call(parsed, candidate)) {
              result = {
                available: true,
                mechanism: 'docker-kata',
                dockerPath,
                runtimeName: candidate,
              };
              break;
            }
          }
        } catch {
          // fall through to kata-runtime binary check
        }
      }
    }

    if (!result) {
      const hasKvm = existsSyncImpl('/dev/kvm');
      const kataBin = resolveBinaryInPath('kata-runtime', spawnFn);
      if (hasKvm && kataBin) {
        result = {
          available: true,
          mechanism: 'kata-runtime',
          binaryPath: kataBin,
        };
      } else {
        result = {
          available: false,
          mechanism: 'none',
          reason: !hasKvm
            ? 'Linux /dev/kvm device is not available and Docker Kata runtime is not configured.'
            : 'Neither Docker "kata" runtime nor kata-runtime binary is configured.',
        };
      }
    }
  }

  if (useCache) firecrackerKataCache.set(platform, result);
  return result;
}

/**
 * Preflight check for Apple Silicon Virtualization (`tart exec` or configured `vfkit` helper).
 */
export function detectAppleVirt(
  options: {
    platform?: NodeJS.Platform;
    arch?: string;
    env?: Record<string, string | undefined>;
    vmName?: string;
    helperPath?: string;
    spawnFn?: SpawnSyncFn;
    existsSyncImpl?: (path: string) => boolean;
  } = {},
): AppleVirtDetection {
  const platform = options.platform ?? process.platform;
  const arch = options.arch ?? process.arch;
  const env = options.env ?? process.env;
  const spawnFn = options.spawnFn ?? spawnSync;
  const checkExists = options.existsSyncImpl ?? existsSync;

  if (platform !== 'darwin' || arch !== 'arm64') {
    return {
      available: false,
      mechanism: 'none',
      reason: `apple-virt-arm64 requires macOS on Apple Silicon (darwin/arm64), got ${platform}/${arch}.`,
    };
  }

  const vmName = options.vmName ?? env.GRANTBOUND_TART_VM;
  const tartBin = resolveBinaryInPath('tart', spawnFn);
  if (tartBin && vmName) {
    return {
      available: true,
      mechanism: 'tart',
      binaryPath: tartBin,
      vmName,
    };
  }

  const helperPath = options.helperPath ?? env.GRANTBOUND_APPLE_VIRT_HELPER ?? '/usr/local/bin/grantbound-apple-virt';
  if (helperPath && checkExists(helperPath)) {
    return {
      available: true,
      mechanism: 'vfkit-helper',
      binaryPath: helperPath,
    };
  }

  const vfkitBin = resolveBinaryInPath('vfkit', spawnFn);
  if (tartBin && !vmName) {
    return {
      available: false,
      mechanism: 'none',
      reason: 'tart is installed, but no VM name is configured (set GRANTBOUND_TART_VM or appleVirtVmName).',
    };
  }
  if (vfkitBin) {
    return {
      available: false,
      mechanism: 'none',
      reason: 'vfkit is installed, but no execution helper is configured (set GRANTBOUND_APPLE_VIRT_HELPER or appleVirtHelperPath).',
    };
  }
  return {
    available: false,
    mechanism: 'none',
    reason: 'Neither tart (with GRANTBOUND_TART_VM) nor an Apple Virtualization vfkit helper is configured.',
  };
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
  workdir?: string,
): string[] {
  const absSandbox = resolve(sandboxDir);
  const absWorkdir = workdir ? resolve(workdir) : absSandbox;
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
    '--chdir', absWorkdir,
    '/bin/sh', '-c', wrapWithPosixUlimit(command),
  );
  return args;
}

/**
 * Builds a hardened deny-default macOS Seatbelt (SBPL) profile restricting BOTH reads and writes
 * to a minimal OS system allowlist and the bot's own `sandboxDir`, while explicitly denying
 * `GRANTBOUND_DATA_DIR`, user `$HOME` outside `sandboxDir`, and sensitive credential directories.
 */
export function buildMacOsSbplProfile(
  sandboxDir: string,
  homeDir: string = homedir(),
  dataDir: string | undefined = process.env.GRANTBOUND_DATA_DIR,
): string {
  const esc = (p: string) => p.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
  const absSb = resolve(sandboxDir);
  const sb = esc(absSb);
  const privateSb =
    absSb.startsWith('/tmp/') || absSb === '/tmp' || absSb.startsWith('/var/')
      ? esc(`/private${absSb}`)
      : undefined;
  const home = esc(resolve(homeDir));
  const resolvedDataDir = dataDir?.trim() ? esc(resolve(dataDir.trim())) : undefined;

  const sandboxSubpaths = privateSb ? `(subpath "${sb}") (subpath "${privateSb}")` : `(subpath "${sb}")`;
  const lines = [
    '(version 1)',
    '(deny default)',
    '(allow process-exec* process-fork signal sysctl-read mach-lookup ipc-posix-shm)',
    '(deny network*)',
    '(deny file-read*)',
    '(deny file-write*)',
    '(allow file-read-metadata)',
    '(allow file-read*',
    '  (subpath "/usr")',
    '  (subpath "/bin")',
    '  (subpath "/sbin")',
    '  (subpath "/System")',
    '  (subpath "/Library")',
    '  (subpath "/opt/homebrew")',
    '  (subpath "/dev")',
    '  (subpath "/tmp")',
    '  (subpath "/private/tmp")',
    '  (subpath "/private/var/folders")',
    '  (subpath "/etc/ssl")',
    '  (subpath "/private/etc/ssl")',
    '  (subpath "/var/run")',
    '  (subpath "/private/var/run")',
    '  (literal "/etc/resolv.conf")',
    '  (literal "/private/etc/resolv.conf")',
    '  (literal "/etc/hosts")',
    '  (literal "/private/etc/hosts"))',
    // Explicitly deny $HOME and GRANTBOUND_DATA_DIR before carving out ONLY the bot's own sandboxDir
    `(deny file-read* file-write* (subpath "${home}"))`,
  ];
  if (resolvedDataDir) {
    lines.push(`(deny file-read* file-write* (subpath "${resolvedDataDir}"))`);
  }
  lines.push(
    `(allow file-read* ${sandboxSubpaths})`,
    `(allow file-write* ${sandboxSubpaths} (subpath "/tmp") (subpath "/private/tmp") (literal "/dev/null") (literal "/dev/tty"))`,
    // Unconditional defense-in-depth deny on sensitive credential directories and shadow password files (last-match wins)
    `(deny file-read* file-write* (subpath "${home}/.ssh") (subpath "${home}/.aws") (subpath "${home}/.kube") (subpath "${home}/.gnupg") (subpath "${home}/.docker") (subpath "${home}/.config") (subpath "${home}/Library/Keychains") (literal "/etc/shadow") (literal "/private/etc/shadow"))`,
  );
  return lines.join('\n');
}

/**
 * Builds hardened `docker run --runtime=runsc` arguments for `gvisor-docker` execution mode.
 */
export function buildGvisorDockerArgs(
  sandboxDir: string,
  command: string,
  containerImage = 'alpine:3.20',
  cleanEnv: Record<string, string> = {},
  containerWorkdir = '/workspace',
): string[] {
  const absSandbox = resolve(sandboxDir);
  const args: string[] = [
    'run',
    '--rm',
    '--runtime=runsc',
    '--user', '10001:10001',
    '--network=none',
    '--read-only',
    '--cap-drop=ALL',
    '--security-opt=no-new-privileges',
    '--pids-limit=64',
    '--memory=256m',
    '--cpus=1',
    '-v', `${absSandbox}:/workspace:rw`,
    '-w', containerWorkdir,
  ];
  for (const [k, v] of Object.entries(cleanEnv)) {
    args.push('-e', `${k}=${v}`);
  }
  args.push(containerImage, '/bin/sh', '-c', wrapWithPosixUlimit(command));
  return args;
}

/**
 * Builds hardened `docker run --runtime=kata` arguments for `firecracker-kata` microVM execution mode.
 */
export function buildFirecrackerKataDockerArgs(
  sandboxDir: string,
  command: string,
  containerImage = 'alpine:3.20',
  cleanEnv: Record<string, string> = {},
  runtimeName = 'kata',
  containerWorkdir = '/workspace',
): string[] {
  const absSandbox = resolve(sandboxDir);
  const args: string[] = [
    'run',
    '--rm',
    `--runtime=${runtimeName}`,
    '--user', '10001:10001',
    '--network=none',
    '--read-only',
    '--cap-drop=ALL',
    '--security-opt=no-new-privileges',
    '--pids-limit=64',
    '--memory=256m',
    '--cpus=1',
    '-v', `${absSandbox}:/workspace:rw`,
    '-w', containerWorkdir,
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

export interface BrowserActionResult {
  ok: boolean;
  page: BrowserPageState;
  simulated: boolean;
}

export interface BrowserScreenshotResult {
  mimeType: 'image/png' | 'image/svg+xml';
  dataBase64: string;
  page: BrowserPageState;
  simulated: boolean;
}

export interface TerminalEntry {
  id: string;
  command: string;
  output: string;
  exitCode: number;
  scrubbedEnvKeys: string[];
  simulated?: boolean;
  cwd?: string;
  at: string;
}

export interface ComputerActivityEntry {
  at: string;
  kind: 'navigate' | 'egress_blocked' | 'shell' | 'policy_updated' | 'browser_action';
  summary: string;
}

export type ComputerExecutionMode =
  | 'simulated'
  | 'subprocess'
  | 'gvisor-docker'
  | 'firecracker-kata'
  | 'apple-virt-arm64';

export interface PlaywrightRouteLike {
  request: () => { url: () => string };
  abort: (errorCode?: string) => Promise<void>;
  continue: () => Promise<void>;
}

export interface PlaywrightLocatorLike {
  first: () => { click: (opts?: { timeout?: number }) => Promise<void> };
  click: (opts?: { timeout?: number }) => Promise<void>;
}

export interface PlaywrightPageLike {
  goto: (url: string, opts?: { waitUntil?: string; timeout?: number }) => Promise<unknown>;
  title: () => Promise<string>;
  url?: () => string;
  evaluate: <T>(fn: () => T) => Promise<T>;
  click?: (selector: string, opts?: { timeout?: number }) => Promise<void>;
  getByText?: (text: string) => PlaywrightLocatorLike;
  fill?: (selector: string, value: string, opts?: { timeout?: number }) => Promise<void>;
  type?: (selector: string, text: string, opts?: { timeout?: number }) => Promise<void>;
  screenshot?: (opts?: { type?: 'png' | 'jpeg' }) => Promise<Buffer | Uint8Array>;
  route?: (url: string, handler: (route: PlaywrightRouteLike) => Promise<void> | void) => Promise<void>;
  close: () => Promise<void>;
}

export interface PlaywrightContextLike {
  newPage: () => Promise<PlaywrightPageLike>;
  close: () => Promise<void>;
}

export interface PlaywrightBrowserLike {
  newContext?: () => Promise<PlaywrightContextLike>;
  newPage?: () => Promise<PlaywrightPageLike>;
  contexts?: () => Array<{ newPage: () => Promise<PlaywrightPageLike> }>;
  close: () => Promise<void>;
}

export interface PlaywrightModuleLike {
  chromium?: {
    connectOverCDP: (endpoint: string, opts?: { timeout?: number }) => Promise<PlaywrightBrowserLike>;
    launch: (opts?: { headless?: boolean; args?: string[]; timeout?: number }) => Promise<PlaywrightBrowserLike>;
  };
}

export interface ComputerAgentOptions {
  executionMode?: ComputerExecutionMode;
  sandboxDir?: string;
  enableLiveFetch?: boolean;
  /** Explicit escape hatch allowing unsandboxed `/bin/sh` when neither bwrap nor sandbox-exec exists. Default: false (fail closed). */
  allowUnsandboxedSubprocess?: boolean;
  /** Container image used for `gvisor-docker` and `firecracker-kata`. Default: `'alpine:3.20'`. */
  containerImage?: string;
  /** Optional Kata container ID when using `kata-runtime exec` directly without Docker. */
  kataContainerId?: string;
  /** Optional Tart VM name for `apple-virt-arm64` execution mode (defaults to `GRANTBOUND_TART_VM`). */
  appleVirtVmName?: string;
  /** Optional vfkit/Apple Virtualization execution helper binary path. */
  appleVirtHelperPath?: string;
  /** Enable real CDP/Playwright browser navigation in `navigateAsync`. Fails closed with `LIVE_BROWSER_UNAVAILABLE` if unreachable. */
  enableLiveBrowser?: boolean;
  /** Optional Chrome DevTools Protocol HTTP/WS endpoint (e.g. `http://127.0.0.1:9222`). */
  cdpEndpoint?: string;
  /** Idle timeout in milliseconds before an active live Playwright session is closed. Default: 300_000 (5 min). */
  browserIdleTimeoutMs?: number;
  /** Optional pre-created EgressFilterProxyServer managed and torn down on `dispose()`. */
  egressProxyServer?: EgressFilterProxyServer;
  /** Optional injectable hooks for deterministic unit tests. */
  osJailDetector?: () => OsJailDetection;
  gvisorDetector?: () => GvisorDockerDetection;
  firecrackerKataDetector?: () => FirecrackerKataDetection;
  appleVirtDetector?: () => AppleVirtDetection;
  spawnSyncImpl?: SpawnSyncFn;
  fetchImpl?: typeof fetch;
  dnsLookupImpl?: DnsLookupFn;
  playwrightLoader?: () => Promise<PlaywrightModuleLike | undefined>;
}

function escapeXml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function renderSimulatedSvgSnapshot(page: BrowserPageState): string {
  const title = escapeXml(page.title.slice(0, 80));
  const url = escapeXml(page.url.slice(0, 100));
  const trustLabel = page.trust === 'internal' ? 'INTERNAL' : 'UNTRUSTED';
  const trustColor = page.trust === 'internal' ? '#16a34a' : '#d97706';
  const lines = (page.previewLines ?? []).slice(0, 8).map((line, i) => {
    const y = 110 + i * 24;
    return `<text x="24" y="${y}" font-family="monospace" font-size="13" fill="#e2e8f0">${escapeXml(line.slice(0, 96))}</text>`;
  });
  return [
    '<svg xmlns="http://www.w3.org/2000/svg" width="800" height="340" viewBox="0 0 800 340">',
    '<rect width="800" height="340" fill="#0f172a" rx="8"/>',
    '<rect x="0" y="0" width="800" height="54" fill="#1e293b" rx="8"/>',
    `<text x="20" y="24" font-family="sans-serif" font-size="15" font-weight="bold" fill="#f8fafc">${title}</text>`,
    `<text x="20" y="44" font-family="monospace" font-size="12" fill="#94a3b8">${url}</text>`,
    `<rect x="680" y="14" width="100" height="24" rx="4" fill="${trustColor}"/>`,
    `<text x="730" y="30" text-anchor="middle" font-family="sans-serif" font-size="11" font-weight="bold" fill="#ffffff">${trustLabel}</text>`,
    ...lines,
    '</svg>',
  ].join('');
}

function parseStandaloneCdTarget(command: string): string | undefined {
  const trimmed = command.trim();
  if (trimmed === 'cd') return '';
  if (!trimmed.startsWith('cd ')) return undefined;
  if (/[;&|`$<>()\n]/.test(trimmed)) return undefined;
  const rawArg = trimmed.slice(3).trim();
  if (!rawArg) return '';
  if ((rawArg.startsWith('"') && rawArg.endsWith('"')) || (rawArg.startsWith("'") && rawArg.endsWith("'"))) {
    return rawArg.slice(1, -1);
  }
  return rawArg;
}

/**
 * Per-bot isolated Computer Agent runtime.
 * Authenticates every control call with its per-bot derived HMAC token and enforces egress policy.
 * Supports safe in-process simulation (default), OS-jailed subprocess execution (`bwrap` / `sandbox-exec`),
 * hardened gVisor (`runsc`) Docker container execution, and Firecracker/Kata & Apple Virtualization hypervisor modes.
 */
export class ComputerAgentRuntime {
  private readonly computerToken: string;
  private egressPolicy: EgressPolicyConfig;
  private readonly executionMode: ComputerExecutionMode;
  private readonly sandboxDir?: string;
  private readonly enableLiveFetch: boolean;
  private readonly allowUnsandboxedSubprocess: boolean;
  private readonly containerImage: string;
  private readonly kataContainerId?: string;
  private readonly enableLiveBrowser: boolean;
  private readonly cdpEndpoint?: string;
  private readonly browserIdleTimeoutMs: number;
  private readonly osJailDetector: () => OsJailDetection;
  private readonly gvisorDetector: () => GvisorDockerDetection;
  private readonly firecrackerKataDetector: () => FirecrackerKataDetection;
  private readonly appleVirtDetector: () => AppleVirtDetection;
  private readonly spawnSyncImpl: SpawnSyncFn;
  private readonly hasCustomSpawnSync: boolean;
  private readonly hasCustomFetch: boolean;
  private readonly fetchImpl: typeof fetch;
  private readonly dnsLookupImpl?: DnsLookupFn;
  private readonly playwrightLoader?: () => Promise<PlaywrightModuleLike | undefined>;
  private currentCwd: string;
  private activeBrowser?: PlaywrightBrowserLike;
  private activeBrowserOwned = false;
  private activeContext?: PlaywrightContextLike;
  private activePage?: PlaywrightPageLike;
  private activeBackend?: string;
  private browserIdleTimer?: ReturnType<typeof setTimeout>;
  private egressProxyServer?: EgressFilterProxyServer;
  private readonly activeProcesses = new Set<ChildProcess>();
  private currentPage: BrowserPageState = {
    url: 'about:blank',
    title: 'New Isolated Sandbox Tab',
    lastUpdatedAt: new Date().toISOString(),
    trust: 'internal',
    simulated: true,
    previewLines: ['Isolated per-bot sandbox ready.', 'Zero ambient credentials · IMDS blocked · Egress filtered.'],
  };
  private readonly terminalHistory: TerminalEntry[] = [];
  private readonly persistentTerminals = new Map<string, InternalComputerTerminal>();
  private readonly activityLog: ComputerActivityEntry[] = [];
  private static readonly MAX_ACTIVITY_ENTRIES = 500;
  private static readonly MAX_PERSISTENT_TERMINALS = 8;
  private static readonly MAX_PERSISTENT_BUFFER_BYTES = 128 * 1024;

  constructor(
    computerToken: string,
    initialPolicy: EgressPolicyConfig = { mode: 'deny_all', allowlistHosts: [] },
    options: ComputerAgentOptions = {},
  ) {
    this.computerToken = computerToken;
    this.egressPolicy = initialPolicy;
    this.executionMode = options.executionMode ?? 'simulated';
    this.sandboxDir = options.sandboxDir;
    this.currentCwd = options.sandboxDir ? resolve(options.sandboxDir) : '/workspace';
    this.enableLiveFetch = Boolean(options.enableLiveFetch);
    this.allowUnsandboxedSubprocess = Boolean(options.allowUnsandboxedSubprocess);
    this.containerImage = options.containerImage ?? 'alpine:3.20';
    this.kataContainerId = options.kataContainerId ?? process.env.GRANTBOUND_KATA_CONTAINER_ID;
    this.enableLiveBrowser = Boolean(options.enableLiveBrowser);
    this.cdpEndpoint = options.cdpEndpoint;
    this.browserIdleTimeoutMs = options.browserIdleTimeoutMs ?? 5 * 60_000;
    this.egressProxyServer = options.egressProxyServer;
    this.hasCustomSpawnSync = Boolean(options.spawnSyncImpl);
    this.hasCustomFetch = Boolean(options.fetchImpl);
    this.spawnSyncImpl = options.spawnSyncImpl ?? spawnSync;
    this.osJailDetector = options.osJailDetector ?? (() => detectOsJail(process.platform, this.spawnSyncImpl));
    this.gvisorDetector = options.gvisorDetector ?? (() => detectGvisorDocker(this.spawnSyncImpl));
    this.firecrackerKataDetector =
      options.firecrackerKataDetector ?? (() => detectFirecrackerKata(process.platform, this.spawnSyncImpl));
    this.appleVirtDetector =
      options.appleVirtDetector ??
      (() =>
        detectAppleVirt({
          vmName: options.appleVirtVmName,
          helperPath: options.appleVirtHelperPath,
          spawnFn: this.spawnSyncImpl,
        }));
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.dnsLookupImpl = options.dnsLookupImpl;
    this.playwrightLoader = options.playwrightLoader;
  }

  getExecutionMode(): ComputerExecutionMode {
    return this.executionMode;
  }

  private pushActivity(entry: ComputerActivityEntry): void {
    this.activityLog.push(entry);
    if (this.activityLog.length > ComputerAgentRuntime.MAX_ACTIVITY_ENTRIES) {
      this.activityLog.splice(0, this.activityLog.length - ComputerAgentRuntime.MAX_ACTIVITY_ENTRIES);
    }
  }

  verifyToken(provided: string): boolean {
    const providedBuf = Buffer.from(provided, 'utf8');
    const expectedBuf = Buffer.from(this.computerToken, 'utf8');
    if (providedBuf.byteLength !== expectedBuf.byteLength) return false;
    return timingSafeEqual(providedBuf, expectedBuf);
  }

  setEgressPolicy(token: string, policy: EgressPolicyConfig): void {
    if (!this.verifyToken(token)) throw new Error('COMPUTER_AUTH_DENIED');
    this.egressPolicy = policy;
    this.egressProxyServer?.setPolicy(policy);
    this.pushActivity({
      at: new Date().toISOString(),
      kind: 'policy_updated',
      summary: `Egress policy set to ${policy.mode} (${policy.allowlistHosts.join(', ') || 'none'})`,
    });
  }

  private async ensureEgressProxyStarted(): Promise<string> {
    if (!this.egressProxyServer) {
      this.egressProxyServer = new EgressFilterProxyServer({
        getPolicy: () => this.egressPolicy,
        dnsLookup: this.dnsLookupImpl,
        onAudit: (ev) => {
          if (!ev.decision.allowed) {
            this.pushActivity({
              at: ev.at,
              kind: 'egress_blocked',
              summary: `Proxy blocked ${ev.method} ${ev.targetUrl} (${ev.decision.reason})`,
            });
          }
        },
      });
    }
    return this.egressProxyServer.start();
  }

  /**
   * Starts a local loopback `EgressFilterProxyServer` bound to `127.0.0.1:0` wired to this agent's live egress policy.
   */
  async startEgressProxy(token: string): Promise<string> {
    if (!this.verifyToken(token)) throw new Error('COMPUTER_AUTH_DENIED');
    return this.ensureEgressProxyStarted();
  }

  getEgressProxyUrl(token: string): string | undefined {
    if (!this.verifyToken(token)) throw new Error('COMPUTER_AUTH_DENIED');
    return this.egressProxyServer?.proxyUrl;
  }

  getCwd(token: string): string {
    if (!this.verifyToken(token)) throw new Error('COMPUTER_AUTH_DENIED');
    return this.currentCwd;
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

  private clearBrowserIdleTimer(): void {
    if (this.browserIdleTimer) {
      clearTimeout(this.browserIdleTimer);
      this.browserIdleTimer = undefined;
    }
  }

  private touchBrowserIdleTimer(): void {
    this.clearBrowserIdleTimer();
    if (this.browserIdleTimeoutMs > 0 && this.activePage) {
      this.browserIdleTimer = setTimeout(() => {
        void this.close();
      }, this.browserIdleTimeoutMs);
      this.browserIdleTimer.unref?.();
    }
  }

  private async loadPlaywrightModule(): Promise<PlaywrightModuleLike | undefined> {
    if (this.playwrightLoader) {
      return this.playwrightLoader();
    }
    for (const pkg of ['playwright', 'playwright-core']) {
      try {
        const mod = (await import(pkg)) as unknown as PlaywrightModuleLike;
        if (mod?.chromium) return mod;
      } catch {
        // try next package
      }
    }
    return undefined;
  }

  private async ensureLiveBrowserPage(): Promise<{ page: PlaywrightPageLike; backend: string }> {
    if (this.activePage && this.activeBackend) {
      this.touchBrowserIdleTimer();
      return { page: this.activePage, backend: this.activeBackend };
    }

    const endpoint = this.cdpEndpoint ?? process.env.GRANTBOUND_CDP_ENDPOINT;

    // 0. Validate CDP endpoint against SSRF (loopback-only unless egressPolicy.allowPrivateTargets is explicitly set; IMDS always blocked)
    if (endpoint) {
      let parsedCdp: URL;
      try {
        parsedCdp = new URL(endpoint);
      } catch {
        throw new Error('LIVE_BROWSER_UNAVAILABLE: Invalid CDP endpoint URL.');
      }
      if (!['http:', 'https:', 'ws:', 'wss:'].includes(parsedCdp.protocol)) {
        throw new Error(`LIVE_BROWSER_UNAVAILABLE: Unsupported CDP endpoint protocol "${parsedCdp.protocol}".`);
      }
      const cdpHost = parsedCdp.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
      const isLoopbackCdp = cdpHost === '127.0.0.1' || cdpHost === 'localhost' || cdpHost === '::1';
      const isImdsCdp = cdpHost === '169.254.169.254' || cdpHost === '169.254.170.2' || cdpHost === 'metadata.google.internal' || cdpHost === 'metadata.goog' || cdpHost.startsWith('169.254.');
      if (isImdsCdp || (!isLoopbackCdp && !this.egressPolicy.allowPrivateTargets)) {
        throw new Error(`LIVE_BROWSER_UNAVAILABLE: CDP endpoint host "${cdpHost}" is blocked by SSRF policy.`);
      }
    }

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
    const pw = await this.loadPlaywrightModule();
    if (!pw?.chromium) {
      throw new Error(
        'LIVE_BROWSER_UNAVAILABLE: Neither Playwright nor a controllable CDP browser driver is installed/reachable.',
      );
    }

    let browser: PlaywrightBrowserLike | undefined;
    let shouldOwnBrowser = false;
    let context: PlaywrightContextLike | undefined;
    let page: PlaywrightPageLike | undefined;
    try {
      if (endpoint) {
        browser = await pw.chromium.connectOverCDP(endpoint, { timeout: 5_000 });
      } else {
        // Route ALL Chromium egress (HTTP/HTTPS, WebSockets, subresources, DNS) through the
        // per-computer EgressFilterProxyServer and disable WebRTC UDP leaks.
        // Only enable --no-sandbox when explicitly opted in for container environments.
        const proxyUrl = await this.ensureEgressProxyStarted();
        const launchArgs = [
          '--disable-dev-shm-usage',
          `--proxy-server=${proxyUrl}`,
          '--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1 , EXCLUDE localhost',
          '--disable-webrtc',
          '--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
        ];
        if (process.env.GRANTBOUND_BROWSER_NO_SANDBOX === 'true') {
          launchArgs.unshift('--no-sandbox');
        }
        browser = await pw.chromium.launch({
          headless: true,
          args: launchArgs,
          timeout: 10_000,
        });
        shouldOwnBrowser = true;
      }

      context = browser.newContext ? await browser.newContext() : undefined;
      page = context
        ? await context.newPage()
        : browser.newPage
          ? await browser.newPage()
          : await browser.contexts?.()[0]?.newPage();
      if (!page) {
        throw new Error('LIVE_BROWSER_UNAVAILABLE: Browser driver did not yield a controllable page.');
      }

      // Install egress filter on every navigation, redirect, and subresource fetch
      if (typeof page.route === 'function') {
        await page.route('**/*', async (route) => {
          const reqUrl = route.request().url();
          if (reqUrl === 'about:blank') {
            await route.continue();
            return;
          }
          const decision = await evaluateEgressUrlWithDns(reqUrl, this.egressPolicy, {
            dnsLookup: this.dnsLookupImpl,
          });
          if (!decision.allowed) {
            this.pushActivity({
              at: new Date().toISOString(),
              kind: 'egress_blocked',
              summary: `Browser route blocked ${reqUrl} (${decision.reason})`,
            });
            await route.abort('blockedbyclient');
            return;
          }
          await route.continue();
        });
      }

      const backend = endpoint ? 'cdp-playwright' : 'playwright-chromium';
      this.activeBrowser = browser;
      this.activeBrowserOwned = shouldOwnBrowser;
      this.activeContext = context;
      this.activePage = page;
      this.activeBackend = backend;
      this.touchBrowserIdleTimer();
      return { page, backend };
    } catch (err) {
      await page?.close().catch(() => undefined);
      await context?.close().catch(() => undefined);
      if (shouldOwnBrowser && browser) {
        await browser.close().catch(() => undefined);
      }
      if (err instanceof Error && err.message.startsWith('LIVE_BROWSER_UNAVAILABLE')) {
        throw err;
      }
      throw new Error(
        `LIVE_BROWSER_UNAVAILABLE: Live browser launch failed (${err instanceof Error ? err.message : String(err)}).`,
      );
    }
  }

  private async readLivePageState(page: PlaywrightPageLike, fallbackUrl: string, backend: string): Promise<BrowserPageState> {
    const currentUrl = (typeof page.url === 'function' ? page.url() : undefined) || fallbackUrl;
    const title = ((await page.title()) || currentUrl).slice(0, 120);
    const rawText = await page.evaluate(() => {
      const doc = (globalThis as { document?: { body?: { innerText?: string } } }).document;
      return doc?.body?.innerText ?? '';
    });
    const textPreview = String(rawText).replace(/\s+/g, ' ').trim().slice(0, 400);
    const trust = this.egressPolicy.mode === 'internal_only' ? 'internal' : 'untrusted';
    return {
      url: currentUrl,
      title,
      lastUpdatedAt: new Date().toISOString(),
      trust,
      simulated: false,
      previewLines: [
        `[${backend}] ${currentUrl}`,
        textPreview || '(empty rendered page)',
        `Trust level: ${trust === 'untrusted' ? 'UNTRUSTED (arms Priority-50 Guardrail)' : 'INTERNAL'}`,
      ],
    };
  }

  private async navigateViaLiveBrowser(url: string): Promise<{ pageState: BrowserPageState; backend: string }> {
    const { page, backend } = await this.ensureLiveBrowserPage();
    try {
      await page.goto(url, { waitUntil: 'domcontentloaded', timeout: 15_000 });
      const pageState = await this.readLivePageState(page, url, backend);
      this.touchBrowserIdleTimer();
      return { pageState, backend };
    } catch (err) {
      if (err instanceof Error && err.message.startsWith('LIVE_BROWSER_UNAVAILABLE')) {
        throw err;
      }
      throw new Error(
        `LIVE_BROWSER_UNAVAILABLE: Live browser navigation failed (${err instanceof Error ? err.message : String(err)}).`,
      );
    }
  }

  async navigateAsync(token: string, url: string): Promise<{ decision: EgressDecision; page?: BrowserPageState }> {
    if (!this.enableLiveBrowser && !this.enableLiveFetch) {
      return this.navigate(token, url);
    }
    if (!this.verifyToken(token)) throw new Error('COMPUTER_AUTH_DENIED');
    const decision = await evaluateEgressUrlWithDns(url, this.egressPolicy, {
      dnsLookup: this.dnsLookupImpl,
    });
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
      const { pageState, backend } = await this.navigateViaLiveBrowser(url);
      this.currentPage = pageState;
      this.pushActivity({
        at: this.currentPage.lastUpdatedAt,
        kind: 'navigate',
        summary: `Navigated to ${url} [${trust}, ${backend}]`,
      });
      return { decision, page: this.currentPage };
    }

    let title = `Sandbox View: ${decision.host}`;
    let previewLines: string[];
    let simulated = false;
    try {
      const pinnedIp = decision.resolvedIps?.[0];
      const res =
        !this.hasCustomFetch && pinnedIp
          ? await pinnedEgressFetch(url, pinnedIp, {
              headers: { 'User-Agent': 'GrantboundWorkforceSandbox/1.0' },
              signal: AbortSignal.timeout(10_000),
              timeoutMs: 10_000,
            })
          : await this.fetchImpl(url, {
              method: 'GET',
              redirect: 'error',
              signal: AbortSignal.timeout(10_000),
              headers: { 'User-Agent': 'GrantboundWorkforceSandbox/1.0' },
            });
      // Bound response body read to 256 KiB to prevent OOM on giant upstream payloads
      const MAX_FETCH_BYTES = 256 * 1024;
      let rawText = '';
      if (res.body) {
        const reader = res.body.getReader();
        const chunks: Uint8Array[] = [];
        let totalBytes = 0;
        try {
          while (totalBytes < MAX_FETCH_BYTES) {
            const { done, value } = await reader.read();
            if (done) break;
            if (value) {
              const remaining = MAX_FETCH_BYTES - totalBytes;
              const slice = value.byteLength > remaining ? value.subarray(0, remaining) : value;
              chunks.push(slice);
              totalBytes += slice.byteLength;
              if (totalBytes >= MAX_FETCH_BYTES) {
                await reader.cancel().catch(() => {});
                break;
              }
            }
          }
        } finally {
          reader.releaseLock();
        }
        rawText = Buffer.concat(chunks).toString('utf8');
      } else {
        rawText = await res.text();
      }
      const raw = rawText.slice(0, 8192);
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

  /**
   * Clicks an element by CSS selector or visible text on the active browser page.
   */
  async clickAsync(token: string, selectorOrText: string): Promise<BrowserActionResult> {
    if (!this.verifyToken(token)) throw new Error('COMPUTER_AUTH_DENIED');

    if (this.activePage && this.activeBackend) {
      this.touchBrowserIdleTimer();
      let clicked = false;
      if (typeof this.activePage.click === 'function') {
        try {
          await this.activePage.click(selectorOrText, { timeout: 5_000 });
          clicked = true;
        } catch (err) {
          if (typeof this.activePage.getByText !== 'function') {
            throw err;
          }
        }
      }
      if (!clicked && typeof this.activePage.getByText === 'function') {
        await this.activePage.getByText(selectorOrText).first().click({ timeout: 5_000 });
        clicked = true;
      }
      if (!clicked) {
        throw new Error('LIVE_BROWSER_UNAVAILABLE: Active page does not support click operations.');
      }
      this.currentPage = await this.readLivePageState(this.activePage, this.currentPage.url, this.activeBackend);
      this.pushActivity({
        at: this.currentPage.lastUpdatedAt,
        kind: 'browser_action',
        summary: `Clicked "${selectorOrText.slice(0, 60)}"`,
      });
      return { ok: true, page: this.currentPage, simulated: false };
    }

    if (this.enableLiveBrowser) {
      throw new Error('LIVE_BROWSER_UNAVAILABLE: No active live browser session. Call navigateAsync first.');
    }

    const now = new Date().toISOString();
    const prev = this.currentPage.previewLines ?? [];
    this.currentPage = {
      ...this.currentPage,
      lastUpdatedAt: now,
      simulated: true,
      previewLines: [...prev.slice(-6), `[Simulated Click] ${selectorOrText}`],
    };
    this.pushActivity({
      at: now,
      kind: 'browser_action',
      summary: `Clicked "${selectorOrText.slice(0, 60)}" (sim)`,
    });
    return { ok: true, page: this.currentPage, simulated: true };
  }

  /**
   * Types text into an input matched by `selector` on the active browser page.
   */
  async typeAsync(token: string, selector: string, text: string): Promise<BrowserActionResult> {
    if (!this.verifyToken(token)) throw new Error('COMPUTER_AUTH_DENIED');

    if (this.activePage && this.activeBackend) {
      this.touchBrowserIdleTimer();
      if (typeof this.activePage.fill === 'function') {
        await this.activePage.fill(selector, text, { timeout: 5_000 });
      } else if (typeof this.activePage.type === 'function') {
        await this.activePage.type(selector, text, { timeout: 5_000 });
      } else {
        throw new Error('LIVE_BROWSER_UNAVAILABLE: Active page does not support fill/type operations.');
      }
      this.currentPage = await this.readLivePageState(this.activePage, this.currentPage.url, this.activeBackend);
      this.pushActivity({
        at: this.currentPage.lastUpdatedAt,
        kind: 'browser_action',
        summary: `Typed ${text.length} chars into "${selector.slice(0, 60)}"`,
      });
      return { ok: true, page: this.currentPage, simulated: false };
    }

    if (this.enableLiveBrowser) {
      throw new Error('LIVE_BROWSER_UNAVAILABLE: No active live browser session. Call navigateAsync first.');
    }

    const now = new Date().toISOString();
    const prev = this.currentPage.previewLines ?? [];
    this.currentPage = {
      ...this.currentPage,
      lastUpdatedAt: now,
      simulated: true,
      previewLines: [...prev.slice(-6), `[Simulated Type] ${selector} (${text.length} chars)`],
    };
    this.pushActivity({
      at: now,
      kind: 'browser_action',
      summary: `Typed ${text.length} chars into "${selector.slice(0, 60)}" (sim)`,
    });
    return { ok: true, page: this.currentPage, simulated: true };
  }

  /**
   * Captures a base64 PNG screenshot when a live Playwright page is active,
   * or returns a clean base64 SVG snapshot in simulated mode.
   */
  async screenshotAsync(token: string): Promise<BrowserScreenshotResult> {
    if (!this.verifyToken(token)) throw new Error('COMPUTER_AUTH_DENIED');

    if (this.activePage && typeof this.activePage.screenshot === 'function') {
      this.touchBrowserIdleTimer();
      const raw = await this.activePage.screenshot({ type: 'png' });
      const dataBase64 = Buffer.from(raw).toString('base64');
      this.pushActivity({
        at: new Date().toISOString(),
        kind: 'browser_action',
        summary: `Captured PNG screenshot (${dataBase64.length} b64 chars)`,
      });
      return { mimeType: 'image/png', dataBase64, page: this.currentPage, simulated: false };
    }

    if (this.enableLiveBrowser) {
      throw new Error('LIVE_BROWSER_UNAVAILABLE: No active live browser session. Call navigateAsync first.');
    }

    const svg = renderSimulatedSvgSnapshot(this.currentPage);
    const dataBase64 = Buffer.from(svg, 'utf8').toString('base64');
    this.pushActivity({
      at: new Date().toISOString(),
      kind: 'browser_action',
      summary: 'Captured simulated SVG snapshot',
    });
    return { mimeType: 'image/svg+xml', dataBase64, page: this.currentPage, simulated: true };
  }

  /**
   * Closes the active live Playwright browser session (page, context, and owned browser) and clears idle timers.
   */
  async close(): Promise<void> {
    this.clearBrowserIdleTimer();
    const page = this.activePage;
    const context = this.activeContext;
    const browser = this.activeBrowser;
    const owned = this.activeBrowserOwned;

    this.activePage = undefined;
    this.activeContext = undefined;
    this.activeBrowser = undefined;
    this.activeBrowserOwned = false;
    this.activeBackend = undefined;

    await page?.close().catch(() => undefined);
    await context?.close().catch(() => undefined);
    if (owned && browser) {
      await browser.close().catch(() => undefined);
    }
  }

  /**
   * Cleanly disposes all runtime resources: live browser sessions, local egress proxy server, and active child processes.
   */
  async dispose(): Promise<void> {
    await this.close();
    await this.closeAllTerminals().catch(() => undefined);
    if (this.egressProxyServer) {
      await this.egressProxyServer.stop().catch(() => undefined);
    }
    for (const proc of [...this.activeProcesses]) {
      try {
        if (!proc.killed) {
          proc.kill('SIGKILL');
        }
      } catch {
        // ignore kill failures
      }
    }
    this.activeProcesses.clear();
  }

  private resolveSandboxedCwd(target: string): { ok: true; nextCwd: string } | { ok: false; error: string } {
    const root = this.sandboxDir ? resolve(this.sandboxDir) : '/workspace';
    if (!target || target === '~') {
      return { ok: true, nextCwd: root };
    }
    if (this.sandboxDir) {
      const candidate = resolve(this.currentCwd, target);
      const rel = relative(root, candidate);
      if (rel.startsWith('..') || isAbsolute(rel)) {
        return { ok: false, error: `cd: permission denied outside sandbox root (${target})` };
      }
      if (!this.hasCustomSpawnSync && existsSync(root)) {
        try {
          if (!statSync(candidate).isDirectory()) {
            return { ok: false, error: `cd: not a directory: ${target}` };
          }
          const realRoot = realpathSync(root);
          const realCandidate = realpathSync(candidate);
          const realRel = relative(realRoot, realCandidate);
          if (realRel.startsWith('..') || isAbsolute(realRel)) {
            return { ok: false, error: `cd: permission denied outside sandbox root (symlink escape: ${target})` };
          }
          return { ok: true, nextCwd: realCandidate };
        } catch {
          return { ok: false, error: `cd: no such file or directory: ${target}` };
        }
      }
      return { ok: true, nextCwd: candidate };
    }

    const candidate = posix.resolve(this.currentCwd, target);
    const rel = posix.relative(root, candidate);
    if (rel.startsWith('..') || posix.isAbsolute(rel)) {
      return { ok: false, error: `cd: permission denied outside sandbox root (${target})` };
    }
    return { ok: true, nextCwd: candidate };
  }

  private containerWorkdir(): string {
    if (!this.sandboxDir) return '/workspace';
    const root = resolve(this.sandboxDir);
    const rel = relative(root, this.currentCwd);
    if (!rel || rel === '.') return '/workspace';
    const posixRel = rel.split('\\').join('/');
    return posix.join('/workspace', posixRel);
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

    const cdTarget = parseStandaloneCdTarget(trimmed);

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
      if (cdTarget !== undefined) {
        const resolved = this.resolveSandboxedCwd(cdTarget);
        if (!resolved.ok) {
          output = resolved.error;
          exitCode = 1;
        } else {
          this.currentCwd = resolved.nextCwd;
          output = this.containerWorkdir();
          exitCode = 0;
        }
      } else {
        const args = buildGvisorDockerArgs(
          this.sandboxDir,
          trimmed,
          this.containerImage,
          cleanEnv,
          this.containerWorkdir(),
        );
        const res = this.spawnSyncImpl(gvisor.dockerPath ?? 'docker', args, {
          cwd: this.currentCwd,
          env: cleanEnv,
          encoding: 'utf8',
          timeout: 20_000,
          maxBuffer: 512 * 1024,
        });
        const stdout = res.stdout ?? '';
        const stderr = res.stderr ?? '';
        output = `${stdout}${stderr ? (stdout ? '\n' : '') + stderr : ''}`.trim() || '(no output)';
        exitCode = typeof res.status === 'number' ? res.status : res.error ? 1 : 0;
      }
    } else if (this.executionMode === 'firecracker-kata') {
      if (!this.sandboxDir) {
        throw new Error('SANDBOX_DIR_REQUIRED: firecracker-kata execution requires sandboxDir.');
      }
      const kata = this.firecrackerKataDetector();
      if (!kata.available) {
        throw new Error(
          `HYPERVISOR_SANDBOX_UNAVAILABLE: ${kata.reason ?? 'Firecracker/Kata microVM runtime is required.'}`,
        );
      }
      simulated = false;
      if (cdTarget !== undefined) {
        const resolved = this.resolveSandboxedCwd(cdTarget);
        if (!resolved.ok) {
          output = resolved.error;
          exitCode = 1;
        } else {
          this.currentCwd = resolved.nextCwd;
          output = this.containerWorkdir();
          exitCode = 0;
        }
      } else if (kata.mechanism === 'docker-kata') {
        const args = buildFirecrackerKataDockerArgs(
          this.sandboxDir,
          trimmed,
          this.containerImage,
          cleanEnv,
          kata.runtimeName ?? 'kata',
          this.containerWorkdir(),
        );
        const res = this.spawnSyncImpl(kata.dockerPath ?? 'docker', args, {
          cwd: this.currentCwd,
          env: cleanEnv,
          encoding: 'utf8',
          timeout: 20_000,
          maxBuffer: 512 * 1024,
        });
        const stdout = res.stdout ?? '';
        const stderr = res.stderr ?? '';
        output = `${stdout}${stderr ? (stdout ? '\n' : '') + stderr : ''}`.trim() || '(no output)';
        exitCode = typeof res.status === 'number' ? res.status : res.error ? 1 : 0;
      } else if (kata.mechanism === 'kata-runtime' && this.kataContainerId) {
        const res = this.spawnSyncImpl(
          kata.binaryPath ?? 'kata-runtime',
          ['exec', '--cwd', this.containerWorkdir(), this.kataContainerId, '/bin/sh', '-c', wrapWithPosixUlimit(trimmed)],
          {
            cwd: this.currentCwd,
            env: cleanEnv,
            encoding: 'utf8',
            timeout: 20_000,
            maxBuffer: 512 * 1024,
          },
        );
        const stdout = res.stdout ?? '';
        const stderr = res.stderr ?? '';
        output = `${stdout}${stderr ? (stdout ? '\n' : '') + stderr : ''}`.trim() || '(no output)';
        exitCode = typeof res.status === 'number' ? res.status : res.error ? 1 : 0;
      } else {
        throw new Error(
          'HYPERVISOR_SANDBOX_UNAVAILABLE: kata-runtime requires either Docker Kata runtime or a configured GRANTBOUND_KATA_CONTAINER_ID.',
        );
      }
    } else if (this.executionMode === 'apple-virt-arm64') {
      if (!this.sandboxDir) {
        throw new Error('SANDBOX_DIR_REQUIRED: apple-virt-arm64 execution requires sandboxDir.');
      }
      const av = this.appleVirtDetector();
      if (!av.available) {
        throw new Error(
          `HYPERVISOR_SANDBOX_UNAVAILABLE: ${av.reason ?? 'Apple Silicon Virtualization (tart/vfkit) is required.'}`,
        );
      }
      simulated = false;
      if (cdTarget !== undefined) {
        const resolved = this.resolveSandboxedCwd(cdTarget);
        if (!resolved.ok) {
          output = resolved.error;
          exitCode = 1;
        } else {
          this.currentCwd = resolved.nextCwd;
          output = this.currentCwd;
          exitCode = 0;
        }
      } else if (av.mechanism === 'tart' && av.vmName) {
        const res = this.spawnSyncImpl(
          av.binaryPath ?? 'tart',
          ['exec', av.vmName, '/bin/sh', '-c', wrapWithPosixUlimit(trimmed)],
          {
            cwd: this.currentCwd,
            env: cleanEnv,
            encoding: 'utf8',
            timeout: 20_000,
            maxBuffer: 512 * 1024,
          },
        );
        const stdout = res.stdout ?? '';
        const stderr = res.stderr ?? '';
        output = `${stdout}${stderr ? (stdout ? '\n' : '') + stderr : ''}`.trim() || '(no output)';
        exitCode = typeof res.status === 'number' ? res.status : res.error ? 1 : 0;
      } else if (av.mechanism === 'vfkit-helper' && av.binaryPath) {
        const res = this.spawnSyncImpl(
          av.binaryPath,
          ['--sandbox-dir', resolve(this.sandboxDir), '--cwd', this.currentCwd, '--', '/bin/sh', '-c', wrapWithPosixUlimit(trimmed)],
          {
            cwd: this.currentCwd,
            env: cleanEnv,
            encoding: 'utf8',
            timeout: 20_000,
            maxBuffer: 512 * 1024,
          },
        );
        const stdout = res.stdout ?? '';
        const stderr = res.stderr ?? '';
        output = `${stdout}${stderr ? (stdout ? '\n' : '') + stderr : ''}`.trim() || '(no output)';
        exitCode = typeof res.status === 'number' ? res.status : res.error ? 1 : 0;
      } else {
        throw new Error(
          'HYPERVISOR_SANDBOX_UNAVAILABLE: Apple Virtualization requires tart with a configured VM or a vfkit helper binary.',
        );
      }
    } else if (this.executionMode === 'subprocess') {
      if (!this.sandboxDir) {
        throw new Error('OS_SANDBOX_DIR_REQUIRED: subprocess execution requires sandboxDir.');
      }
      const jail = this.osJailDetector();
      if (!jail.available && !this.allowUnsandboxedSubprocess) {
        throw new Error(
          `OS_SANDBOX_UNAVAILABLE: Neither Linux bwrap nor macOS sandbox-exec is available (${jail.reason ?? 'no OS jail detected'}). Install bubblewrap or explicitly pass allowUnsandboxedSubprocess: true.`,
        );
      }
      simulated = false;
      if (cdTarget !== undefined) {
        const resolved = this.resolveSandboxedCwd(cdTarget);
        if (!resolved.ok) {
          output = resolved.error;
          exitCode = 1;
        } else {
          this.currentCwd = resolved.nextCwd;
          output = this.currentCwd;
          exitCode = 0;
        }
      } else {
        let res: SpawnSyncReturns<string>;
        if (jail.available && jail.mechanism === 'bwrap') {
          const args = buildBwrapArgs(this.sandboxDir, trimmed, existsSync('/lib64'), this.currentCwd);
          res = this.spawnSyncImpl(jail.binaryPath ?? 'bwrap', args, {
            cwd: this.currentCwd,
            env: cleanEnv,
            encoding: 'utf8',
            timeout: 15_000,
            maxBuffer: 512 * 1024,
          });
        } else if (jail.available && jail.mechanism === 'sandbox-exec') {
          const profile = buildMacOsSbplProfile(this.sandboxDir);
          res = this.spawnSyncImpl(
            jail.binaryPath ?? 'sandbox-exec',
            ['-p', profile, '/bin/sh', '-c', wrapWithPosixUlimit(trimmed)],
            {
              cwd: this.currentCwd,
              env: cleanEnv,
              encoding: 'utf8',
              timeout: 15_000,
              maxBuffer: 512 * 1024,
            },
          );
        } else {
          res = this.spawnSyncImpl('/bin/sh', ['-c', wrapWithPosixUlimit(trimmed)], {
            cwd: this.currentCwd,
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
      }
    } else if (cdTarget !== undefined) {
      const resolved = this.resolveSandboxedCwd(cdTarget);
      if (!resolved.ok) {
        output = resolved.error;
        exitCode = 1;
      } else {
        this.currentCwd = resolved.nextCwd;
        output = this.currentCwd;
        exitCode = 0;
      }
    } else if (trimmed === 'pwd') {
      output = this.currentCwd;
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
      cwd: this.currentCwd,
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

  private summarizePersistentTerminal(term: InternalComputerTerminal): ComputerTerminalSummary {
    return {
      id: term.id,
      title: term.title,
      kind: term.kind,
      cwd: term.cwd,
      status: term.status,
      exitCode: term.exitCode,
      simulated: term.simulated,
      totalBytes: term.totalBytes,
      createdAt: term.createdAt,
    };
  }

  private buildPersistentOutput(
    term: InternalComputerTerminal,
    opts: { offset?: number; tailChars?: number; stripAnsi?: boolean } = {},
  ): ComputerTerminalOutput {
    const ringStart = Math.max(0, term.totalBytes - term.rawBuffer.byteLength);
    let truncated = false;
    let slice: Buffer;
    if (typeof opts.offset === 'number' && Number.isFinite(opts.offset) && opts.offset >= 0) {
      const reqOffset = Math.floor(opts.offset);
      if (reqOffset >= term.totalBytes) {
        slice = Buffer.alloc(0);
      } else if (reqOffset < ringStart) {
        truncated = true;
        slice = term.rawBuffer;
      } else {
        slice = term.rawBuffer.subarray(reqOffset - ringStart);
      }
    } else {
      truncated = ringStart > 0;
      slice = term.rawBuffer;
    }
    let output = slice.toString('utf8');
    if (opts.stripAnsi !== false) {
      output = stripComputerTerminalAnsi(output);
    }
    const maxChars = typeof opts.tailChars === 'number' && Number.isFinite(opts.tailChars) && opts.tailChars > 0
      ? Math.floor(opts.tailChars)
      : (opts.offset === undefined ? 16_000 : undefined);
    if (maxChars !== undefined && output.length > maxChars) {
      truncated = true;
      output = output.slice(-maxChars);
    }
    return {
      id: term.id,
      title: term.title,
      kind: term.kind,
      cwd: term.cwd,
      status: term.status,
      exitCode: term.exitCode,
      simulated: term.simulated,
      output,
      nextOffset: term.totalBytes,
      totalBytes: term.totalBytes,
      createdAt: term.createdAt,
      truncated,
    };
  }

  private appendPersistentChunk(term: InternalComputerTerminal, text: string): void {
    if (!text) return;
    const chunkBuf = Buffer.from(text, 'utf8');
    term.totalBytes += chunkBuf.byteLength;
    const combined = Buffer.concat([term.rawBuffer, chunkBuf]);
    term.rawBuffer = combined.byteLength > ComputerAgentRuntime.MAX_PERSISTENT_BUFFER_BYTES
      ? Buffer.from(combined.subarray(combined.byteLength - ComputerAgentRuntime.MAX_PERSISTENT_BUFFER_BYTES))
      : combined;
    for (const listener of [...term.dataListeners]) {
      listener();
    }
  }

  private async waitForPersistentOutput(
    term: InternalComputerTerminal,
    offset: number,
    waitMs = 1500,
    idleMs = 250,
  ): Promise<void> {
    const clampedWait = Math.max(0, Math.min(30_000, Math.floor(waitMs)));
    const clampedIdle = Math.max(50, Math.min(5_000, Math.floor(idleMs)));
    if (clampedWait <= 0 || term.status !== 'running' || term.simulated) return;

    await new Promise<void>((resolveWait) => {
      let done = false;
      let idleTimer: ReturnType<typeof setTimeout> | undefined;
      let maxTimer: ReturnType<typeof setTimeout> | undefined;

      const finish = () => {
        if (done) return;
        done = true;
        if (idleTimer) clearTimeout(idleTimer);
        if (maxTimer) clearTimeout(maxTimer);
        term.dataListeners.delete(onData);
        term.exitListeners.delete(finish);
        resolveWait();
      };

      const bumpIdle = () => {
        if (idleTimer) clearTimeout(idleTimer);
        idleTimer = setTimeout(finish, clampedIdle);
        idleTimer.unref?.();
      };

      const onData = () => bumpIdle();
      term.dataListeners.add(onData);
      term.exitListeners.add(finish);

      maxTimer = setTimeout(finish, clampedWait);
      maxTimer.unref?.();

      if (term.totalBytes > offset) {
        bumpIdle();
      }
    });
  }

  /**
   * Opens a persistent interactive terminal or REPL scoped strictly to this bot's isolated sandbox.
   * Ambient enterprise secrets are scrubbed before launch.
   */
  async openTerminal(
    token: string,
    opts: { kind?: ComputerTerminalKind; title?: string; cwd?: string; waitMs?: number } = {},
    ambientEnv: Record<string, string | undefined> = process.env,
  ): Promise<ComputerTerminalOutput> {
    if (!this.verifyToken(token)) throw new Error('COMPUTER_AUTH_DENIED');
    const runningCount = [...this.persistentTerminals.values()].filter((t) => t.status === 'running').length;
    if (runningCount >= ComputerAgentRuntime.MAX_PERSISTENT_TERMINALS) {
      throw new Error(`COMPUTER_TERMINAL_MAX_CONCURRENT:${ComputerAgentRuntime.MAX_PERSISTENT_TERMINALS}`);
    }
    const kind = resolveComputerTerminalKind(opts.kind);
    const id = `term_${randomUUID().slice(0, 12)}`;
    const title = opts.title?.trim() || `${COMPUTER_REPL_LABELS[kind]} ${this.persistentTerminals.size + 1}`;
    let termCwd = this.currentCwd;
    if (opts.cwd?.trim()) {
      const resolved = this.resolveSandboxedCwd(opts.cwd.trim());
      if (!resolved.ok) throw new Error(resolved.error);
      termCwd = resolved.nextCwd;
    }

    const cleanEnv: Record<string, string> = {
      ...scrubSandboxEnv(ambientEnv),
      TERM: 'xterm-256color',
      ...(kind === 'python' ? { PYTHONUNBUFFERED: '1' } : {}),
    };
    const argv = computerTerminalArgv(kind);

    let simulated = this.executionMode === 'simulated';
    let child: ChildProcess | undefined;

    if (!simulated) {
      if (!this.sandboxDir) {
        throw new Error(`OS_SANDBOX_DIR_REQUIRED: ${this.executionMode} persistent terminal requires sandboxDir.`);
      }
      if (this.executionMode === 'subprocess') {
        const jail = this.osJailDetector();
        if (!jail.available && !this.allowUnsandboxedSubprocess) {
          throw new Error(
            `OS_SANDBOX_UNAVAILABLE: Neither Linux bwrap nor macOS sandbox-exec is available (${jail.reason ?? 'no OS jail detected'}).`,
          );
        }
        if (jail.available && jail.mechanism === 'bwrap') {
          const containerCwd = this.sandboxDir
            ? (() => {
                const rel = relative(resolve(this.sandboxDir), termCwd);
                return !rel || rel === '.' ? '/workspace' : posix.join('/workspace', rel.split('\\').join('/'));
              })()
            : '/workspace';
          const bwrapArgs: string[] = [
            '--ro-bind', '/usr', '/usr',
            '--ro-bind', '/bin', '/bin',
            '--ro-bind', '/lib', '/lib',
            ...(existsSync('/lib64') ? ['--ro-bind', '/lib64', '/lib64'] : []),
            '--ro-bind', '/etc', '/etc',
            '--proc', '/proc',
            '--dev', '/dev',
            '--tmpfs', '/tmp',
            '--bind', resolve(this.sandboxDir), '/workspace',
            '--chdir', containerCwd,
            '--unshare-pid',
            ...(this.egressPolicy.mode === 'deny_all' ? ['--unshare-net'] : []),
            '--die-with-parent',
            '--new-session',
            '--',
            ...argv,
          ];
          child = spawn(jail.binaryPath ?? 'bwrap', bwrapArgs, { cwd: termCwd, env: cleanEnv, stdio: ['pipe', 'pipe', 'pipe'] });
        } else if (jail.available && jail.mechanism === 'sandbox-exec') {
          const profile = buildMacOsSbplProfile(this.sandboxDir);
          child = spawn(jail.binaryPath ?? 'sandbox-exec', ['-p', profile, ...argv], {
            cwd: termCwd,
            env: cleanEnv,
            stdio: ['pipe', 'pipe', 'pipe'],
          });
        } else {
          child = spawn(argv[0]!, argv.slice(1), {
            cwd: termCwd,
            env: cleanEnv,
            stdio: ['pipe', 'pipe', 'pipe'],
          });
        }
      } else if (this.executionMode === 'gvisor-docker') {
        const gvisor = this.gvisorDetector();
        if (!gvisor.available) {
          throw new Error(`GVISOR_DOCKER_UNAVAILABLE: ${gvisor.reason ?? 'Docker with runsc runtime is required.'}`);
        }
        const envArgs: string[] = [];
        for (const [k, v] of Object.entries(cleanEnv)) {
          envArgs.push('-e', `${k}=${v}`);
        }
        const dockerArgs = [
          'run', '-i', '--rm',
          '--runtime=runsc',
          '--network=none',
          '--read-only',
          '--tmpfs', '/tmp:rw,nosuid,nodev,size=64m',
          '--cap-drop=ALL',
          '--security-opt=no-new-privileges:true',
          '--pids-limit=64',
          '--memory=256m',
          '--cpus=0.5',
          '-v', `${resolve(this.sandboxDir)}:/workspace:rw`,
          '-w', this.containerWorkdir(),
          ...envArgs,
          this.containerImage,
          ...argv,
        ];
        child = spawn(gvisor.dockerPath ?? 'docker', dockerArgs, {
          cwd: termCwd,
          env: cleanEnv,
          stdio: ['pipe', 'pipe', 'pipe'],
        });
      } else {
        // Fallback to simulated persistent session when a non-interactive hypervisor backend is configured
        simulated = true;
      }
    }

    const internal: InternalComputerTerminal = {
      id,
      title,
      kind,
      cwd: termCwd,
      status: 'running',
      exitCode: null,
      simulated,
      rawBuffer: Buffer.alloc(0),
      totalBytes: 0,
      createdAt: new Date().toISOString(),
      child,
      simEnv: { ...cleanEnv },
      simVars: new Map<string, string>(),
      dataListeners: new Set(),
      exitListeners: new Set(),
    };

    if (child) {
      this.activeProcesses.add(child);
      child.stdin?.on('error', () => undefined);
      child.stdout?.on('data', (chunk: Buffer) => this.appendPersistentChunk(internal, chunk.toString('utf8')));
      child.stderr?.on('data', (chunk: Buffer) => this.appendPersistentChunk(internal, chunk.toString('utf8')));
      const finish = (code: number | null, signal: NodeJS.Signals | null) => {
        if (internal.status === 'exited') return;
        internal.status = 'exited';
        internal.exitCode = code ?? (signal ? 128 : 0);
        this.activeProcesses.delete(child!);
        for (const listener of [...internal.exitListeners]) listener();
      };
      child.on('error', (err) => {
        this.appendPersistentChunk(internal, `\n[terminal error: ${err.message}]\n`);
        finish(1, null);
      });
      child.on('exit', finish);
      child.on('close', finish);
    } else {
      this.appendPersistentChunk(
        internal,
        `[sandbox-terminal:simulated:${kind}] Ready in ${termCwd} (ambient secrets stripped).\n`,
      );
    }

    this.persistentTerminals.set(id, internal);
    this.pushActivity({
      at: internal.createdAt,
      kind: 'shell',
      summary: `Opened persistent ${kind} terminal "${title}"${simulated ? ' (sim)' : ''}`,
    });

    await this.waitForPersistentOutput(internal, 0, opts.waitMs ?? 500, 150);
    return this.buildPersistentOutput(internal, { offset: 0, stripAnsi: true });
  }

  async writeTerminal(
    token: string,
    id: string,
    input: string,
    opts: { appendNewline?: boolean; waitMs?: number; idleMs?: number; stripAnsi?: boolean } = {},
  ): Promise<ComputerTerminalOutput> {
    if (!this.verifyToken(token)) throw new Error('COMPUTER_AUTH_DENIED');
    const term = this.persistentTerminals.get(id);
    if (!term) throw new Error(`COMPUTER_TERMINAL_NOT_FOUND:${id}`);
    if (term.status !== 'running') throw new Error(`COMPUTER_TERMINAL_NOT_RUNNING:${id}`);

    const startOffset = term.totalBytes;
    const isSingleCtrl = input.length === 1 && input.charCodeAt(0) < 0x20 && input !== '\n' && input !== '\r';
    const appendNewline = opts.appendNewline ?? !isSingleCtrl;
    const payload = appendNewline && !input.endsWith('\n') && !input.endsWith('\r') ? `${input}\n` : input;

    if (term.simulated) {
      const trimmed = input.trim();
      let simOut = '';
      if (term.kind === 'shell') {
        const cdTarget = parseStandaloneCdTarget(trimmed);
        const exportMatch = trimmed.match(/^export\s+([A-Za-z_][A-Za-z0-9_]*)=(.*)$/);
        if (cdTarget !== undefined) {
          const prevCwd = this.currentCwd;
          this.currentCwd = term.cwd;
          const resolved = this.resolveSandboxedCwd(cdTarget);
          this.currentCwd = prevCwd;
          if (resolved.ok) {
            term.cwd = resolved.nextCwd;
            simOut = `${term.cwd}\n`;
          } else {
            simOut = `${resolved.error}\n`;
          }
        } else if (exportMatch) {
          const val = exportMatch[2]!.replace(/^['"]|['"]$/g, '');
          term.simEnv[exportMatch[1]!] = val;
          simOut = '';
        } else if (trimmed === 'pwd') {
          simOut = `${term.cwd}\n`;
        } else if (trimmed.startsWith('echo ')) {
          const expr = trimmed.slice(5).replace(/\$([A-Za-z_][A-Za-z0-9_]*)/g, (_, k: string) => term.simEnv[k] ?? '');
          simOut = `${expr}\n`;
        } else if (trimmed === 'exit') {
          term.status = 'exited';
          term.exitCode = 0;
          simOut = 'exit\n';
        } else {
          simOut = `[sim:${term.kind}] $ ${trimmed}\n`;
        }
      } else {
        const assignMatch = trimmed.match(/^(?:(?:const|let|var)\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$/);
        const printMatch = trimmed.match(/^(?:print|console\.log)\((.+)\)$/);
        if (assignMatch) {
          term.simVars.set(assignMatch[1]!, assignMatch[2]!.trim());
          simOut = '';
        } else if (printMatch) {
          const expr = printMatch[1]!.trim();
          simOut = `${term.simVars.get(expr) ?? expr}\n`;
        } else if (term.simVars.has(trimmed)) {
          simOut = `${term.simVars.get(trimmed)}\n`;
        } else if (trimmed === 'exit()' || trimmed === '.exit') {
          term.status = 'exited';
          term.exitCode = 0;
          simOut = '';
        } else {
          simOut = `${trimmed}\n`;
        }
      }
      this.appendPersistentChunk(term, simOut);
    } else {
      if (!term.child?.stdin || term.child.stdin.destroyed) {
        throw new Error(`COMPUTER_TERMINAL_STDIN_CLOSED:${id}`);
      }
      term.child.stdin.write(payload);
      await this.waitForPersistentOutput(term, startOffset, opts.waitMs ?? 3000, opts.idleMs ?? 250);
    }

    const snap = this.buildPersistentOutput(term, { offset: startOffset, stripAnsi: opts.stripAnsi ?? true });
    this.terminalHistory.push({
      id: `pty_${Date.now()}_${this.terminalHistory.length}`,
      command: `[${term.kind}:${term.id}] ${input.trim().slice(0, 120)}`,
      output: snap.output.slice(0, 500) || '(no output)',
      exitCode: term.exitCode ?? 0,
      scrubbedEnvKeys: Object.keys(term.simEnv).sort(),
      simulated: term.simulated,
      cwd: term.cwd,
      at: new Date().toISOString(),
    });
    if (this.terminalHistory.length > 50) this.terminalHistory.shift();
    this.pushActivity({
      at: new Date().toISOString(),
      kind: 'shell',
      summary: `Wrote to persistent ${term.kind} terminal "${term.title}": ${input.trim().slice(0, 50)}`,
    });
    return snap;
  }

  async readTerminal(
    token: string,
    id: string,
    opts: { offset?: number; tailChars?: number; waitMs?: number; idleMs?: number; stripAnsi?: boolean } = {},
  ): Promise<ComputerTerminalOutput> {
    if (!this.verifyToken(token)) throw new Error('COMPUTER_AUTH_DENIED');
    const term = this.persistentTerminals.get(id);
    if (!term) throw new Error(`COMPUTER_TERMINAL_NOT_FOUND:${id}`);
    if (opts.waitMs && opts.waitMs > 0) {
      await this.waitForPersistentOutput(term, opts.offset ?? term.totalBytes, opts.waitMs, opts.idleMs ?? 250);
    }
    return this.buildPersistentOutput(term, {
      offset: opts.offset,
      tailChars: opts.tailChars,
      stripAnsi: opts.stripAnsi ?? true,
    });
  }

  listTerminals(token: string, id?: string): ComputerTerminalSummary[] {
    if (!this.verifyToken(token)) throw new Error('COMPUTER_AUTH_DENIED');
    if (id) {
      const term = this.persistentTerminals.get(id);
      if (!term) throw new Error(`COMPUTER_TERMINAL_NOT_FOUND:${id}`);
      return [this.summarizePersistentTerminal(term)];
    }
    return [...this.persistentTerminals.values()].map((t) => this.summarizePersistentTerminal(t));
  }

  async closeTerminal(token: string, id: string): Promise<{ id: string; closed: boolean }> {
    if (!this.verifyToken(token)) throw new Error('COMPUTER_AUTH_DENIED');
    const term = this.persistentTerminals.get(id);
    if (!term) throw new Error(`COMPUTER_TERMINAL_NOT_FOUND:${id}`);
    await this.terminatePersistentTerminal(term);
    this.persistentTerminals.delete(id);
    this.pushActivity({
      at: new Date().toISOString(),
      kind: 'shell',
      summary: `Closed persistent ${term.kind} terminal "${term.title}"`,
    });
    return { id, closed: true };
  }

  async closeAllTerminals(): Promise<void> {
    const terms = [...this.persistentTerminals.values()];
    this.persistentTerminals.clear();
    await Promise.all(terms.map((t) => this.terminatePersistentTerminal(t)));
  }

  private async terminatePersistentTerminal(term: InternalComputerTerminal): Promise<void> {
    if (term.status === 'running' && term.child) {
      try {
        term.child.stdin?.end();
      } catch {
        // ignore
      }
      try {
        if (!term.child.killed) term.child.kill('SIGTERM');
      } catch {
        // ignore
      }
      const childRef = term.child;
      await new Promise<void>((r) => {
        const timer = setTimeout(() => {
          try {
            if (term.status === 'running' && !childRef.killed) childRef.kill('SIGKILL');
          } catch {
            // ignore
          }
          r();
        }, 400);
        timer.unref?.();
        if (term.status !== 'running') {
          clearTimeout(timer);
          r();
          return;
        }
        term.exitListeners.add(() => {
          clearTimeout(timer);
          r();
        });
      });
      this.activeProcesses.delete(childRef);
    }
    term.status = 'exited';
  }
}

export type ComputerTerminalKind =
  | 'shell'
  | 'python'
  | 'node'
  | 'ruby'
  | 'lua'
  | 'sqlite'
  | 'bun'
  | 'deno'
  | 'elixir'
  | 'ghci'
  | 'r'
  | 'julia';

export const COMPUTER_TERMINAL_KINDS: readonly ComputerTerminalKind[] = [
  'shell',
  'python',
  'node',
  'ruby',
  'lua',
  'sqlite',
  'bun',
  'deno',
  'elixir',
  'ghci',
  'r',
  'julia',
] as const;

export interface ComputerTerminalSummary {
  id: string;
  title: string;
  kind: ComputerTerminalKind;
  cwd: string;
  status: 'running' | 'exited';
  exitCode: number | null;
  simulated: boolean;
  totalBytes: number;
  createdAt: string;
}

export interface ComputerTerminalOutput extends ComputerTerminalSummary {
  output: string;
  nextOffset: number;
  truncated: boolean;
}

interface InternalComputerTerminal {
  id: string;
  title: string;
  kind: ComputerTerminalKind;
  cwd: string;
  status: 'running' | 'exited';
  exitCode: number | null;
  simulated: boolean;
  rawBuffer: Buffer;
  totalBytes: number;
  createdAt: string;
  child?: ChildProcess;
  simEnv: Record<string, string>;
  simVars: Map<string, string>;
  dataListeners: Set<() => void>;
  exitListeners: Set<() => void>;
}

const COMPUTER_REPL_LABELS: Record<ComputerTerminalKind, string> = {
  shell: 'Terminal',
  python: 'Python REPL',
  node: 'Node.js REPL',
  ruby: 'Ruby REPL',
  lua: 'Lua REPL',
  sqlite: 'SQLite REPL',
  bun: 'Bun REPL',
  deno: 'Deno REPL',
  elixir: 'Elixir IEx',
  ghci: 'Haskell GHCi',
  r: 'R REPL',
  julia: 'Julia REPL',
};

function resolveComputerTerminalKind(raw?: string): ComputerTerminalKind {
  const norm = (raw ?? 'shell').trim().toLowerCase();
  if (!norm || norm === 'shell' || norm === 'bash' || norm === 'sh' || norm === 'zsh' || norm === 'terminal') {
    return 'shell';
  }
  if (norm === 'python3' || norm === 'py') return 'python';
  if (norm === 'nodejs' || norm === 'js' || norm === 'javascript') return 'node';
  if (norm === 'irb') return 'ruby';
  if (norm === 'sqlite3') return 'sqlite';
  if (norm === 'iex') return 'elixir';
  if ((COMPUTER_TERMINAL_KINDS as readonly string[]).includes(norm)) {
    return norm as ComputerTerminalKind;
  }
  throw new Error(`COMPUTER_TERMINAL_KIND_INVALID:${raw} (allowed: ${COMPUTER_TERMINAL_KINDS.join(', ')})`);
}

function computerTerminalArgv(kind: ComputerTerminalKind): string[] {
  switch (kind) {
    case 'shell':
      return existsSync('/bin/bash') ? ['/bin/bash', '-i'] : ['/bin/sh', '-i'];
    case 'python':
      return process.platform === 'win32' ? ['python', '-i', '-u'] : ['python3', '-i', '-u'];
    case 'node':
      return ['node', '-i'];
    case 'ruby':
      return ['irb'];
    case 'lua':
      return ['lua', '-i'];
    case 'sqlite':
      return ['sqlite3'];
    case 'bun':
      return ['bun', 'repl'];
    case 'deno':
      return ['deno', 'repl'];
    case 'elixir':
      return ['iex'];
    case 'ghci':
      return ['ghci'];
    case 'r':
      return ['R', '--interactive', '--quiet', '--no-save'];
    case 'julia':
      return ['julia'];
  }
}

function stripComputerTerminalAnsi(text: string): string {
  return text
    .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, '')
    .replace(/\x1b[PX^_][\s\S]*?\x1b\\/g, '')
    .replace(/\x1b\[[0-?]*[ -/]*[@-~]/g, '')
    .replace(/\x1b[@-Z\\-_]/g, '')
    .replace(/[\u202A-\u202E\u2066-\u2069\u200E\u200F]/g, '')
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n');
}
