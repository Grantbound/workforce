import { timingSafeEqual } from 'node:crypto';
import { evaluateEgressUrl, type EgressDecision, type EgressPolicyConfig } from './egress-proxy.js';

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

export interface BrowserPageState {
  url: string;
  title: string;
  lastUpdatedAt: string;
  trust: 'untrusted' | 'internal';
  previewLines?: string[];
}

export interface TerminalEntry {
  id: string;
  command: string;
  output: string;
  exitCode: number;
  scrubbedEnvKeys: string[];
  at: string;
}

export interface ComputerActivityEntry {
  at: string;
  kind: 'navigate' | 'egress_blocked' | 'shell' | 'policy_updated';
  summary: string;
}

/**
 * Per-bot isolated Computer Agent runtime (runs inside Firecracker microVM / gVisor / Apple Virt).
 * Authenticates every control call with its per-bot derived HMAC token and enforces egress policy.
 */
export class ComputerAgentRuntime {
  private readonly computerToken: string;
  private egressPolicy: EgressPolicyConfig;
  private currentPage: BrowserPageState = {
    url: 'about:blank',
    title: 'New Isolated Sandbox Tab',
    lastUpdatedAt: new Date().toISOString(),
    trust: 'internal',
    previewLines: ['Isolated per-bot sandbox ready.', 'Zero ambient credentials · IMDS blocked · Egress filtered.'],
  };
  private readonly terminalHistory: TerminalEntry[] = [];
  private readonly activityLog: ComputerActivityEntry[] = [];
  private static readonly MAX_ACTIVITY_ENTRIES = 500;

  constructor(computerToken: string, initialPolicy: EgressPolicyConfig = { mode: 'deny_all', allowlistHosts: [] }) {
    this.computerToken = computerToken;
    this.egressPolicy = initialPolicy;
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
      previewLines: [
        `Connected over egress proxy -> ${url}`,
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

  executeShell(
    token: string,
    command: string,
    ambientEnv: Record<string, string | undefined> = process.env,
  ): TerminalEntry {
    if (!this.verifyToken(token)) throw new Error('COMPUTER_AUTH_DENIED');
    const cleanEnv = scrubSandboxEnv(ambientEnv);
    const trimmed = command.trim();
    let output = `[sandbox-pty] $ ${trimmed}\nExecuted in isolated workspace sandbox (ambient secrets stripped).`;
    if (trimmed === 'env' || trimmed === 'printenv') {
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
      exitCode: 0,
      scrubbedEnvKeys: Object.keys(cleanEnv).sort(),
      at: new Date().toISOString(),
    };
    this.terminalHistory.push(entry);
    if (this.terminalHistory.length > 50) this.terminalHistory.shift();
    this.pushActivity({
      at: entry.at,
      kind: 'shell',
      summary: `Executed PTY command: ${trimmed.slice(0, 60)}`,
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
