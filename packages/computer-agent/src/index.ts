import { timingSafeEqual } from 'node:crypto';
import { evaluateEgressUrl, type EgressDecision, type EgressPolicyConfig } from './egress-proxy.js';

export * from './egress-proxy.js';

/** Ambient environment allowlist passed to bot sandbox shells (zero enterprise secrets). */
const SAFE_SHELL_ENV_KEYS = new Set(['PATH', 'HOME', 'LANG', 'LC_ALL', 'TERM', 'HTTP_PROXY', 'HTTPS_PROXY', 'NO_PROXY']);

export function scrubSandboxEnv(env: Record<string, string | undefined>): Record<string, string> {
  const clean: Record<string, string> = {};
  for (const [k, v] of Object.entries(env)) {
    if (v !== undefined && SAFE_SHELL_ENV_KEYS.has(k)) {
      clean[k] = v;
    }
  }
  return clean;
}

export interface BrowserPageState {
  url: string;
  title: string;
  lastUpdatedAt: string;
  trust: 'untrusted' | 'internal';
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
    title: 'New Sandbox Tab',
    lastUpdatedAt: new Date().toISOString(),
    trust: 'internal',
  };

  constructor(computerToken: string, initialPolicy: EgressPolicyConfig = { mode: 'deny_all', allowlistHosts: [] }) {
    this.computerToken = computerToken;
    this.egressPolicy = initialPolicy;
  }

  verifyToken(provided: string): boolean {
    if (provided.length !== this.computerToken.length) return false;
    return timingSafeEqual(Buffer.from(provided, 'utf8'), Buffer.from(this.computerToken, 'utf8'));
  }

  setEgressPolicy(token: string, policy: EgressPolicyConfig): void {
    if (!this.verifyToken(token)) throw new Error('COMPUTER_AUTH_DENIED');
    this.egressPolicy = policy;
  }

  navigate(token: string, url: string): { decision: EgressDecision; page?: BrowserPageState } {
    if (!this.verifyToken(token)) throw new Error('COMPUTER_AUTH_DENIED');
    const decision = evaluateEgressUrl(url, this.egressPolicy);
    if (!decision.allowed) {
      return { decision };
    }
    this.currentPage = {
      url,
      title: `Sandbox View: ${decision.host}`,
      lastUpdatedAt: new Date().toISOString(),
      trust: this.egressPolicy.mode === 'internal_only' ? 'internal' : 'untrusted',
    };
    return { decision, page: this.currentPage };
  }

  getPageState(token: string): BrowserPageState {
    if (!this.verifyToken(token)) throw new Error('COMPUTER_AUTH_DENIED');
    return this.currentPage;
  }
}
