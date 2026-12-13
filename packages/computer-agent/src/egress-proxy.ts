/**
 * Outbound Egress Filter & SSRF / Cloud IMDS Blocker for isolated Bot Computers.
 * Unconditionally blocks cloud metadata endpoints under EVERY policy mode.
 */

export type EgressMode = 'deny_all' | 'allowlist_only' | 'internal_only';

export interface EgressPolicyConfig {
  mode: EgressMode;
  allowlistHosts: string[];
}

export interface EgressDecision {
  allowed: boolean;
  reason: string;
  host: string;
}

const CLOUD_IMDS_HOSTS = new Set([
  '169.254.169.254',
  '169.254.170.2',
  'metadata.google.internal',
  'metadata.goog',
  'fd00:ec2::254',
  '[fd00:ec2::254]',
  'instance-data',
]);

function isPrivateOrLoopbackIp(host: string): boolean {
  const h = host.toLowerCase().replace(/^\[|\]$/g, '');
  if (h === 'localhost' || h === '::1' || h === '0.0.0.0' || h.endsWith('.local')) return true;
  if (/^127\./.test(h)) return true;
  if (/^10\./.test(h)) return true;
  if (/^192\.168\./.test(h)) return true;
  if (/^169\.254\./.test(h)) return true;
  const m172 = h.match(/^172\.(\d+)\./);
  if (m172 && Number(m172[1]) >= 16 && Number(m172[1]) <= 31) return true;
  if (h.startsWith('fc') || h.startsWith('fd') || h.startsWith('fe80:')) return true;
  return false;
}

function hostMatchesAllowlist(host: string, allowlist: readonly string[]): boolean {
  const normalized = host.toLowerCase();
  for (const pattern of allowlist) {
    const p = pattern.toLowerCase().trim();
    if (!p) continue;
    if (p.startsWith('*.')) {
      const suffix = p.slice(1); // ".salesforce.com"
      if (normalized === p.slice(2) || normalized.endsWith(suffix)) return true;
    } else if (normalized === p) {
      return true;
    }
  }
  return false;
}

export function evaluateEgressUrl(rawUrl: string, policy: EgressPolicyConfig): EgressDecision {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { allowed: false, reason: 'INVALID_URL', host: '' };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { allowed: false, reason: `PROTOCOL_DENIED:${parsed.protocol}`, host: parsed.hostname };
  }

  const host = parsed.hostname.toLowerCase();

  // Hard floor: Cloud metadata addresses are ALWAYS refused under every configuration.
  if (CLOUD_IMDS_HOSTS.has(host) || host.startsWith('169.254.')) {
    return { allowed: false, reason: 'CLOUD_IMDS_BLOCKED', host };
  }

  if (policy.mode === 'deny_all') {
    return { allowed: false, reason: 'EGRESS_DENY_ALL', host };
  }

  if (policy.mode === 'allowlist_only') {
    if (isPrivateOrLoopbackIp(host)) {
      return { allowed: false, reason: 'PRIVATE_RFC1918_SSRF_BLOCKED', host };
    }
    if (!hostMatchesAllowlist(host, policy.allowlistHosts)) {
      return { allowed: false, reason: 'HOST_NOT_IN_ALLOWLIST', host };
    }
    return { allowed: true, reason: 'ALLOWLIST_MATCH', host };
  }

  // internal_only: only explicitly allowlisted internal hosts
  if (!hostMatchesAllowlist(host, policy.allowlistHosts)) {
    return { allowed: false, reason: 'INTERNAL_HOST_NOT_ALLOWED', host };
  }
  return { allowed: true, reason: 'INTERNAL_ALLOWLIST_MATCH', host };
}
