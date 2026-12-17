import { isIP } from 'node:net';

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
  '100.100.100.200',
  'metadata.google.internal',
  'metadata.goog',
  'metadata.azure.internal',
  'fd00:ec2::254',
  'instance-data',
]);

function normalizeHostLiteral(host: string): string {
  return host.toLowerCase().trim().replace(/^\[|\]$/g, '').replace(/\.$/, '');
}

/**
 * Extracts an embedded IPv4 address from an IPv4-mapped IPv6 literal
 * (e.g. `::ffff:169.254.169.254` or canonicalized `::ffff:a9fe:a9fe`).
 */
function extractMappedIpv4(ip6: string): string | undefined {
  const lower = ip6.toLowerCase();
  const dottedMatch = lower.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  if (dottedMatch?.[1]) return dottedMatch[1];
  const hexMatch = lower.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (hexMatch?.[1] && hexMatch?.[2]) {
    const hi = parseInt(hexMatch[1], 16);
    const lo = parseInt(hexMatch[2], 16);
    return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
  }
  return undefined;
}

function isIpv4Imds(ip4: string): boolean {
  return ip4 === '100.100.100.200' || ip4.startsWith('169.254.');
}

function isIpv4PrivateOrLoopback(ip4: string): boolean {
  const parts = ip4.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  const [a, b] = parts as [number, number, number, number];
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 127) return true; // 127.0.0.0/8
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local / IMDS
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT / Alibaba IMDS
  return false;
}

export function isCloudImdsHost(host: string): boolean {
  const h = normalizeHostLiteral(host);
  if (CLOUD_IMDS_HOSTS.has(h)) return true;
  if (isIP(h) === 4 && isIpv4Imds(h)) return true;
  if (isIP(h) === 6) {
    const mapped = extractMappedIpv4(h);
    if (mapped && isIpv4Imds(mapped)) return true;
    if (h === 'fd00:ec2::254') return true;
  }
  return false;
}

export function isPrivateOrLoopbackIp(host: string): boolean {
  const h = normalizeHostLiteral(host);
  if (h === 'localhost' || h.endsWith('.localhost') || h.endsWith('.local')) return true;

  const ipVer = isIP(h);
  if (ipVer === 4) {
    return isIpv4PrivateOrLoopback(h);
  }
  if (ipVer === 6) {
    if (h === '::1' || h === '::' || h === '0:0:0:0:0:0:0:1' || h === '0:0:0:0:0:0:0:0') return true;
    const mapped = extractMappedIpv4(h);
    if (mapped) return isIpv4PrivateOrLoopback(mapped);
    // IPv6 ULA fc00::/7 (first hextet 0xfc00..0xfdff) & link-local fe80::/10 (0xfe80..0xfebf)
    const firstHextet = h.split(':')[0] ?? '';
    if (/^[0-9a-f]{1,4}$/.test(firstHextet)) {
      const val = parseInt(firstHextet, 16);
      if ((val & 0xfe00) === 0xfc00) return true; // fc00::/7
      if ((val & 0xffc0) === 0xfe80) return true; // fe80::/10
    }
    return false;
  }
  return false;
}

function hostMatchesAllowlist(host: string, allowlist: readonly string[]): boolean {
  const normalized = normalizeHostLiteral(host);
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

  if (parsed.username || parsed.password) {
    return { allowed: false, reason: 'URL_CREDENTIALS_DENIED', host: parsed.hostname };
  }

  const host = normalizeHostLiteral(parsed.hostname);

  // Hard floor: Cloud metadata addresses are ALWAYS refused under every configuration.
  if (isCloudImdsHost(host)) {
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

export async function evaluateEgressUrlWithDns(rawUrl: string, policy: EgressPolicyConfig): Promise<EgressDecision> {
  const syncDecision = evaluateEgressUrl(rawUrl, policy);
  if (!syncDecision.allowed) return syncDecision;
  const host = syncDecision.host;
  if (isIP(host) === 0 && policy.mode === 'allowlist_only') {
    const { lookup } = await import('node:dns/promises');
    let records: Array<{ address: string }>;
    try {
      records = await lookup(host, { all: true });
    } catch {
      return { allowed: false, reason: 'DNS_RESOLUTION_FAILED', host };
    }
    for (const rec of records) {
      if (isCloudImdsHost(rec.address)) {
        return { allowed: false, reason: 'CLOUD_IMDS_DNS_BLOCKED', host };
      }
      if (isPrivateOrLoopbackIp(rec.address)) {
        return { allowed: false, reason: 'PRIVATE_RFC1918_DNS_SSRF_BLOCKED', host };
      }
    }
  }
  return syncDecision;
}

