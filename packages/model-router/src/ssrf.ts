import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';
import { redactText } from './dlp.js';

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

function normalizeHost(host: string): string {
  return host.toLowerCase().trim().replace(/^\[|\]$/g, '').replace(/\.$/, '');
}

/**
 * Parses an IPv6 address (compressed, expanded, leading-zero, or embedded dotted-IPv4)
 * into its canonical 8 x 16-bit numeric groups.
 */
function parseIpv6Groups(raw: string): number[] | undefined {
  const ip = normalizeHost(raw).split('%')[0] ?? '';
  if (isIP(ip) !== 6) return undefined;

  let work = ip;
  const lastColon = work.lastIndexOf(':');
  const tail = lastColon >= 0 ? work.slice(lastColon + 1) : '';
  if (tail.includes('.')) {
    const v4Parts = tail.split('.').map(Number);
    if (v4Parts.length !== 4 || v4Parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
      return undefined;
    }
    const [a, b, c, d] = v4Parts as [number, number, number, number];
    const hi = ((a << 8) | b).toString(16);
    const lo = ((c << 8) | d).toString(16);
    work = `${work.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const doubleColonParts = work.split('::');
  if (doubleColonParts.length > 2) return undefined;

  const left = doubleColonParts[0] ? doubleColonParts[0].split(':') : [];
  const right = doubleColonParts.length === 2 && doubleColonParts[1] ? doubleColonParts[1].split(':') : [];

  let groupStrings: string[];
  if (doubleColonParts.length === 2) {
    const missing = 8 - (left.length + right.length);
    if (missing < 0) return undefined;
    groupStrings = [...left, ...Array<string>(missing).fill('0'), ...right];
  } else {
    if (left.length !== 8) return undefined;
    groupStrings = left;
  }

  const groups: number[] = [];
  for (const g of groupStrings) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return undefined;
    groups.push(parseInt(g, 16));
  }
  return groups.length === 8 ? groups : undefined;
}

function groupsToIpv4(hi: number, lo: number): string {
  return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
}

function extractEmbeddedIpv4FromGroups(groups: number[]): string | undefined {
  const [g0, g1, g2, g3, g4, g5, g6, g7] = groups as [number, number, number, number, number, number, number, number];
  // IPv4-mapped IPv6 (::ffff:0:0/96)
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0xffff) {
    return groupsToIpv4(g6, g7);
  }
  // NAT64 well-known prefix (64:ff9b::/96)
  if (g0 === 0x0064 && g1 === 0xff9b && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) {
    return groupsToIpv4(g6, g7);
  }
  // Deprecated IPv4-compatible IPv6 (::/96, excluding :: and ::1)
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0 && (g6 !== 0 || g7 > 1)) {
    return groupsToIpv4(g6, g7);
  }
  return undefined;
}

function isIpv6AwsImds(groups: number[]): boolean {
  // fd00:ec2::254 in any compressed or expanded representation
  return (
    groups[0] === 0xfd00 &&
    groups[1] === 0x0ec2 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0 &&
    groups[6] === 0 &&
    groups[7] === 0x0254
  );
}

function isIpv6Loopback(groups: number[]): boolean {
  return (
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0 &&
    groups[6] === 0 &&
    groups[7] === 1
  );
}

function isIpv6Unspecified(groups: number[]): boolean {
  return groups.every((g) => g === 0);
}

function isIpv6Multicast(groups: number[]): boolean {
  return ((groups[0] ?? 0) & 0xff00) === 0xff00;
}

function isIpv4Imds(ip4: string): boolean {
  return ip4 === '100.100.100.200' || ip4.startsWith('169.254.');
}

function isIpv4Loopback(ip4: string): boolean {
  return ip4.startsWith('127.');
}

function isIpv4MulticastOrReserved(ip4: string): boolean {
  const parts = ip4.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  const a = parts[0]!;
  // 224.0.0.0/4 multicast, 240.0.0.0/4 reserved & 255.255.255.255 broadcast
  return a >= 224;
}

function isIpv4PrivateOrSpecial(ip4: string): boolean {
  const parts = ip4.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  const [a, b] = parts as [number, number, number, number];
  if (a === 0) return true;
  if (a === 10) return true;
  if (a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a >= 224) return true;
  return false;
}

export function isMulticastOrReservedHost(host: string): boolean {
  const h = normalizeHost(host);
  if (isIP(h) === 4) return isIpv4MulticastOrReserved(h);
  const groups = parseIpv6Groups(h);
  if (groups) {
    if (isIpv6Multicast(groups)) return true;
    const mapped = extractEmbeddedIpv4FromGroups(groups);
    if (mapped && isIpv4MulticastOrReserved(mapped)) return true;
  }
  return false;
}

export function isCloudMetadataHost(host: string): boolean {
  const h = normalizeHost(host);
  if (CLOUD_IMDS_HOSTS.has(h)) return true;
  if (isIP(h) === 4 && isIpv4Imds(h)) return true;
  const groups = parseIpv6Groups(h);
  if (groups) {
    if (isIpv6AwsImds(groups)) return true;
    const mapped = extractEmbeddedIpv4FromGroups(groups);
    if (mapped && isIpv4Imds(mapped)) return true;
  }
  return false;
}

export function isLoopbackHost(host: string): boolean {
  const h = normalizeHost(host);
  if (h === 'localhost') return true;
  if (isIP(h) === 4 && isIpv4Loopback(h)) return true;
  const groups = parseIpv6Groups(h);
  if (groups) {
    if (isIpv6Loopback(groups)) return true;
    const mapped = extractEmbeddedIpv4FromGroups(groups);
    if (mapped && isIpv4Loopback(mapped)) return true;
  }
  return false;
}

export function isPrivateOrLoopbackHost(host: string): boolean {
  const h = normalizeHost(host);
  if (isLoopbackHost(h) || h.endsWith('.localhost') || h.endsWith('.local')) return true;
  const ver = isIP(h);
  if (ver === 4) return isIpv4PrivateOrSpecial(h);
  const groups = parseIpv6Groups(h);
  if (groups) {
    if (isIpv6Unspecified(groups) || isIpv6Multicast(groups)) return true;
    const mapped = extractEmbeddedIpv4FromGroups(groups);
    if (mapped) return isIpv4PrivateOrSpecial(mapped);
    const first = groups[0]!;
    if ((first & 0xfe00) === 0xfc00) return true; // ULA fc00::/7
    if ((first & 0xffc0) === 0xfe80) return true; // Link-local fe80::/10
    if ((first & 0xffc0) === 0xfec0) return true; // Deprecated site-local fec0::/10
  }
  return false;
}

export function isLoopbackUrl(rawUrl?: string): boolean {
  if (!rawUrl) return false;
  try {
    const parsed = new URL(rawUrl);
    return isLoopbackHost(parsed.hostname);
  } catch {
    return false;
  }
}

export type DnsLookupFn = (host: string) => Promise<Array<{ address: string }>>;

let defaultDnsLookup: DnsLookupFn = (host) => lookup(host, { all: true });

/**
 * Overrides the default DNS resolver used by `assertSafeOutboundUrl`.
 * Pass `undefined` to restore `node:dns/promises` `lookup(host, { all: true })`.
 */
export function setDefaultDnsLookup(fn?: DnsLookupFn): void {
  defaultDnsLookup = fn ?? ((host) => lookup(host, { all: true }));
}

export interface OutboundUrlValidationOptions {
  allowHttpLoopback?: boolean;
  allowPrivateVpc?: boolean;
  /**
   * Allow plain `http://` ONLY for private RFC1918/ULA/loopback VPC services (e.g. in-cluster MinIO, OTLP, vLLM).
   * Requires `allowPrivateVpc: true`. Public IP literals and hostnames resolving to any public IP are still rejected
   * with `SSRF_HTTPS_REQUIRED`, and cloud IMDS/reserved addresses remain unconditionally blocked.
   */
  allowHttpPrivateVpc?: boolean;
  /** Optional per-call DNS resolver override (useful for deterministic unit tests or custom VPC resolvers). */
  dnsLookup?: DnsLookupFn;
}

export function validateOutboundUrlSync(rawUrl: string, options: OutboundUrlValidationOptions = {}): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error('SSRF_INVALID_URL: Invalid outbound endpoint URL.');
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error(`SSRF_PROTOCOL_DENIED: Unsupported protocol "${parsed.protocol}".`);
  }
  if (parsed.username || parsed.password) {
    throw new Error('SSRF_CREDENTIALS_DENIED: Embedded credentials in endpoint URLs are forbidden.');
  }

  const host = normalizeHost(parsed.hostname);
  if (!host) {
    throw new Error('SSRF_INVALID_HOST: Missing hostname.');
  }
  if (isCloudMetadataHost(host)) {
    throw new Error('SSRF_IMDS_BLOCKED: Cloud metadata endpoints are unconditionally forbidden.');
  }
  if (isMulticastOrReservedHost(host)) {
    throw new Error(`SSRF_RESERVED_HOST_BLOCKED: Multicast or reserved host "${host}" is unconditionally forbidden.`);
  }

  const isLoopback = isLoopbackHost(host);
  const isPrivate = isPrivateOrLoopbackHost(host);

  if (parsed.protocol === 'http:') {
    const allowLoopbackHttp = Boolean(options.allowHttpLoopback && isLoopback);
    const allowPrivateHttp = Boolean(options.allowHttpPrivateVpc && options.allowPrivateVpc);
    const isPublicIpLiteral = isIP(host) !== 0 && !isPrivate;
    if (!allowLoopbackHttp && (!allowPrivateHttp || isPublicIpLiteral)) {
      throw new Error('SSRF_HTTPS_REQUIRED: Outbound endpoints must use HTTPS (HTTP allowed only for loopback or explicitly permitted private VPC services).');
    }
  }

  if (isPrivate && !options.allowPrivateVpc) {
    if (!(options.allowHttpLoopback && isLoopback)) {
      throw new Error(`SSRF_PRIVATE_HOST_BLOCKED: Private or loopback host "${host}" is not permitted for this provider.`);
    }
  }

  return parsed;
}

export async function assertSafeOutboundUrl(rawUrl: string, options: OutboundUrlValidationOptions = {}): Promise<URL> {
  const parsed = validateOutboundUrlSync(rawUrl, options);
  const host = normalizeHost(parsed.hostname);

  // Resolve DNS for non-IP hostnames to prevent DNS rebinding into IMDS or private ranges
  if (isIP(host) === 0 && !isLoopbackHost(host)) {
    const resolveDns = options.dnsLookup ?? defaultDnsLookup;
    let records: Array<{ address: string }>;
    try {
      records = await resolveDns(host);
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      throw new Error(`SSRF_DNS_RESOLUTION_FAILED: Failed to resolve hostname "${host}": ${detail}`);
    }
    if (!Array.isArray(records) || records.length === 0) {
      throw new Error(`SSRF_DNS_RESOLUTION_FAILED: Hostname "${host}" returned no DNS records.`);
    }
    for (const rec of records) {
      if (isCloudMetadataHost(rec.address)) {
        throw new Error('SSRF_DNS_IMDS_BLOCKED: Hostname resolved to a cloud metadata address.');
      }
      if (isMulticastOrReservedHost(rec.address)) {
        throw new Error('SSRF_DNS_RESERVED_BLOCKED: Hostname resolved to a multicast or reserved IP address.');
      }
      if (!options.allowPrivateVpc && isPrivateOrLoopbackHost(rec.address)) {
        throw new Error('SSRF_DNS_PRIVATE_BLOCKED: Hostname resolved to a private or loopback IP address.');
      }
      if (parsed.protocol === 'http:' && options.allowHttpPrivateVpc && options.allowPrivateVpc && !isPrivateOrLoopbackHost(rec.address)) {
        throw new Error('SSRF_HTTPS_REQUIRED: Plain HTTP private-VPC endpoint resolved to a public IP address.');
      }
    }
  }

  return parsed;
}

export function sanitizeUpstreamErrorBody(rawBody: string): string {
  const cleaned = rawBody.replace(/[\r\n\t]+/g, ' ').replace(/\s{2,}/g, ' ').trim().slice(0, 200);
  const redacted = redactText(cleaned).text;
  return redacted || 'upstream request failed';
}
