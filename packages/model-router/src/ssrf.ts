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

function extractMappedIpv4(ip6: string): string | undefined {
  const lower = ip6.toLowerCase();
  const dotted = lower.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  if (dotted?.[1]) return dotted[1];
  const hex = lower.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (hex?.[1] && hex?.[2]) {
    const hi = parseInt(hex[1], 16);
    const lo = parseInt(hex[2], 16);
    return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
  }
  return undefined;
}

function isIpv4Imds(ip4: string): boolean {
  return ip4 === '100.100.100.200' || ip4.startsWith('169.254.');
}

function isIpv4Loopback(ip4: string): boolean {
  return ip4.startsWith('127.');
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
  return false;
}

export function isCloudMetadataHost(host: string): boolean {
  const h = normalizeHost(host);
  if (CLOUD_IMDS_HOSTS.has(h)) return true;
  if (isIP(h) === 4 && isIpv4Imds(h)) return true;
  if (isIP(h) === 6) {
    const mapped = extractMappedIpv4(h);
    if (mapped && isIpv4Imds(mapped)) return true;
    if (h === 'fd00:ec2::254') return true;
  }
  return false;
}

export function isLoopbackHost(host: string): boolean {
  const h = normalizeHost(host);
  if (h === 'localhost' || h === '::1' || h === '0:0:0:0:0:0:0:1') return true;
  if (isIP(h) === 4 && isIpv4Loopback(h)) return true;
  if (isIP(h) === 6) {
    const mapped = extractMappedIpv4(h);
    if (mapped && isIpv4Loopback(mapped)) return true;
  }
  return false;
}

export function isPrivateOrLoopbackHost(host: string): boolean {
  const h = normalizeHost(host);
  if (isLoopbackHost(h) || h.endsWith('.localhost') || h.endsWith('.local')) return true;
  const ver = isIP(h);
  if (ver === 4) return isIpv4PrivateOrSpecial(h);
  if (ver === 6) {
    if (h === '::' || h === '0:0:0:0:0:0:0:0') return true;
    const mapped = extractMappedIpv4(h);
    if (mapped) return isIpv4PrivateOrSpecial(mapped);
    const first = h.split(':')[0] ?? '';
    if (/^[0-9a-f]{1,4}$/.test(first)) {
      const val = parseInt(first, 16);
      if ((val & 0xfe00) === 0xfc00) return true;
      if ((val & 0xffc0) === 0xfe80) return true;
    }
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

export interface OutboundUrlValidationOptions {
  allowHttpLoopback?: boolean;
  allowPrivateVpc?: boolean;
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

  const isLoopback = isLoopbackHost(host);
  const isPrivate = isPrivateOrLoopbackHost(host);

  if (parsed.protocol === 'http:') {
    if (!(options.allowHttpLoopback && isLoopback)) {
      throw new Error('SSRF_HTTPS_REQUIRED: Outbound endpoints must use HTTPS (HTTP allowed only for loopback local models).');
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
    let records: Array<{ address: string }>;
    try {
      records = await lookup(host, { all: true });
    } catch {
      // Allow upstream fetch to handle NXDOMAIN/offline error naturally
      return parsed;
    }
    for (const rec of records) {
      if (isCloudMetadataHost(rec.address)) {
        throw new Error('SSRF_DNS_IMDS_BLOCKED: Hostname resolved to a cloud metadata address.');
      }
      if (!options.allowPrivateVpc && isPrivateOrLoopbackHost(rec.address)) {
        throw new Error('SSRF_DNS_PRIVATE_BLOCKED: Hostname resolved to a private or loopback IP address.');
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
