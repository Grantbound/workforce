import { lookup } from 'node:dns/promises';
import * as http from 'node:http';
import * as https from 'node:https';
import { isIP } from 'node:net';
import { Readable } from 'node:stream';
import { redactText } from './dlp.js';

const NATIVE_FETCH = globalThis.fetch;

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
  // NAT64 local-use prefix (64:ff9b:1::/48)
  if (g0 === 0x0064 && g1 === 0xff9b && g2 === 0x0001) {
    return groupsToIpv4(g6, g7);
  }
  // 6to4 prefix (2002::/16) embeds IPv4 in groups 1..2
  if (g0 === 0x2002) {
    return groupsToIpv4(g1, g2);
  }
  // Teredo prefix (2001::/32) embeds obfuscated client IPv4 in groups 6..7
  if (g0 === 0x2001 && g1 === 0x0000) {
    return groupsToIpv4(g6 ^ 0xffff, g7 ^ 0xffff);
  }
  // Deprecated IPv4-compatible IPv6 (::/96, excluding :: and ::1)
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0 && (g6 !== 0 || g7 > 1)) {
    return groupsToIpv4(g6, g7);
  }
  return undefined;
}

function isIpv6SpecialOrTransitionRange(groups: number[]): boolean {
  const [g0, g1, g2, g3, g4, g5] = groups as [number, number, number, number, number, number, number, number];
  // ULA fc00::/7
  if ((g0 & 0xfe00) === 0xfc00) return true;
  // Link-local fe80::/10
  if ((g0 & 0xffc0) === 0xfe80) return true;
  // Deprecated site-local fec0::/10
  if ((g0 & 0xffc0) === 0xfec0) return true;
  // 6to4 transition prefix 2002::/16
  if (g0 === 0x2002) return true;
  // Teredo tunneling prefix 2001::/32
  if (g0 === 0x2001 && g1 === 0x0000) return true;
  // NAT64 well-known prefix 64:ff9b::/96
  if (g0 === 0x0064 && g1 === 0xff9b && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) return true;
  // NAT64 local-use prefix 64:ff9b:1::/48
  if (g0 === 0x0064 && g1 === 0xff9b && g2 === 0x0001) return true;
  // Discard prefix 100::/64
  if (g0 === 0x0100 && g1 === 0 && g2 === 0 && g3 === 0) return true;
  return false;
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
    if (isIpv6SpecialOrTransitionRange(groups)) return true;
    const mapped = extractEmbeddedIpv4FromGroups(groups);
    if (mapped) return isIpv4PrivateOrSpecial(mapped);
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

export interface ResolvedOutboundUrl {
  url: URL;
  pinnedAddress: string;
  family: 4 | 6;
}

export interface SsrfSafeFetchOptions extends OutboundUrlValidationOptions {
  /** Maximum redirect hops to follow when `init.redirect === 'follow'`. Defaults to 5. */
  maxRedirects?: number;
  /**
   * Force execution over the IP-pinned `node:http`/`node:https` socket even if `globalThis.fetch`
   * was stubbed by a test harness.
   */
  forcePinnedSocket?: boolean;
  /** Optional per-hop URL validator invoked on initial URL and every redirect hop. */
  validateHop?: (url: URL, pinnedAddress: string) => Promise<void> | void;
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

export async function resolveSafeOutboundUrl(
  rawUrl: string,
  options: OutboundUrlValidationOptions = {},
): Promise<ResolvedOutboundUrl> {
  const parsed = validateOutboundUrlSync(rawUrl, options);
  const host = normalizeHost(parsed.hostname);
  const literalFamily = isIP(host);

  if (literalFamily === 4 || literalFamily === 6) {
    return { url: parsed, pinnedAddress: host, family: literalFamily };
  }

  if (isLoopbackHost(host)) {
    // Pin localhost to IPv4 loopback deterministically unless DNS explicitly overrides in options
    if (options.dnsLookup) {
      const records = await options.dnsLookup(host);
      if (Array.isArray(records) && records.length > 0) {
        for (const rec of records) {
          if (isCloudMetadataHost(rec.address)) {
            throw new Error('SSRF_DNS_IMDS_BLOCKED: Hostname resolved to a cloud metadata address.');
          }
          if (!isLoopbackHost(rec.address) && !options.allowPrivateVpc) {
            throw new Error('SSRF_DNS_PRIVATE_BLOCKED: Loopback hostname resolved to a non-loopback address.');
          }
        }
        const addr = normalizeHost(records[0]!.address);
        const fam = isIP(addr);
        if (fam === 4 || fam === 6) {
          return { url: parsed, pinnedAddress: addr, family: fam };
        }
      }
    }
    return { url: parsed, pinnedAddress: '127.0.0.1', family: 4 };
  }

  // Resolve DNS for non-IP hostnames to prevent DNS rebinding into IMDS or private ranges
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
  let pinnedAddress: string | undefined;
  let pinnedFamily: 4 | 6 | undefined;
  for (const rec of records) {
    const addr = normalizeHost(rec.address);
    if (isCloudMetadataHost(addr)) {
      throw new Error('SSRF_DNS_IMDS_BLOCKED: Hostname resolved to a cloud metadata address.');
    }
    if (isMulticastOrReservedHost(addr)) {
      throw new Error('SSRF_DNS_RESERVED_BLOCKED: Hostname resolved to a multicast or reserved IP address.');
    }
    if (!options.allowPrivateVpc && isPrivateOrLoopbackHost(addr)) {
      throw new Error('SSRF_DNS_PRIVATE_BLOCKED: Hostname resolved to a private or loopback IP address.');
    }
    if (parsed.protocol === 'http:' && options.allowHttpPrivateVpc && options.allowPrivateVpc && !isPrivateOrLoopbackHost(addr)) {
      throw new Error('SSRF_HTTPS_REQUIRED: Plain HTTP private-VPC endpoint resolved to a public IP address.');
    }
    if (!pinnedAddress) {
      const fam = isIP(addr);
      if (fam === 4 || fam === 6) {
        pinnedAddress = addr;
        pinnedFamily = fam;
      }
    }
  }

  if (!pinnedAddress || !pinnedFamily) {
    throw new Error(`SSRF_DNS_RESOLUTION_FAILED: Hostname "${host}" returned no valid IP addresses.`);
  }

  return { url: parsed, pinnedAddress, family: pinnedFamily };
}

export async function assertSafeOutboundUrl(rawUrl: string, options: OutboundUrlValidationOptions = {}): Promise<URL> {
  const resolved = await resolveSafeOutboundUrl(rawUrl, options);
  return resolved.url;
}

const SENSITIVE_REDIRECT_HEADERS = new Set([
  'authorization',
  'cookie',
  'proxy-authorization',
  'x-api-key',
  'x-goog-api-key',
  'api-key',
]);

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const NULL_BODY_STATUSES = new Set([101, 204, 205, 304]);

function headersInitToMap(headersInit?: HeadersInit): Map<string, string> {
  const out = new Map<string, string>();
  if (!headersInit) return out;
  const h = new Headers(headersInit);
  h.forEach((value, key) => {
    out.set(key.toLowerCase(), value);
  });
  return out;
}

async function normalizeRequestBody(body: BodyInit | null | undefined): Promise<Buffer | undefined> {
  if (body === undefined || body === null) return undefined;
  if (typeof body === 'string') return Buffer.from(body, 'utf8');
  if (Buffer.isBuffer(body)) return body;
  if (body instanceof Uint8Array) return Buffer.from(body.buffer, body.byteOffset, body.byteLength);
  if (body instanceof ArrayBuffer) return Buffer.from(body);
  if (ArrayBuffer.isView(body)) return Buffer.from(body.buffer, body.byteOffset, body.byteLength);
  if (body instanceof URLSearchParams) return Buffer.from(body.toString(), 'utf8');
  const ab = await new Response(body).arrayBuffer();
  return Buffer.from(ab);
}

function executePinnedHttpRequest(params: {
  url: URL;
  pinnedAddress: string;
  family: 4 | 6;
  method: string;
  headers: Map<string, string>;
  body?: Buffer;
  signal?: AbortSignal | null;
}): Promise<Response> {
  return new Promise<Response>((resolve, reject) => {
    const { url, pinnedAddress, family, method, headers, body, signal } = params;
    if (signal?.aborted) {
      reject(signal.reason instanceof Error ? signal.reason : new Error('Request aborted'));
      return;
    }

    const isHttps = url.protocol === 'https:';
    const rawHost = normalizeHost(url.hostname);
    const outHeaders: Record<string, string> = {};
    for (const [k, v] of headers.entries()) {
      outHeaders[k] = v;
    }
    if (!outHeaders['host']) {
      outHeaders['host'] = url.host;
    }
    if (body !== undefined && !outHeaders['content-length'] && !outHeaders['transfer-encoding']) {
      outHeaders['content-length'] = String(body.byteLength);
    }

    const pinnedLookup = (
      _hostname: string,
      lookupOpts: unknown,
      cb: (...args: unknown[]) => void,
    ) => {
      const wantsAll =
        typeof lookupOpts === 'object' && lookupOpts !== null && Boolean((lookupOpts as { all?: boolean }).all);
      if (wantsAll) {
        cb(null, [{ address: pinnedAddress, family }]);
      } else {
        cb(null, pinnedAddress, family);
      }
    };

    const reqOpts: http.RequestOptions & https.RequestOptions = {
      protocol: url.protocol,
      hostname: url.hostname,
      port: url.port ? Number(url.port) : isHttps ? 443 : 80,
      path: `${url.pathname}${url.search}`,
      method,
      headers: outHeaders,
      lookup: pinnedLookup as unknown as http.RequestOptions['lookup'],
      ...(isHttps && isIP(rawHost) === 0 ? { servername: rawHost } : {}),
    };

    const transport = isHttps ? https : http;
    let settled = false;
    const onAbort = () => {
      const err = signal?.reason instanceof Error ? signal.reason : new Error('Request aborted');
      req.destroy(err);
      if (!settled) {
        settled = true;
        reject(err);
      }
    };

    const req = transport.request(reqOpts, (incoming) => {
      if (signal) signal.removeEventListener('abort', onAbort);
      const status = incoming.statusCode ?? 500;
      const resHeaders = new Headers();
      for (const [key, val] of Object.entries(incoming.headers)) {
        if (val === undefined) continue;
        if (Array.isArray(val)) {
          for (const item of val) resHeaders.append(key, item);
        } else {
          resHeaders.append(key, val);
        }
      }

      if (signal) {
        const abortBody = () => incoming.destroy();
        signal.addEventListener('abort', abortBody, { once: true });
        incoming.once('end', () => signal.removeEventListener('abort', abortBody));
        incoming.once('close', () => signal.removeEventListener('abort', abortBody));
      }

      const responseBody = NULL_BODY_STATUSES.has(status) || method.toUpperCase() === 'HEAD'
        ? null
        : (Readable.toWeb(incoming) as unknown as ReadableStream<Uint8Array>);
      if (responseBody === null) {
        incoming.resume();
      }

      const response = new Response(responseBody, {
        status,
        statusText: incoming.statusMessage ?? '',
        headers: resHeaders,
      });
      try {
        Object.defineProperty(response, 'url', { value: url.toString(), configurable: true });
      } catch {
        // Response.url may be non-configurable in some runtimes
      }
      if (!settled) {
        settled = true;
        resolve(response);
      }
    });

    req.on('error', (err) => {
      if (signal) signal.removeEventListener('abort', onAbort);
      if (!settled) {
        settled = true;
        reject(err);
      }
    });

    if (signal) {
      signal.addEventListener('abort', onAbort, { once: true });
    }

    if (body !== undefined && body.byteLength > 0) {
      req.end(body);
    } else {
      req.end();
    }
  });
}

/**
 * Performs an SSRF-hardened, DNS-rebinding-proof HTTP(S) request.
 *
 * - Resolves and validates the target URL (and every redirect hop) via `resolveSafeOutboundUrl`.
 * - Connects strictly to the validated `pinnedAddress` using a custom `lookup` callback while preserving
 *   TLS SNI (`servername`) and the HTTP `Host` header, eliminating DNS-rebinding TOCTOU windows.
 * - Handles redirects manually per hop, stripping sensitive auth/cookie headers on cross-origin hops.
 */
export async function ssrfSafeFetch(
  rawUrl: string | URL,
  init: RequestInit = {},
  options: SsrfSafeFetchOptions = {},
): Promise<Response> {
  const redirectMode = init.redirect ?? 'error';
  const maxRedirects = Math.max(0, options.maxRedirects ?? 5);
  let currentUrlStr = typeof rawUrl === 'string' ? rawUrl : rawUrl.toString();
  let currentMethod = (init.method ?? 'GET').toUpperCase();
  let currentHeaders = headersInitToMap(init.headers);
  let currentBody = await normalizeRequestBody(init.body);
  const useStubbedFetch = !options.forcePinnedSocket && globalThis.fetch !== NATIVE_FETCH;

  for (let hop = 0; hop <= maxRedirects; hop++) {
    const resolved = await resolveSafeOutboundUrl(currentUrlStr, options);
    if (options.validateHop) {
      await options.validateHop(resolved.url, resolved.pinnedAddress);
    }

    let res: Response;
    if (useStubbedFetch) {
      const stubHeaders: Record<string, string> = {};
      if (init.headers && !(init.headers instanceof Headers) && !Array.isArray(init.headers)) {
        Object.assign(stubHeaders, init.headers as Record<string, string>);
      } else {
        for (const [k, v] of currentHeaders.entries()) stubHeaders[k] = v;
      }
      res = await globalThis.fetch(resolved.url.toString(), {
        ...init,
        method: currentMethod,
        headers: hop === 0 ? init.headers : stubHeaders,
        body: hop === 0 ? init.body : (currentBody !== undefined ? new Uint8Array(currentBody) : undefined),
        redirect: 'manual',
      });
    } else {
      res = await executePinnedHttpRequest({
        url: resolved.url,
        pinnedAddress: resolved.pinnedAddress,
        family: resolved.family,
        method: currentMethod,
        headers: currentHeaders,
        body: currentBody,
        signal: init.signal,
      });
    }

    const location = res.headers.get('location');
    if (REDIRECT_STATUSES.has(res.status) && location) {
      if (redirectMode === 'manual') {
        return res;
      }
      try {
        await res.body?.cancel();
      } catch {
        // ignore cancel errors
      }
      if (redirectMode === 'error') {
        throw new Error(`SSRF_REDIRECT_DENIED: Unexpected HTTP ${res.status} redirect to "${location}".`);
      }
      if (hop >= maxRedirects) {
        throw new Error(`SSRF_REDIRECT_LIMIT: Exceeded maximum redirect hops (${maxRedirects}).`);
      }
      const nextUrl = new URL(location, resolved.url);
      if (nextUrl.origin !== resolved.url.origin) {
        for (const sensitive of SENSITIVE_REDIRECT_HEADERS) {
          currentHeaders.delete(sensitive);
        }
      }
      if (
        res.status === 303 ||
        ((res.status === 301 || res.status === 302) && currentMethod === 'POST')
      ) {
        currentMethod = 'GET';
        currentBody = undefined;
        currentHeaders.delete('content-type');
        currentHeaders.delete('content-length');
      }
      currentUrlStr = nextUrl.toString();
      continue;
    }

    return res;
  }

  throw new Error(`SSRF_REDIRECT_LIMIT: Exceeded maximum redirect hops (${maxRedirects}).`);
}

export function sanitizeUpstreamErrorBody(rawBody: string): string {
  const cleaned = rawBody.replace(/[\r\n\t]+/g, ' ').replace(/\s{2,}/g, ' ').trim().slice(0, 200);
  const redacted = redactText(cleaned).text;
  return redacted || 'upstream request failed';
}
