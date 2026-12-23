/**
 * DNS-pinned SSRF protection for OIDC / Identity Provider outbound HTTP calls
 * (OIDC discovery, token exchange, JWKS fetching, and userinfo requests).
 */

import { lookup } from 'node:dns/promises';
import * as http from 'node:http';
import * as https from 'node:https';
import { isIP } from 'node:net';
import { Readable } from 'node:stream';

const NATIVE_FETCH = globalThis.fetch;

export interface DnsResolvedAddress {
  address: string;
  family?: number;
}

export interface OidcSsrfOptions {
  /**
   * Allow loopback hosts (127.0.0.0/8, ::1, localhost) and HTTP on loopback.
   * Intended strictly for local integration/unit testing; defaults to false.
   */
  allowLoopbackForTest?: boolean;
  /**
   * Optional DNS resolver override (defaults to `node:dns/promises` `lookup`).
   * Useful for deterministic unit tests and custom DNS pinning.
   */
  resolveDns?: (hostname: string) => Promise<DnsResolvedAddress[]>;
  /** Force IP-pinned node:http/https transport even when globalThis.fetch is stubbed. */
  forcePinnedSocket?: boolean;
}

export interface SafeOidcUrlResult {
  url: URL;
  hostname: string;
  pinnedAddress: string;
  family: number;
  allAddresses: string[];
}

const CLOUD_METADATA_HOSTS = new Set([
  '169.254.169.254',
  '169.254.170.2',
  '100.100.100.200',
  'metadata.google.internal',
  'metadata.goog',
  'metadata.azure.internal',
  'metadata.packet.net',
  'fd00:ec2::254',
  'instance-data',
]);

function normalizeHost(host: string): string {
  return host.toLowerCase().trim().replace(/^\[|\]$/g, '').replace(/\.$/, '');
}

function expandIpv6(ip: string): number[] | undefined {
  let raw = ip.toLowerCase();
  const zoneIdx = raw.indexOf('%');
  if (zoneIdx !== -1) raw = raw.slice(0, zoneIdx);

  // Handle embedded IPv4 tail like ::ffff:127.0.0.1
  const lastColon = raw.lastIndexOf(':');
  if (lastColon !== -1 && raw.slice(lastColon + 1).includes('.')) {
    const v4Part = raw.slice(lastColon + 1);
    const octets = v4Part.split('.').map(Number);
    if (octets.length !== 4 || octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
      return undefined;
    }
    const hi = ((octets[0]! << 8) | octets[1]!).toString(16);
    const lo = ((octets[2]! << 8) | octets[3]!).toString(16);
    raw = `${raw.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const halves = raw.split('::');
  if (halves.length > 2) return undefined;

  const left = halves[0] ? halves[0].split(':').filter(Boolean) : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':').filter(Boolean) : [];
  const missing = halves.length === 2 ? 8 - (left.length + right.length) : 0;
  if (missing < 0 || (halves.length === 1 && left.length !== 8)) return undefined;

  const groups = [...left, ...Array<string>(missing).fill('0'), ...right];
  if (groups.length !== 8) return undefined;

  const parsed: number[] = [];
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return undefined;
    parsed.push(parseInt(g, 16));
  }
  return parsed;
}

function groupsToIpv4(hi: number, lo: number): string {
  return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
}

function extractMappedIpv4FromGroups(groups: number[]): string | undefined {
  const [g0, g1, g2, g3, g4, g5, g6, g7] = groups as [number, number, number, number, number, number, number, number];
  // ::ffff:0:0/96 (IPv4-mapped)
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0xffff) {
    return groupsToIpv4(g6, g7);
  }
  // NAT64 well-known 64:ff9b::/96 and local-use 64:ff9b:1::/48
  if (g0 === 0x0064 && g1 === 0xff9b && ((g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) || g2 === 0x0001)) {
    return groupsToIpv4(g6, g7);
  }
  // 6to4 2002::/16
  if (g0 === 0x2002) {
    return groupsToIpv4(g1, g2);
  }
  // Teredo 2001::/32
  if (g0 === 0x2001 && g1 === 0x0000) {
    return groupsToIpv4(g6 ^ 0xffff, g7 ^ 0xffff);
  }
  // ::/96 (IPv4-compatible, excluding :: and ::1)
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0 && !(g6 === 0 && (g7 === 0 || g7 === 1))) {
    return groupsToIpv4(g6, g7);
  }
  return undefined;
}

function classifyIpv4(ip4: string): 'metadata' | 'loopback' | 'link_local' | 'private' | 'reserved' | 'public' {
  const parts = ip4.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return 'reserved';
  }
  const [a, b] = parts as [number, number, number, number];
  if (ip4 === '169.254.169.254' || ip4 === '169.254.170.2' || ip4 === '100.100.100.200') {
    return 'metadata';
  }
  if (a === 127) return 'loopback';
  if (a === 169 && b === 254) return 'link_local';
  if (a === 10) return 'private';
  if (a === 172 && b >= 16 && b <= 31) return 'private';
  if (a === 192 && b === 168) return 'private';
  if (a === 100 && b >= 64 && b <= 127) return 'private'; // CGNAT / Alibaba IMDS range
  if (a === 0 || a >= 224) return 'reserved';
  return 'public';
}

export function isBlockedIpAddress(
  ip: string,
  options: { allowLoopbackForTest?: boolean } = {},
): { blocked: boolean; category?: string } {
  const h = normalizeHost(ip);
  const ver = isIP(h);
  if (ver === 4) {
    const cls = classifyIpv4(h);
    if (cls === 'public') return { blocked: false };
    if (cls === 'loopback' && options.allowLoopbackForTest) return { blocked: false };
    return { blocked: true, category: cls };
  }
  if (ver === 6) {
    const groups = expandIpv6(h);
    if (!groups) return { blocked: true, category: 'invalid_ipv6' };

    const [g0, g1, g2, g3, g4, g5] = groups as [number, number, number, number, number, number, number, number];

    // AWS IPv6 IMDS: fd00:ec2::254
    if (
      g0 === 0xfd00 &&
      g1 === 0x0ec2 &&
      g2 === 0 &&
      g3 === 0 &&
      g4 === 0 &&
      g5 === 0 &&
      groups[6] === 0 &&
      groups[7] === 0x0254
    ) {
      return { blocked: true, category: 'metadata' };
    }

    // Check IPv4-mapped / IPv4-compatible / 6to4 / Teredo / NAT64 embedded IPv4 first (catches metadata)
    const mappedV4 = extractMappedIpv4FromGroups(groups);
    if (mappedV4) {
      const mappedCheck = isBlockedIpAddress(mappedV4, options);
      if (mappedCheck.blocked) return mappedCheck;
    }

    // Unspecified ::
    if (groups.every((g) => g === 0)) {
      return { blocked: true, category: 'reserved' };
    }
    // Loopback ::1
    if (groups.slice(0, 7).every((g) => g === 0) && groups[7] === 1) {
      return options.allowLoopbackForTest ? { blocked: false } : { blocked: true, category: 'loopback' };
    }
    // Unique local fc00::/7 (includes fd00::/8)
    if ((g0 & 0xfe00) === 0xfc00) {
      return { blocked: true, category: 'private' };
    }
    // Link-local fe80::/10
    if ((g0 & 0xffc0) === 0xfe80) {
      return { blocked: true, category: 'link_local' };
    }
    // Deprecated site-local fec0::/10
    if ((g0 & 0xffc0) === 0xfec0) {
      return { blocked: true, category: 'private' };
    }
    // 6to4 transition range 2002::/16
    if (g0 === 0x2002) {
      return { blocked: true, category: 'reserved' };
    }
    // Teredo tunneling range 2001::/32
    if (g0 === 0x2001 && g1 === 0x0000) {
      return { blocked: true, category: 'reserved' };
    }
    // NAT64 well-known 64:ff9b::/96 and local-use 64:ff9b:1::/48
    if (g0 === 0x0064 && g1 === 0xff9b && ((g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) || g2 === 0x0001)) {
      return { blocked: true, category: 'reserved' };
    }
    // Discard prefix 100::/64
    if (g0 === 0x0100 && g1 === 0 && g2 === 0 && g3 === 0) {
      return { blocked: true, category: 'reserved' };
    }
    // Multicast ff00::/8
    if ((g0 & 0xff00) === 0xff00) {
      return { blocked: true, category: 'reserved' };
    }
    return { blocked: false };
  }
  return { blocked: true, category: 'not_an_ip' };
}

function isLoopbackHostname(host: string): boolean {
  const h = normalizeHost(host);
  if (h === 'localhost' || h.endsWith('.localhost')) return true;
  if (isIP(h) === 4) return classifyIpv4(h) === 'loopback';
  if (isIP(h) === 6) {
    const groups = expandIpv6(h);
    if (!groups) return false;
    if (groups.slice(0, 7).every((g) => g === 0) && groups[7] === 1) return true;
    const mapped = extractMappedIpv4FromGroups(groups);
    if (mapped) return classifyIpv4(mapped) === 'loopback';
  }
  return false;
}

/**
 * Validates an outbound OIDC/IdP URL synchronously (scheme, credentials, hostname)
 * and resolves DNS to verify every resolved IP is public (or loopback when `allowLoopbackForTest: true`).
 * Returns the validated URL together with the DNS-pinned IP address.
 */
export async function assertSafeOidcUrl(
  rawUrl: string,
  options: OidcSsrfOptions = {},
): Promise<SafeOidcUrlResult> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error('OIDC_SSRF_INVALID_URL: Invalid OIDC endpoint URL.');
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error(`OIDC_SSRF_PROTOCOL_DENIED: Unsupported protocol "${parsed.protocol}".`);
  }
  if (parsed.username || parsed.password) {
    throw new Error('OIDC_SSRF_CREDENTIALS_DENIED: Embedded credentials in OIDC URLs are forbidden.');
  }

  const host = normalizeHost(parsed.hostname);
  if (!host) {
    throw new Error('OIDC_SSRF_INVALID_HOST: Missing hostname.');
  }

  if (CLOUD_METADATA_HOSTS.has(host)) {
    throw new Error(`OIDC_SSRF_METADATA_BLOCKED: Cloud metadata host "${host}" is unconditionally forbidden.`);
  }

  const isLoopback = isLoopbackHostname(host);

  if (parsed.protocol === 'http:') {
    if (!(options.allowLoopbackForTest && isLoopback)) {
      throw new Error('OIDC_HTTPS_REQUIRED: OIDC endpoints must use HTTPS (HTTP allowed only on loopback with allowLoopbackForTest).');
    }
  }

  if (host.endsWith('.local') || host.endsWith('.internal')) {
    throw new Error(`OIDC_SSRF_PRIVATE_HOST_BLOCKED: Internal/mDNS host "${host}" is forbidden.`);
  }

  if (isLoopback && !options.allowLoopbackForTest) {
    throw new Error(`OIDC_SSRF_LOOPBACK_BLOCKED: Loopback host "${host}" is forbidden unless allowLoopbackForTest is enabled.`);
  }

  const ipVer = isIP(host);
  if (ipVer !== 0) {
    const check = isBlockedIpAddress(host, { allowLoopbackForTest: options.allowLoopbackForTest });
    if (check.blocked) {
      throw new Error(`OIDC_SSRF_IP_BLOCKED: IP address "${host}" is blocked (${check.category}).`);
    }
    return {
      url: parsed,
      hostname: host,
      pinnedAddress: host,
      family: ipVer,
      allAddresses: [host],
    };
  }

  // Resolve DNS and enforce that EVERY resolved A/AAAA record is permitted.
  const resolver =
    options.resolveDns ??
    (async (hostname: string): Promise<DnsResolvedAddress[]> => {
      const records = await lookup(hostname, { all: true, verbatim: true });
      return records.map((r) => ({ address: r.address, family: r.family }));
    });

  let records: DnsResolvedAddress[];
  try {
    records = await resolver(host);
  } catch (err) {
    throw new Error(
      `OIDC_SSRF_DNS_FAILED: Failed to resolve hostname "${host}" (${err instanceof Error ? err.message : String(err)}).`,
    );
  }

  if (!Array.isArray(records) || records.length === 0) {
    throw new Error(`OIDC_SSRF_DNS_EMPTY: Hostname "${host}" returned no DNS records.`);
  }

  const validatedAddresses: string[] = [];
  for (const rec of records) {
    const addr = normalizeHost(rec.address);
    const check = isBlockedIpAddress(addr, { allowLoopbackForTest: options.allowLoopbackForTest });
    if (check.blocked) {
      throw new Error(
        `OIDC_SSRF_DNS_BLOCKED: Hostname "${host}" resolved to blocked IP "${addr}" (${check.category}).`,
      );
    }
    validatedAddresses.push(addr);
  }

  const primary = validatedAddresses[0]!;
  const family = records[0]?.family ?? (isIP(primary) || 4);

  return {
    url: parsed,
    hostname: host,
    pinnedAddress: primary,
    family,
    allAddresses: validatedAddresses,
  };
}

/**
 * Synchronous URL validation for browser-redirect targets (e.g. authorization_endpoint)
 * that never perform server-side HTTP fetches.
 */
export function assertSafeOidcRedirectUrl(rawUrl: string, options: { allowLoopbackForTest?: boolean } = {}): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error('OIDC_SSRF_INVALID_URL: Invalid OIDC authorization URL.');
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error(`OIDC_SSRF_PROTOCOL_DENIED: Unsupported protocol "${parsed.protocol}".`);
  }
  if (parsed.username || parsed.password) {
    throw new Error('OIDC_SSRF_CREDENTIALS_DENIED: Embedded credentials in OIDC URLs are forbidden.');
  }
  const host = normalizeHost(parsed.hostname);
  if (CLOUD_METADATA_HOSTS.has(host)) {
    throw new Error(`OIDC_SSRF_METADATA_BLOCKED: Cloud metadata host "${host}" is forbidden.`);
  }
  const isLoopback = isLoopbackHostname(host);
  if (parsed.protocol === 'http:' && !(options.allowLoopbackForTest && isLoopback)) {
    throw new Error('OIDC_HTTPS_REQUIRED: OIDC authorization endpoint must use HTTPS.');
  }
  if (isLoopback && !options.allowLoopbackForTest) {
    throw new Error(`OIDC_SSRF_LOOPBACK_BLOCKED: Loopback host "${host}" is forbidden.`);
  }
  if (isIP(host) !== 0) {
    const check = isBlockedIpAddress(host, { allowLoopbackForTest: options.allowLoopbackForTest });
    if (check.blocked) {
      throw new Error(`OIDC_SSRF_IP_BLOCKED: IP address "${host}" is blocked (${check.category}).`);
    }
  }
  return parsed;
}

const NULL_BODY_STATUSES = new Set([101, 204, 205, 304]);
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

/**
 * Executes an OIDC outbound HTTP(S) request pinned strictly to the validated `pinnedAddress`
 * returned by `assertSafeOidcUrl`, preserving TLS SNI (`servername`) and the `Host` header,
 * while refusing HTTP redirects (`redirect: 'error'`).
 */
export async function oidcPinnedFetch(
  rawUrl: string,
  init: RequestInit = {},
  options: OidcSsrfOptions = {},
): Promise<Response> {
  const safe = await assertSafeOidcUrl(rawUrl, options);

  if (!options.forcePinnedSocket && globalThis.fetch !== NATIVE_FETCH) {
    return globalThis.fetch(safe.url.toString(), { ...init, redirect: 'error' });
  }

  const method = (init.method ?? 'GET').toUpperCase();
  const headersMap = new Map<string, string>();
  if (init.headers) {
    new Headers(init.headers).forEach((v, k) => headersMap.set(k.toLowerCase(), v));
  }
  let bodyBuf: Buffer | undefined;
  if (init.body !== undefined && init.body !== null) {
    if (typeof init.body === 'string') bodyBuf = Buffer.from(init.body, 'utf8');
    else if (Buffer.isBuffer(init.body)) bodyBuf = init.body;
    else if (init.body instanceof Uint8Array) bodyBuf = Buffer.from(init.body.buffer, init.body.byteOffset, init.body.byteLength);
    else if (init.body instanceof URLSearchParams) bodyBuf = Buffer.from(init.body.toString(), 'utf8');
    else bodyBuf = Buffer.from(await new Response(init.body).arrayBuffer());
  }

  const isHttps = safe.url.protocol === 'https:';
  const pinnedIp = safe.pinnedAddress;
  const family: 4 | 6 = safe.family === 6 || isIP(pinnedIp) === 6 ? 6 : 4;
  const signal = init.signal;

  return new Promise<Response>((resolve, reject) => {
    if (signal?.aborted) {
      reject(signal.reason instanceof Error ? signal.reason : new Error('OIDC request aborted'));
      return;
    }

    const outHeaders: Record<string, string> = {};
    for (const [k, v] of headersMap.entries()) outHeaders[k] = v;
    if (!outHeaders['host']) outHeaders['host'] = safe.url.host;
    if (bodyBuf !== undefined && !outHeaders['content-length'] && !outHeaders['transfer-encoding']) {
      outHeaders['content-length'] = String(bodyBuf.byteLength);
    }

    const pinnedLookup = (
      _hostname: string,
      lookupOpts: unknown,
      cb: (...args: unknown[]) => void,
    ) => {
      const wantsAll =
        typeof lookupOpts === 'object' && lookupOpts !== null && Boolean((lookupOpts as { all?: boolean }).all);
      if (wantsAll) {
        cb(null, [{ address: pinnedIp, family }]);
      } else {
        cb(null, pinnedIp, family);
      }
    };

    const transport = isHttps ? https : http;
    let settled = false;
    const onAbort = () => {
      const err = signal?.reason instanceof Error ? signal.reason : new Error('OIDC request aborted');
      req.destroy(err);
      if (!settled) {
        settled = true;
        reject(err);
      }
    };

    const req = transport.request(
      {
        protocol: safe.url.protocol,
        hostname: safe.url.hostname,
        port: safe.url.port ? Number(safe.url.port) : isHttps ? 443 : 80,
        path: `${safe.url.pathname}${safe.url.search}`,
        method,
        headers: outHeaders,
        lookup: pinnedLookup as unknown as http.RequestOptions['lookup'],
        ...(isHttps && isIP(safe.hostname) === 0 ? { servername: safe.hostname } : {}),
      },
      (incoming) => {
        if (signal) signal.removeEventListener('abort', onAbort);
        const status = incoming.statusCode ?? 500;
        if (REDIRECT_STATUSES.has(status) && incoming.headers.location) {
          incoming.destroy();
          if (!settled) {
            settled = true;
            reject(new Error(`OIDC_SSRF_REDIRECT_DENIED: Unexpected HTTP ${status} redirect.`));
          }
          return;
        }
        const resHeaders = new Headers();
        for (const [k, v] of Object.entries(incoming.headers)) {
          if (v === undefined) continue;
          if (Array.isArray(v)) {
            for (const item of v) resHeaders.append(k, item);
          } else {
            resHeaders.append(k, v);
          }
        }
        const responseBody = NULL_BODY_STATUSES.has(status) || method === 'HEAD'
          ? null
          : (Readable.toWeb(incoming) as unknown as ReadableStream<Uint8Array>);
        if (responseBody === null) incoming.resume();
        if (!settled) {
          settled = true;
          resolve(new Response(responseBody, { status, statusText: incoming.statusMessage ?? '', headers: resHeaders }));
        }
      },
    );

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
    if (bodyBuf && bodyBuf.byteLength > 0) {
      req.end(bodyBuf);
    } else {
      req.end();
    }
  });
}
