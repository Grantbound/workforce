import { createServer, request as httpRequest, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { connect as netConnect, isIP, type AddressInfo, type Socket } from 'node:net';

/**
 * Outbound Egress Filter & SSRF / Cloud IMDS Blocker for isolated Bot Computers.
 * Unconditionally blocks cloud metadata endpoints under EVERY policy mode.
 */

export type EgressMode = 'deny_all' | 'allowlist_only' | 'internal_only';

export interface EgressPolicyConfig {
  mode: EgressMode;
  allowlistHosts: string[];
  /** Optional opt-in allowing explicitly allowlisted RFC1918/ULA targets in `internal_only` mode (IMDS and loopback remain unconditionally blocked). */
  allowPrivateTargets?: boolean;
}

export interface EgressDecision {
  allowed: boolean;
  reason: string;
  host: string;
  resolvedIps?: string[];
}

export type DnsLookupFn = (hostname: string) => Promise<Array<{ address: string }>>;

export interface EgressDnsOptions {
  dnsLookup?: DnsLookupFn;
}

export interface EgressProxyAuditEvent {
  at: string;
  method: string;
  targetUrl: string;
  decision: EgressDecision;
}

export interface EgressFilterProxyOptions {
  policy?: EgressPolicyConfig;
  getPolicy?: () => EgressPolicyConfig;
  onAudit?: (event: EgressProxyAuditEvent) => void;
  host?: string;
  port?: number;
  dnsLookup?: DnsLookupFn;
  connectTimeoutMs?: number;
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
  return host
    .toLowerCase()
    .trim()
    .replace(/^\[|\]$/g, '')
    .replace(/%.*$/, '')
    .replace(/\.$/, '');
}

/**
 * Parses and expands an IPv6 literal into 8 canonical 16-bit integer groups.
 * Handles compressed `::`, leading zeros (`fd00:0ec2:0:0:0:0:0:254`), and embedded IPv4
 * suffixes (`::ffff:169.254.169.254`).
 */
export function expandIpv6(ip6: string): [number, number, number, number, number, number, number, number] | undefined {
  const normalized = normalizeHostLiteral(ip6);
  if (!normalized || !normalized.includes(':')) return undefined;

  let working = normalized;
  const lastColon = working.lastIndexOf(':');
  const tail = working.slice(lastColon + 1);
  if (tail.includes('.')) {
    const octets = tail.split('.').map(Number);
    if (octets.length !== 4 || octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
      return undefined;
    }
    const [a, b, c, d] = octets as [number, number, number, number];
    const hi = ((a << 8) | b).toString(16);
    const lo = ((c << 8) | d).toString(16);
    working = `${working.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const parts = working.split('::');
  if (parts.length > 2) return undefined;

  const parseSegment = (seg: string): number[] | undefined => {
    if (!seg) return [];
    const tokens = seg.split(':');
    const out: number[] = [];
    for (const tok of tokens) {
      if (!/^[0-9a-f]{1,4}$/.test(tok)) return undefined;
      out.push(parseInt(tok, 16));
    }
    return out;
  };

  let groups: number[];
  if (parts.length === 2) {
    const left = parseSegment(parts[0] ?? '');
    const right = parseSegment(parts[1] ?? '');
    if (!left || !right) return undefined;
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return undefined;
    groups = [...left, ...Array<number>(missing).fill(0), ...right];
  } else {
    const full = parseSegment(parts[0] ?? '');
    if (!full || full.length !== 8) return undefined;
    groups = full;
  }

  if (groups.length !== 8) return undefined;
  return groups as [number, number, number, number, number, number, number, number];
}

/**
 * Formats an IPv6 literal into its full canonical 8-hextet lowercase form (zero-padded).
 */
export function normalizeIpv6(ip6: string): string | undefined {
  const groups = expandIpv6(ip6);
  if (!groups) return undefined;
  return groups.map((g) => g.toString(16).padStart(4, '0')).join(':');
}

/**
 * Extracts an embedded IPv4 address from IPv4-mapped (`::ffff:0:0/96`),
 * IPv4-compatible (`::/96`, excluding `::` and `::1`), or NAT64 (`64:ff9b::/96`) IPv6 literals.
 */
function extractMappedIpv4FromGroups(
  groups: [number, number, number, number, number, number, number, number],
): string | undefined {
  const [g0, g1, g2, g3, g4, g5, g6, g7] = groups;
  const isIpv4Mapped = g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0xffff;
  const isIpv4Compat = g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0 && (g6 !== 0 || g7 > 1);
  const isNat64WellKnown = g0 === 0x0064 && g1 === 0xff9b && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0;
  if (isIpv4Mapped || isIpv4Compat || isNat64WellKnown) {
    return `${(g6 >> 8) & 0xff}.${g6 & 0xff}.${(g7 >> 8) & 0xff}.${g7 & 0xff}`;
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
  if (a >= 224) return true; // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved + 255.255.255.255 broadcast
  return false;
}

export function isCloudImdsHost(host: string): boolean {
  const h = normalizeHostLiteral(host);
  if (CLOUD_IMDS_HOSTS.has(h)) return true;
  if (isIP(h) === 4 && isIpv4Imds(h)) return true;
  const groups = expandIpv6(h);
  if (groups) {
    const mapped = extractMappedIpv4FromGroups(groups);
    if (mapped && isIpv4Imds(mapped)) return true;
    // AWS IPv6 IMDS: fd00:ec2::254 in any compressed or expanded representation
    if (
      groups[0] === 0xfd00 &&
      groups[1] === 0x0ec2 &&
      groups[2] === 0 &&
      groups[3] === 0 &&
      groups[4] === 0 &&
      groups[5] === 0 &&
      groups[6] === 0 &&
      groups[7] === 0x0254
    ) {
      return true;
    }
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
  const groups = ipVer === 6 ? expandIpv6(h) : expandIpv6(h);
  if (groups) {
    const [g0, g1, g2, g3, g4, g5, g6, g7] = groups;
    // :: (unspecified) and ::1 (loopback)
    if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0 && g6 === 0 && (g7 === 0 || g7 === 1)) {
      return true;
    }
    const mapped = extractMappedIpv4FromGroups(groups);
    if (mapped) return isIpv4PrivateOrLoopback(mapped);
    // IPv6 ULA fc00::/7 (0xfc00..0xfdff)
    if ((g0 & 0xfe00) === 0xfc00) return true;
    // IPv6 link-local fe80::/10 (0xfe80..0xfebf)
    if ((g0 & 0xffc0) === 0xfe80) return true;
    // IPv6 site-local fec0::/10 (deprecated)
    if ((g0 & 0xffc0) === 0xfec0) return true;
    // IPv6 multicast ff00::/8 (0xff00..0xffff)
    if ((g0 & 0xff00) === 0xff00) return true;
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

function isLoopbackOrLinkLocalIp(host: string): boolean {
  const h = normalizeHostLiteral(host);
  if (h === 'localhost' || h.endsWith('.localhost') || h.endsWith('.local')) return true;
  if (isIP(h) === 4) {
    const parts = h.split('.').map(Number);
    if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
    const [a, b] = parts as [number, number, number, number];
    return a === 0 || a === 127 || (a === 169 && b === 254) || a >= 224;
  }
  const groups = expandIpv6(h);
  if (groups) {
    const [g0, g1, g2, g3, g4, g5, g6, g7] = groups;
    if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0 && g6 === 0 && (g7 === 0 || g7 === 1)) {
      return true;
    }
    const mapped = extractMappedIpv4FromGroups(groups);
    if (mapped) return isLoopbackOrLinkLocalIp(mapped);
    if ((g0 & 0xffc0) === 0xfe80) return true;
    if ((g0 & 0xffc0) === 0xfec0) return true;
    if ((g0 & 0xff00) === 0xff00) return true;
  }
  return false;
}

export async function evaluateEgressUrlWithDns(
  rawUrl: string,
  policy: EgressPolicyConfig,
  options?: EgressDnsOptions,
): Promise<EgressDecision> {
  const syncDecision = evaluateEgressUrl(rawUrl, policy);
  if (!syncDecision.allowed) return syncDecision;
  const host = syncDecision.host;
  if (isIP(host) === 0 && (policy.mode === 'allowlist_only' || policy.mode === 'internal_only')) {
    let records: Array<{ address: string }>;
    try {
      if (options?.dnsLookup) {
        records = await options.dnsLookup(host);
      } else {
        const { lookup } = await import('node:dns/promises');
        records = await lookup(host, { all: true });
      }
    } catch {
      return { allowed: false, reason: 'DNS_RESOLUTION_FAILED', host };
    }
    if (!records || records.length === 0) {
      return { allowed: false, reason: 'DNS_RESOLUTION_FAILED', host };
    }
    const resolvedIps: string[] = [];
    for (const rec of records) {
      resolvedIps.push(rec.address);
      if (isCloudImdsHost(rec.address)) {
        return { allowed: false, reason: 'CLOUD_IMDS_DNS_BLOCKED', host };
      }
      if (policy.mode === 'internal_only' && policy.allowPrivateTargets === true) {
        if (isLoopbackOrLinkLocalIp(rec.address)) {
          return { allowed: false, reason: 'LOOPBACK_LINK_LOCAL_DNS_BLOCKED', host };
        }
      } else if (isPrivateOrLoopbackIp(rec.address)) {
        return { allowed: false, reason: 'PRIVATE_RFC1918_DNS_SSRF_BLOCKED', host };
      }
    }
    return { ...syncDecision, resolvedIps };
  }
  return syncDecision;
}

function parseConnectAuthority(authority: string): { host: string; port: number; urlHost: string } | undefined {
  const raw = authority.trim();
  if (!raw) return undefined;

  let hostPart = '';
  let portPart = '';
  if (raw.startsWith('[')) {
    const closeIdx = raw.indexOf(']');
    if (closeIdx < 0) return undefined;
    hostPart = raw.slice(1, closeIdx);
    const rest = raw.slice(closeIdx + 1);
    if (rest.startsWith(':')) {
      portPart = rest.slice(1);
    } else if (rest.length > 0) {
      return undefined;
    }
  } else {
    const lastColon = raw.lastIndexOf(':');
    if (lastColon >= 0) {
      hostPart = raw.slice(0, lastColon);
      portPart = raw.slice(lastColon + 1);
    } else {
      hostPart = raw;
    }
  }

  if (!hostPart) return undefined;
  const port = portPart ? Number(portPart) : 443;
  if (!Number.isInteger(port) || port < 1 || port > 65535) return undefined;
  const urlHost = hostPart.includes(':') ? `[${hostPart}]` : hostPart;
  return { host: hostPart, port, urlHost };
}

/**
 * Local loopback HTTP & HTTPS `CONNECT` Egress Filtering Proxy Server.
 * Evaluates every HTTP request and CONNECT tunnel against `evaluateEgressUrlWithDns`
 * and rejects disallowed, IMDS, and SSRF targets with `403 Forbidden`.
 */
export class EgressFilterProxyServer {
  private policy: EgressPolicyConfig;
  private readonly getPolicyFn?: () => EgressPolicyConfig;
  private readonly onAudit?: (event: EgressProxyAuditEvent) => void;
  private readonly bindHost: string;
  private readonly bindPort: number;
  private readonly dnsLookup?: DnsLookupFn;
  private readonly connectTimeoutMs: number;
  private server?: Server;
  private _proxyUrl?: string;
  private readonly activeSockets = new Set<Socket>();

  constructor(policyOrOptions: EgressPolicyConfig | EgressFilterProxyOptions) {
    if ('mode' in policyOrOptions) {
      this.policy = policyOrOptions;
      this.bindHost = '127.0.0.1';
      this.bindPort = 0;
      this.connectTimeoutMs = 10_000;
    } else {
      this.policy = policyOrOptions.policy ?? { mode: 'deny_all', allowlistHosts: [] };
      this.getPolicyFn = policyOrOptions.getPolicy;
      this.onAudit = policyOrOptions.onAudit;
      this.bindHost = policyOrOptions.host ?? '127.0.0.1';
      this.bindPort = policyOrOptions.port ?? 0;
      this.dnsLookup = policyOrOptions.dnsLookup;
      this.connectTimeoutMs = policyOrOptions.connectTimeoutMs ?? 10_000;
    }
  }

  get proxyUrl(): string | undefined {
    return this._proxyUrl;
  }

  get listening(): boolean {
    return Boolean(this.server?.listening);
  }

  setPolicy(policy: EgressPolicyConfig): void {
    this.policy = policy;
  }

  private currentPolicy(): EgressPolicyConfig {
    return this.getPolicyFn ? this.getPolicyFn() : this.policy;
  }

  private trackSocket(socket: Socket): void {
    this.activeSockets.add(socket);
    socket.once('close', () => {
      this.activeSockets.delete(socket);
    });
  }

  async start(): Promise<string> {
    if (this.server && this._proxyUrl) {
      return this._proxyUrl;
    }

    const server = createServer((req, res) => {
      void this.handleHttpRequest(req, res);
    });

    server.on('connection', (socket) => {
      this.trackSocket(socket);
    });

    server.on('connect', (req, clientSocket, head) => {
      this.trackSocket(clientSocket as Socket);
      void this.handleConnectTunnel(req, clientSocket as Socket, head);
    });

    await new Promise<void>((resolveListen, rejectListen) => {
      const onError = (err: Error) => {
        server.off('listening', onListening);
        rejectListen(err);
      };
      const onListening = () => {
        server.off('error', onError);
        resolveListen();
      };
      server.once('error', onError);
      server.once('listening', onListening);
      server.listen(this.bindPort, this.bindHost);
    });

    const addr = server.address() as AddressInfo;
    const hostLiteral = addr.address.includes(':') ? `[${addr.address}]` : addr.address;
    this.server = server;
    this._proxyUrl = `http://${hostLiteral}:${addr.port}`;
    return this._proxyUrl;
  }

  async stop(): Promise<void> {
    const server = this.server;
    this.server = undefined;
    this._proxyUrl = undefined;

    for (const sock of [...this.activeSockets]) {
      try {
        sock.destroy();
      } catch {
        // ignore socket teardown errors
      }
    }
    this.activeSockets.clear();

    if (!server) return;
    await new Promise<void>((resolveClose) => {
      server.close(() => resolveClose());
    });
  }

  private async handleHttpRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const method = req.method ?? 'GET';
    const rawUrl = req.url ?? '';
    let targetUrl = rawUrl;
    if (!/^https?:\/\//i.test(rawUrl)) {
      const hostHeader = req.headers.host;
      targetUrl = hostHeader ? `http://${hostHeader}${rawUrl.startsWith('/') ? rawUrl : `/${rawUrl}`}` : rawUrl;
    }

    const decision = await evaluateEgressUrlWithDns(targetUrl, this.currentPolicy(), {
      dnsLookup: this.dnsLookup,
    });
    this.onAudit?.({
      at: new Date().toISOString(),
      method,
      targetUrl,
      decision,
    });

    if (!decision.allowed) {
      res.writeHead(403, {
        'Content-Type': 'application/json',
        'X-Grantbound-Egress-Reason': decision.reason,
        Connection: 'close',
      });
      res.end(JSON.stringify({ error: 'EGRESS_BLOCKED', reason: decision.reason, host: decision.host }));
      return;
    }

    let parsed: URL;
    try {
      parsed = new URL(targetUrl);
    } catch {
      res.writeHead(400, { 'Content-Type': 'application/json', Connection: 'close' });
      res.end(JSON.stringify({ error: 'INVALID_URL' }));
      return;
    }

    const headers: Record<string, string | string[] | undefined> = { ...req.headers };
    delete headers['proxy-connection'];
    delete headers['proxy-authorization'];
    headers.host = parsed.host;

    const pinnedIp = !this.dnsLookup && decision.resolvedIps?.[0] ? decision.resolvedIps[0] : undefined;
    const requestFn = parsed.protocol === 'https:' ? httpsRequest : httpRequest;
    const upstreamReq = requestFn(
      {
        protocol: parsed.protocol,
        hostname: parsed.hostname,
        port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
        path: `${parsed.pathname}${parsed.search}`,
        method,
        headers,
        timeout: this.connectTimeoutMs,
        ...(pinnedIp
          ? {
              lookup: (_hostname, _opts, cb) => {
                cb(null, pinnedIp, isIP(pinnedIp) === 6 ? 6 : 4);
              },
            }
          : {}),
      },
      (upstreamRes) => {
        res.writeHead(upstreamRes.statusCode ?? 502, upstreamRes.headers);
        upstreamRes.pipe(res);
      },
    );

    upstreamReq.on('timeout', () => {
      upstreamReq.destroy(new Error('UPSTREAM_TIMEOUT'));
    });

    upstreamReq.on('error', (err) => {
      if (!res.headersSent) {
        res.writeHead(502, { 'Content-Type': 'application/json', Connection: 'close' });
        res.end(JSON.stringify({ error: 'UPSTREAM_ERROR', detail: err.message }));
      } else {
        res.destroy();
      }
    });

    req.pipe(upstreamReq);
  }

  private async handleConnectTunnel(req: IncomingMessage, clientSocket: Socket, head: Buffer): Promise<void> {
    const authority = req.url ?? '';
    const parsed = parseConnectAuthority(authority);
    if (!parsed) {
      const invalidDecision: EgressDecision = { allowed: false, reason: 'INVALID_CONNECT_AUTHORITY', host: '' };
      this.onAudit?.({
        at: new Date().toISOString(),
        method: 'CONNECT',
        targetUrl: authority,
        decision: invalidDecision,
      });
      clientSocket.write('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
      clientSocket.destroy();
      return;
    }

    const targetUrl = `https://${parsed.urlHost}:${parsed.port}/`;
    const decision = await evaluateEgressUrlWithDns(targetUrl, this.currentPolicy(), {
      dnsLookup: this.dnsLookup,
    });
    this.onAudit?.({
      at: new Date().toISOString(),
      method: 'CONNECT',
      targetUrl,
      decision,
    });

    if (!decision.allowed) {
      clientSocket.write(
        `HTTP/1.1 403 Forbidden\r\nX-Grantbound-Egress-Reason: ${decision.reason}\r\nConnection: close\r\n\r\n`,
      );
      clientSocket.destroy();
      return;
    }

    const connectHost = !this.dnsLookup && decision.resolvedIps?.[0] ? decision.resolvedIps[0] : parsed.host;
    const upstreamSocket = netConnect({
      host: connectHost,
      port: parsed.port,
      timeout: this.connectTimeoutMs,
    });
    this.trackSocket(upstreamSocket);

    upstreamSocket.once('connect', () => {
      clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (head && head.length > 0) {
        upstreamSocket.write(head);
      }
      upstreamSocket.pipe(clientSocket);
      clientSocket.pipe(upstreamSocket);
    });

    upstreamSocket.once('timeout', () => {
      upstreamSocket.destroy(new Error('UPSTREAM_TIMEOUT'));
    });

    upstreamSocket.once('error', () => {
      if (!clientSocket.destroyed) {
        clientSocket.write('HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n');
        clientSocket.destroy();
      }
    });

    clientSocket.once('error', () => {
      upstreamSocket.destroy();
    });
  }
}


