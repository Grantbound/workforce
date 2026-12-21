import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { request as httpRequest } from 'node:http';
import { connect as netConnect } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import type { SpawnSyncReturns } from 'node:child_process';
import {
  buildBwrapArgs,
  buildGvisorDockerArgs,
  buildMacOsSbplProfile,
  ComputerAgentRuntime,
  detectGvisorDocker,
  detectOsJail,
  EgressFilterProxyServer,
  evaluateEgressUrl,
  evaluateEgressUrlWithDns,
  isCloudImdsHost,
  isPrivateOrLoopbackIp,
  scrubSandboxEnv,
  type PlaywrightRouteLike,
} from '../src/index.js';

function fakeSpawnResult(partial: Partial<SpawnSyncReturns<string>>): SpawnSyncReturns<string> {
  return {
    pid: 1234,
    output: ['', partial.stdout ?? '', partial.stderr ?? ''],
    stdout: partial.stdout ?? '',
    stderr: partial.stderr ?? '',
    status: partial.status ?? 0,
    signal: null,
    error: partial.error,
  };
}

test('scrubSandboxEnv strips ambient secrets and sanitizes proxy credentials', () => {
  const clean = scrubSandboxEnv({
    PATH: '/usr/bin:/bin',
    LANG: 'en_US.UTF-8',
    AWS_SECRET_ACCESS_KEY: 'top-secret',
    DATABASE_URL: 'postgres://admin:pass@db/prod',
    GRANTBOUND_MASTER_KEY: 'master-key',
    HTTP_PROXY: 'http://user:s3cr3t@proxy.corp.local:8080',
    HTTPS_PROXY: 'https://tok:pass@proxy.corp.local:8443',
    NO_PROXY: 'localhost',
  });
  assert.deepEqual(Object.keys(clean).sort(), ['HTTPS_PROXY', 'HTTP_PROXY', 'LANG', 'NO_PROXY', 'PATH']);
  assert.equal(clean.HTTP_PROXY, 'http://proxy.corp.local:8080');
  assert.equal(clean.HTTPS_PROXY, 'https://proxy.corp.local:8443');
  assert.equal('AWS_SECRET_ACCESS_KEY' in clean, false);
  assert.equal('DATABASE_URL' in clean, false);
});

test('evaluateEgressUrl unconditionally blocks cloud IMDS, RFC1918 SSRF, credentials, and bad protocols', () => {
  const allowAllPolicy = {
    mode: 'allowlist_only' as const,
    allowlistHosts: ['169.254.169.254', 'metadata.google.internal', '*.example.com', '10.0.0.5'],
  };
  assert.equal(evaluateEgressUrl('http://169.254.169.254/latest/meta-data/', allowAllPolicy).allowed, false);
  assert.equal(evaluateEgressUrl('http://169.254.169.254/latest/meta-data/', allowAllPolicy).reason, 'CLOUD_IMDS_BLOCKED');
  assert.equal(evaluateEgressUrl('http://[::ffff:169.254.169.254]/latest', allowAllPolicy).reason, 'CLOUD_IMDS_BLOCKED');
  assert.equal(evaluateEgressUrl('http://metadata.google.internal/computeMetadata/v1/', allowAllPolicy).reason, 'CLOUD_IMDS_BLOCKED');
  assert.equal(evaluateEgressUrl('https://10.0.0.5/internal', allowAllPolicy).reason, 'PRIVATE_RFC1918_SSRF_BLOCKED');
  assert.equal(evaluateEgressUrl('https://user:pass@api.example.com/', allowAllPolicy).reason, 'URL_CREDENTIALS_DENIED');
  assert.equal(evaluateEgressUrl('file:///etc/passwd', allowAllPolicy).allowed, false);

  const ok = evaluateEgressUrl('https://api.example.com/v1/data', allowAllPolicy);
  assert.equal(ok.allowed, true);
  assert.equal(ok.reason, 'ALLOWLIST_MATCH');

  const denyAll = evaluateEgressUrl('https://api.example.com/v1/data', { mode: 'deny_all', allowlistHosts: ['api.example.com'] });
  assert.equal(denyAll.allowed, false);
  assert.equal(denyAll.reason, 'EGRESS_DENY_ALL');
});

test('detectOsJail detects Linux bwrap or reports unavailable cleanly', () => {
  const found = detectOsJail('linux', (cmd) => {
    if (cmd === 'which') return fakeSpawnResult({ stdout: '/usr/bin/bwrap\n', status: 0 });
    return fakeSpawnResult({ stdout: 'bubblewrap 0.9.0\n', status: 0 });
  });
  assert.equal(found.available, true);
  assert.equal(found.mechanism, 'bwrap');
  assert.equal(found.binaryPath, '/usr/bin/bwrap');

  const missing = detectOsJail('linux', () => fakeSpawnResult({ status: 1 }));
  assert.equal(missing.available, false);
  assert.equal(missing.mechanism, 'none');

  const unsupported = detectOsJail('win32');
  assert.equal(unsupported.available, false);
  assert.equal(unsupported.mechanism, 'none');
});

test('buildBwrapArgs and buildMacOsSbplProfile enforce strict filesystem confinement and POSIX ulimits', () => {
  const bwrapArgs = buildBwrapArgs('/tmp/bot-sb', 'echo hello', true);
  assert.ok(bwrapArgs.includes('--unshare-all'));
  assert.ok(bwrapArgs.includes('--die-with-parent'));
  assert.ok(bwrapArgs.includes('/lib64'));
  assert.ok(bwrapArgs.includes('--tmpfs'));
  assert.ok(bwrapArgs.includes('--chdir'));
  const shellCmd = bwrapArgs[bwrapArgs.length - 1] ?? '';
  assert.match(shellCmd, /ulimit -t 15/);
  assert.match(shellCmd, /ulimit -n 256/);

  const sbpl = buildMacOsSbplProfile('/tmp/bot-sb', '/Users/alice');
  assert.match(sbpl, /\(deny file-write\*\)/);
  assert.match(sbpl, /\/tmp\/bot-sb/);
  assert.match(sbpl, /\/Users\/alice\/\.ssh/);
  assert.match(sbpl, /\/Users\/alice\/\.aws/);
  assert.match(sbpl, /\/Users\/alice\/\.kube/);
  assert.match(sbpl, /\/Users\/alice\/\.gnupg/);
  assert.match(sbpl, /\/Users\/alice\/\.docker/);
  assert.match(sbpl, /\/etc\/shadow/);
});

test('subprocess mode fails closed with OS_SANDBOX_UNAVAILABLE when no OS jail exists unless explicitly opted in', () => {
  const dir = mkdtempSync(join(tmpdir(), 'gb-agent-test-'));
  try {
    const token = 'tok-123456';
    const strictRuntime = new ComputerAgentRuntime(
      token,
      { mode: 'deny_all', allowlistHosts: [] },
      {
        executionMode: 'subprocess',
        sandboxDir: dir,
        osJailDetector: () => ({ available: false, mechanism: 'none', reason: 'bwrap not installed' }),
      },
    );
    assert.throws(() => strictRuntime.executeShell(token, 'echo hi'), /OS_SANDBOX_UNAVAILABLE/);

    // When allowUnsandboxedSubprocess is explicitly true, executes with ulimit and scrubbed env
    const optInRuntime = new ComputerAgentRuntime(
      token,
      { mode: 'deny_all', allowlistHosts: [] },
      {
        executionMode: 'subprocess',
        sandboxDir: dir,
        allowUnsandboxedSubprocess: true,
        osJailDetector: () => ({ available: false, mechanism: 'none', reason: 'bwrap not installed' }),
      },
    );
    const entry = optInRuntime.executeShell(token, 'echo ok && env', {
      PATH: '/usr/bin:/bin',
      SECRET_TOKEN: 'must-not-leak',
    });
    assert.equal(entry.exitCode, 0);
    assert.equal(entry.simulated, false);
    assert.match(entry.output, /ok/);
    assert.equal(entry.output.includes('must-not-leak'), false);
    assert.deepEqual(entry.scrubbedEnvKeys, ['PATH']);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('subprocess mode invokes bwrap when OS jail is available', () => {
  const token = 'tok-bwrap';
  let capturedCmd = '';
  let capturedArgs: readonly string[] = [];
  const runtime = new ComputerAgentRuntime(
    token,
    { mode: 'deny_all', allowlistHosts: [] },
    {
      executionMode: 'subprocess',
      sandboxDir: '/tmp/sb-bwrap',
      osJailDetector: () => ({ available: true, mechanism: 'bwrap', binaryPath: '/usr/bin/bwrap' }),
      spawnSyncImpl: (cmd, args) => {
        capturedCmd = cmd;
        capturedArgs = args;
        return fakeSpawnResult({ stdout: 'jailed-ok\n', status: 0 });
      },
    },
  );
  const res = runtime.executeShell(token, 'ls -la', { PATH: '/usr/bin', AWS_SECRET_ACCESS_KEY: 'nope' });
  assert.equal(capturedCmd, '/usr/bin/bwrap');
  assert.ok(capturedArgs.includes('--unshare-all'));
  assert.equal(res.output, 'jailed-ok');
  assert.equal(res.simulated, false);
});

test('detectGvisorDocker and gvisor-docker execution mode enforce runsc preflight and hardened container flags', () => {
  const noRunsc = detectGvisorDocker((cmd) => {
    if (cmd === 'which') return fakeSpawnResult({ stdout: '/usr/bin/docker\n', status: 0 });
    return fakeSpawnResult({ stdout: '{"runc":{"path":"runc"}}', status: 0 });
  });
  assert.equal(noRunsc.available, false);
  assert.equal(noRunsc.runscConfigured, false);

  const withRunsc = detectGvisorDocker((cmd) => {
    if (cmd === 'which') return fakeSpawnResult({ stdout: '/usr/bin/docker\n', status: 0 });
    return fakeSpawnResult({ stdout: '{"runc":{"path":"runc"},"runsc":{"path":"/usr/bin/runsc"}}', status: 0 });
  });
  assert.equal(withRunsc.available, true);
  assert.equal(withRunsc.runscConfigured, true);

  const token = 'tok-gvisor';
  const failRuntime = new ComputerAgentRuntime(
    token,
    { mode: 'deny_all', allowlistHosts: [] },
    {
      executionMode: 'gvisor-docker',
      sandboxDir: '/tmp/sb-gvisor',
      gvisorDetector: () => noRunsc,
    },
  );
  assert.throws(() => failRuntime.executeShell(token, 'id'), /GVISOR_DOCKER_UNAVAILABLE/);

  let invokedCmd = '';
  let invokedArgs: readonly string[] = [];
  const okRuntime = new ComputerAgentRuntime(
    token,
    { mode: 'deny_all', allowlistHosts: [] },
    {
      executionMode: 'gvisor-docker',
      sandboxDir: '/tmp/sb-gvisor',
      containerImage: 'alpine:3.20',
      gvisorDetector: () => withRunsc,
      spawnSyncImpl: (cmd, args) => {
        invokedCmd = cmd;
        invokedArgs = args;
        return fakeSpawnResult({ stdout: 'uid=0(root)\n', status: 0 });
      },
    },
  );
  const res = okRuntime.executeShell(token, 'id', { PATH: '/bin', DB_PASS: 'secret' });
  assert.equal(invokedCmd, '/usr/bin/docker');
  assert.equal(res.simulated, false);
  const expectedPrefix = buildGvisorDockerArgs('/tmp/sb-gvisor', 'id', 'alpine:3.20', { PATH: '/bin' });
  assert.deepEqual(invokedArgs, expectedPrefix);
  assert.ok(invokedArgs.includes('--runtime=runsc'));
  assert.ok(invokedArgs.includes('--network=none'));
  assert.ok(invokedArgs.includes('--read-only'));
  assert.ok(invokedArgs.includes('--cap-drop=ALL'));
  assert.ok(invokedArgs.includes('--security-opt=no-new-privileges'));
  assert.ok(invokedArgs.includes('--pids-limit=64'));
  assert.ok(invokedArgs.includes('--memory=256m'));
  assert.ok(invokedArgs.includes('--cpus=1'));
  assert.equal(invokedArgs.some((a) => a.includes('DB_PASS')), false);
});

test('enableLiveBrowser checks egress first and fails closed with LIVE_BROWSER_UNAVAILABLE if CDP is unreachable', async () => {
  const token = 'tok-browser';
  let fetchCalled = false;
  const runtime = new ComputerAgentRuntime(
    token,
    { mode: 'allowlist_only', allowlistHosts: ['example.com'] },
    {
      enableLiveBrowser: true,
      cdpEndpoint: 'http://127.0.0.1:9222',
      fetchImpl: (async () => {
        fetchCalled = true;
        throw new Error('ECONNREFUSED');
      }) as typeof fetch,
    },
  );

  // Blocked IMDS URL must be rejected by egress proxy before touching CDP
  const blocked = await runtime.navigateAsync(token, 'http://169.254.169.254/latest/meta-data/');
  assert.equal(blocked.decision.allowed, false);
  assert.equal(blocked.decision.reason, 'CLOUD_IMDS_BLOCKED');
  assert.equal(fetchCalled, false);

  // Allowed URL with unreachable CDP must fail closed with LIVE_BROWSER_UNAVAILABLE (never simulate)
  const internalRuntime = new ComputerAgentRuntime(
    token,
    { mode: 'internal_only', allowlistHosts: ['intranet.corp'] },
    {
      enableLiveBrowser: true,
      cdpEndpoint: 'http://127.0.0.1:19222',
      dnsLookupImpl: async () => [{ address: '93.184.216.34' }],
      fetchImpl: (async () => {
        fetchCalled = true;
        throw new Error('ECONNREFUSED');
      }) as typeof fetch,
    },
  );
  await assert.rejects(
    () => internalRuntime.navigateAsync(token, 'https://intranet.corp/dashboard'),
    /LIVE_BROWSER_UNAVAILABLE/,
  );
  assert.equal(fetchCalled, true);
});

test('evaluateEgressUrl and evaluateEgressUrlWithDns block expanded IPv6 IMDS, multicast, reserved IPv4, and DNS SSRF in both modes', async () => {
  const allowPolicy = {
    mode: 'allowlist_only' as const,
    allowlistHosts: ['api.example.com', 'fd00:0ec2:0:0:0:0:0:254', 'fd00:0ec2::254', 'ff02::1', '224.0.0.1', '240.0.0.1'],
  };
  const internalPolicy = {
    mode: 'internal_only' as const,
    allowlistHosts: ['svc.internal.corp', 'fd00:0ec2:0:0:0:0:0:254'],
  };

  // Expanded & leading-zero IPv6 IMDS blocked in every mode
  assert.equal(isCloudImdsHost('fd00:0ec2::254'), true);
  assert.equal(isCloudImdsHost('fd00:0ec2:0:0:0:0:0:254'), true);
  assert.equal(evaluateEgressUrl('http://[fd00:0ec2::254]/latest/meta-data/', allowPolicy).reason, 'CLOUD_IMDS_BLOCKED');
  assert.equal(evaluateEgressUrl('http://[fd00:0ec2:0:0:0:0:0:254]/latest/meta-data/', internalPolicy).reason, 'CLOUD_IMDS_BLOCKED');

  // IPv6 multicast ff00::/8 and IPv4 multicast/reserved >= 224.0.0.0
  assert.equal(isPrivateOrLoopbackIp('ff02::1'), true);
  assert.equal(isPrivateOrLoopbackIp('224.0.0.1'), true);
  assert.equal(isPrivateOrLoopbackIp('240.0.0.1'), true);
  assert.equal(isPrivateOrLoopbackIp('255.255.255.255'), true);
  assert.equal(evaluateEgressUrl('http://[ff02::1]/', allowPolicy).reason, 'PRIVATE_RFC1918_SSRF_BLOCKED');
  assert.equal(evaluateEgressUrl('http://224.0.0.1/', allowPolicy).reason, 'PRIVATE_RFC1918_SSRF_BLOCKED');
  assert.equal(evaluateEgressUrl('http://240.0.0.1/', allowPolicy).reason, 'PRIVATE_RFC1918_SSRF_BLOCKED');

  // DNS IMDS & private-IP verification runs for BOTH allowlist_only AND internal_only
  const imdsInAllowlist = await evaluateEgressUrlWithDns('https://api.example.com/', allowPolicy, {
    dnsLookup: async () => [{ address: 'fd00:0ec2:0:0:0:0:0:254' }],
  });
  assert.equal(imdsInAllowlist.allowed, false);
  assert.equal(imdsInAllowlist.reason, 'CLOUD_IMDS_DNS_BLOCKED');

  const imdsInInternal = await evaluateEgressUrlWithDns('https://svc.internal.corp/', internalPolicy, {
    dnsLookup: async () => [{ address: '169.254.169.254' }],
  });
  assert.equal(imdsInInternal.allowed, false);
  assert.equal(imdsInInternal.reason, 'CLOUD_IMDS_DNS_BLOCKED');

  const rfc1918InInternal = await evaluateEgressUrlWithDns('https://svc.internal.corp/', internalPolicy, {
    dnsLookup: async () => [{ address: '10.0.0.12' }],
  });
  assert.equal(rfc1918InInternal.allowed, false);
  assert.equal(rfc1918InInternal.reason, 'PRIVATE_RFC1918_DNS_SSRF_BLOCKED');

  const okInInternal = await evaluateEgressUrlWithDns('https://svc.internal.corp/', internalPolicy, {
    dnsLookup: async () => [{ address: '93.184.216.34' }],
  });
  assert.equal(okInInternal.allowed, true);
  assert.deepEqual(okInInternal.resolvedIps, ['93.184.216.34']);
});

test('EgressFilterProxyServer binds to loopback 127.0.0.1:0 and rejects HTTP & CONNECT requests to IMDS and RFC1918 with 403', async () => {
  const auditEvents: Array<{ method: string; targetUrl: string; allowed: boolean; reason: string }> = [];
  const proxy = new EgressFilterProxyServer({
    policy: {
      mode: 'allowlist_only',
      allowlistHosts: ['169.254.169.254', '10.0.0.5', 'api.example.com'],
    },
    onAudit: (ev) => {
      auditEvents.push({
        method: ev.method,
        targetUrl: ev.targetUrl,
        allowed: ev.decision.allowed,
        reason: ev.decision.reason,
      });
    },
  });

  const proxyUrl = await proxy.start();
  try {
    assert.match(proxyUrl, /^http:\/\/127\.0\.0\.1:\d+$/);
    assert.equal(proxy.proxyUrl, proxyUrl);
    const parsedProxy = new URL(proxyUrl);
    const proxyPort = Number(parsedProxy.port);

    // 1. Plain HTTP proxy request to AWS IMDS must return 403 Forbidden
    const imdsRes = await new Promise<{ statusCode: number; body: string }>((resolveReq, rejectReq) => {
      const req = httpRequest(
        {
          host: '127.0.0.1',
          port: proxyPort,
          method: 'GET',
          path: 'http://169.254.169.254/latest/meta-data/',
          headers: { Host: '169.254.169.254' },
        },
        (res) => {
          let body = '';
          res.on('data', (chunk) => {
            body += String(chunk);
          });
          res.on('end', () => resolveReq({ statusCode: res.statusCode ?? 0, body }));
        },
      );
      req.on('error', rejectReq);
      req.end();
    });
    assert.equal(imdsRes.statusCode, 403);
    assert.match(imdsRes.body, /CLOUD_IMDS_BLOCKED/);

    // 2. Plain HTTP proxy request to RFC1918 10.0.0.5 must return 403 Forbidden
    const rfcRes = await new Promise<{ statusCode: number; body: string }>((resolveReq, rejectReq) => {
      const req = httpRequest(
        {
          host: '127.0.0.1',
          port: proxyPort,
          method: 'GET',
          path: 'http://10.0.0.5/admin',
          headers: { Host: '10.0.0.5' },
        },
        (res) => {
          let body = '';
          res.on('data', (chunk) => {
            body += String(chunk);
          });
          res.on('end', () => resolveReq({ statusCode: res.statusCode ?? 0, body }));
        },
      );
      req.on('error', rejectReq);
      req.end();
    });
    assert.equal(rfcRes.statusCode, 403);
    assert.match(rfcRes.body, /PRIVATE_RFC1918_SSRF_BLOCKED/);

    // 3. HTTPS CONNECT tunnel to IMDS must return 403 Forbidden
    const connectImds = await new Promise<string>((resolveSock, rejectSock) => {
      const sock = netConnect({ host: '127.0.0.1', port: proxyPort }, () => {
        sock.write('CONNECT 169.254.169.254:443 HTTP/1.1\r\nHost: 169.254.169.254:443\r\n\r\n');
      });
      let data = '';
      sock.on('data', (chunk) => {
        data += chunk.toString('utf8');
      });
      sock.on('end', () => resolveSock(data));
      sock.on('close', () => resolveSock(data));
      sock.on('error', rejectSock);
    });
    assert.match(connectImds, /^HTTP\/1\.1 403 Forbidden/);
    assert.match(connectImds, /CLOUD_IMDS_BLOCKED/);

    // 4. HTTPS CONNECT tunnel to RFC1918 10.0.0.5 must return 403 Forbidden
    const connectRfc = await new Promise<string>((resolveSock, rejectSock) => {
      const sock = netConnect({ host: '127.0.0.1', port: proxyPort }, () => {
        sock.write('CONNECT 10.0.0.5:443 HTTP/1.1\r\nHost: 10.0.0.5:443\r\n\r\n');
      });
      let data = '';
      sock.on('data', (chunk) => {
        data += chunk.toString('utf8');
      });
      sock.on('end', () => resolveSock(data));
      sock.on('close', () => resolveSock(data));
      sock.on('error', rejectSock);
    });
    assert.match(connectRfc, /^HTTP\/1\.1 403 Forbidden/);
    assert.match(connectRfc, /PRIVATE_RFC1918_SSRF_BLOCKED/);

    assert.equal(auditEvents.length, 4);
    assert.equal(auditEvents.every((e) => !e.allowed), true);
  } finally {
    await proxy.stop();
    assert.equal(proxy.listening, false);
    assert.equal(proxy.proxyUrl, undefined);
  }
});

test('verifyToken handles multi-byte UTF-8 tokens safely without throwing RangeError', () => {
  const runtime = new ComputerAgentRuntime('abcd');
  // 'éééé' has JS .length === 4, but UTF-8 byteLength === 8
  assert.equal(runtime.verifyToken('éééé'), false);
  assert.equal(runtime.verifyToken('abcd'), true);
});

test('subprocess mode fails closed with OS_SANDBOX_DIR_REQUIRED when sandboxDir is missing', () => {
  const token = 'tok-sub-nodir';
  const runtime = new ComputerAgentRuntime(
    token,
    { mode: 'deny_all', allowlistHosts: [] },
    { executionMode: 'subprocess' },
  );
  assert.throws(() => runtime.executeShell(token, 'echo hi'), /OS_SANDBOX_DIR_REQUIRED/);
});

test('firecracker-kata and apple-virt-arm64 modes fail closed when unavailable and execute via configured hypervisor when available', () => {
  const token = 'tok-hv';

  // Fail closed when unavailable
  const kataUnavailable = new ComputerAgentRuntime(
    token,
    { mode: 'deny_all', allowlistHosts: [] },
    {
      executionMode: 'firecracker-kata',
      sandboxDir: '/tmp/sb-kata',
      firecrackerKataDetector: () => ({ available: false, mechanism: 'none', reason: 'no /dev/kvm' }),
    },
  );
  assert.throws(() => kataUnavailable.executeShell(token, 'uname -a'), /HYPERVISOR_SANDBOX_UNAVAILABLE/);

  const avUnavailable = new ComputerAgentRuntime(
    token,
    { mode: 'deny_all', allowlistHosts: [] },
    {
      executionMode: 'apple-virt-arm64',
      sandboxDir: '/tmp/sb-av',
      appleVirtDetector: () => ({ available: false, mechanism: 'none', reason: 'not darwin/arm64' }),
    },
  );
  assert.throws(() => avUnavailable.executeShell(token, 'uname -a'), /HYPERVISOR_SANDBOX_UNAVAILABLE/);

  // firecracker-kata executes via docker --runtime=kata --network=none --read-only
  let kataCmd = '';
  let kataArgs: readonly string[] = [];
  const kataOk = new ComputerAgentRuntime(
    token,
    { mode: 'deny_all', allowlistHosts: [] },
    {
      executionMode: 'firecracker-kata',
      sandboxDir: '/tmp/sb-kata',
      firecrackerKataDetector: () => ({
        available: true,
        mechanism: 'docker-kata',
        dockerPath: '/usr/bin/docker',
        runtimeName: 'kata',
      }),
      spawnSyncImpl: (cmd, args) => {
        kataCmd = cmd;
        kataArgs = args;
        return fakeSpawnResult({ stdout: 'kata-ok\n', status: 0 });
      },
    },
  );
  const kataRes = kataOk.executeShell(token, 'id', { PATH: '/bin', AWS_SECRET_ACCESS_KEY: 'nope' });
  assert.equal(kataCmd, '/usr/bin/docker');
  assert.ok(kataArgs.includes('--runtime=kata'));
  assert.ok(kataArgs.includes('--network=none'));
  assert.ok(kataArgs.includes('--read-only'));
  assert.equal(kataRes.simulated, false);
  assert.equal(kataRes.output, 'kata-ok');

  // apple-virt-arm64 executes via tart exec
  let avCmd = '';
  let avArgs: readonly string[] = [];
  const avOk = new ComputerAgentRuntime(
    token,
    { mode: 'deny_all', allowlistHosts: [] },
    {
      executionMode: 'apple-virt-arm64',
      sandboxDir: '/tmp/sb-av',
      appleVirtDetector: () => ({
        available: true,
        mechanism: 'tart',
        binaryPath: '/opt/homebrew/bin/tart',
        vmName: 'gb-sandbox-arm64',
      }),
      spawnSyncImpl: (cmd, args) => {
        avCmd = cmd;
        avArgs = args;
        return fakeSpawnResult({ stdout: 'tart-ok\n', status: 0 });
      },
    },
  );
  const avRes = avOk.executeShell(token, 'uname -m');
  assert.equal(avCmd, '/opt/homebrew/bin/tart');
  assert.equal(avArgs[0], 'exec');
  assert.equal(avArgs[1], 'gb-sandbox-arm64');
  assert.equal(avRes.simulated, false);
  assert.equal(avRes.output, 'tart-ok');
});

test('interactive browser actions, Playwright page.route egress filter, persistent cwd, and dispose() work cleanly', async () => {
  const token = 'tok-interactive';

  // 1. Simulated interactive browser actions & persistent cwd
  const sim = new ComputerAgentRuntime(token, { mode: 'allowlist_only', allowlistHosts: ['example.com'] });
  sim.navigate(token, 'https://example.com/app');
  const clickSim = await sim.clickAsync(token, '#submit-btn');
  assert.equal(clickSim.ok, true);
  assert.equal(clickSim.simulated, true);
  const typeSim = await sim.typeAsync(token, '#search', 'hello');
  assert.equal(typeSim.ok, true);
  const shotSim = await sim.screenshotAsync(token);
  assert.equal(shotSim.mimeType, 'image/svg+xml');
  assert.equal(shotSim.simulated, true);
  assert.match(Buffer.from(shotSim.dataBase64, 'base64').toString('utf8'), /<svg /);

  const cdOk = sim.executeShell(token, 'cd sub/dir');
  assert.equal(cdOk.exitCode, 0);
  assert.equal(sim.getCwd(token), '/workspace/sub/dir');
  assert.equal(sim.executeShell(token, 'pwd').output, '/workspace/sub/dir');
  const cdEscape = sim.executeShell(token, 'cd ../../../../etc');
  assert.equal(cdEscape.exitCode, 1);
  assert.equal(sim.getCwd(token), '/workspace/sub/dir');

  // 2. Live Playwright session with page.route egress blocking + clickAsync/typeAsync/screenshotAsync + dispose()
  let registeredRouteHandler: ((route: PlaywrightRouteLike) => Promise<void> | void) | undefined;
  let pageClosed = false;
  let contextClosed = false;
  let browserClosed = false;
  let launchCount = 0;
  let currentUrl = 'about:blank';
  let typedVal = '';

  const live = new ComputerAgentRuntime(
    token,
    { mode: 'allowlist_only', allowlistHosts: ['example.com'] },
    {
      enableLiveBrowser: true,
      dnsLookupImpl: async () => [{ address: '93.184.216.34' }],
      playwrightLoader: async () => ({
        chromium: {
          connectOverCDP: async () => {
            throw new Error('unused');
          },
          launch: async () => {
            launchCount += 1;
            return {
              newContext: async () => ({
                newPage: async () => ({
                  route: async (_pattern, handler) => {
                    registeredRouteHandler = handler;
                  },
                  goto: async (u) => {
                    currentUrl = u;
                  },
                  title: async () => 'Example Live App',
                  url: () => currentUrl,
                  evaluate: async () => `Rendered:${typedVal}` as never,
                  click: async () => {
                    currentUrl = 'https://example.com/clicked';
                  },
                  fill: async (_sel, val) => {
                    typedVal = val;
                  },
                  screenshot: async () => Buffer.from([0x89, 0x50, 0x4e, 0x47]),
                  close: async () => {
                    pageClosed = true;
                  },
                }),
                close: async () => {
                  contextClosed = true;
                },
              }),
              close: async () => {
                browserClosed = true;
              },
            };
          },
        },
      }),
    },
  );

  const nav = await live.navigateAsync(token, 'https://example.com/start');
  assert.equal(nav.decision.allowed, true);
  assert.equal(nav.page?.simulated, false);
  assert.equal(launchCount, 1);
  assert.ok(registeredRouteHandler, 'page.route egress handler must be registered');

  // Verify page.route aborts redirects/subresources to IMDS & RFC1918 and allows allowlisted host
  let aborted = false;
  let continued = false;
  await registeredRouteHandler!({
    request: () => ({ url: () => 'http://169.254.169.254/latest/meta-data/' }),
    abort: async () => {
      aborted = true;
    },
    continue: async () => {
      continued = true;
    },
  });
  assert.equal(aborted, true);
  assert.equal(continued, false);

  aborted = false;
  continued = false;
  await registeredRouteHandler!({
    request: () => ({ url: () => 'https://example.com/script.js' }),
    abort: async () => {
      aborted = true;
    },
    continue: async () => {
      continued = true;
    },
  });
  assert.equal(aborted, false);
  assert.equal(continued, true);

  // Interactive actions reuse the active page (no second browser launch)
  const typed = await live.typeAsync(token, 'input#q', 'grantbound');
  assert.equal(typed.simulated, false);
  const clicked = await live.clickAsync(token, 'button#go');
  assert.equal(clicked.simulated, false);
  assert.equal(clicked.page.url, 'https://example.com/clicked');
  const shot = await live.screenshotAsync(token);
  assert.equal(shot.mimeType, 'image/png');
  assert.equal(shot.simulated, false);
  assert.equal(Buffer.from(shot.dataBase64, 'base64')[0], 0x89);
  assert.equal(launchCount, 1);

  // Start proxy and ensure dispose() tears down both browser and proxy cleanly
  const pUrl = await live.startEgressProxy(token);
  assert.match(pUrl, /^http:\/\/127\.0\.0\.1:\d+$/);
  await live.dispose();
  assert.equal(pageClosed, true);
  assert.equal(contextClosed, true);
  assert.equal(browserClosed, true);
  assert.equal(live.getEgressProxyUrl(token), undefined);
});
