import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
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
  evaluateEgressUrl,
  scrubSandboxEnv,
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
