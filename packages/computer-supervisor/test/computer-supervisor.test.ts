import assert from 'node:assert/strict';
import test from 'node:test';
import type { SpawnSyncReturns } from 'node:child_process';
import {
  ComputerSupervisor,
  deriveComputerToken,
  preflightDriver,
} from '../src/index.js';

function fakeSpawn(status: number, stdout = '', stderr = ''): SpawnSyncReturns<string> {
  return { pid: 1, output: ['', stdout, stderr], stdout, stderr, status, signal: null };
}

test('Hardware sandbox drivers fail closed with SANDBOX_DRIVER_UNAVAILABLE and never silently simulate', () => {
  const denyAll = { mode: 'deny_all' as const, allowlistHosts: [] };

  const fc = new ComputerSupervisor({ masterKey: 'k', driver: 'firecracker-kata' });
  assert.throws(
    () => fc.ensure({ orgId: 'acme', botId: 'bot_1', scopeKey: 'u1', egressPolicy: denyAll }),
    /SANDBOX_DRIVER_UNAVAILABLE/,
  );

  const gv = new ComputerSupervisor({ masterKey: 'k', driver: 'gvisor-docker' });
  assert.throws(
    () => gv.ensure({ orgId: 'acme', botId: 'bot_1', scopeKey: 'u1', egressPolicy: denyAll }),
    /SANDBOX_DRIVER_UNAVAILABLE: gvisor-docker requires Docker with the runsc runtime/,
  );

  const av = new ComputerSupervisor({ masterKey: 'k', driver: 'apple-virt-arm64' });
  assert.throws(
    () => av.ensure({ orgId: 'acme', botId: 'bot_1', scopeKey: 'u1', egressPolicy: denyAll }),
    /SANDBOX_DRIVER_UNAVAILABLE/,
  );

  // Confirm no simulated computer was leaked into state on failed preflight
  assert.equal(fc.list('acme').length, 0);
  assert.equal(gv.list('acme').length, 0);
  assert.equal(av.list('acme').length, 0);
});

test('preflightDriver accurately evaluates hardware drivers and strict in-process-sim policy', () => {
  // firecracker-kata succeeds only with linux + /dev/kvm + firecracker/kata-runtime
  const fcOk = preflightDriver('firecracker-kata', {
    platform: 'linux',
    existsSyncImpl: (p) => p === '/dev/kvm',
    spawnSyncImpl: (_cmd, args) => (args[0] === 'firecracker' ? fakeSpawn(0, '/usr/bin/firecracker\n') : fakeSpawn(1)),
  });
  assert.equal(fcOk.available, true);
  assert.equal(fcOk.isolationMode, 'hardware');

  const fcNoKvm = preflightDriver('firecracker-kata', {
    platform: 'linux',
    existsSyncImpl: () => false,
    spawnSyncImpl: () => fakeSpawn(0, '/usr/bin/firecracker\n'),
  });
  assert.equal(fcNoKvm.available, false);
  assert.equal(fcNoKvm.errorCode, 'SANDBOX_DRIVER_UNAVAILABLE');

  // apple-virt-arm64 succeeds only on darwin/arm64 with vfkit or tart
  const avOk = preflightDriver('apple-virt-arm64', {
    platform: 'darwin',
    arch: 'arm64',
    existsSyncImpl: () => false,
    spawnSyncImpl: (_cmd, args) => (args[0] === 'vfkit' ? fakeSpawn(0, '/opt/homebrew/bin/vfkit\n') : fakeSpawn(1)),
  });
  assert.equal(avOk.available, true);
  assert.equal(avOk.isolationMode, 'hardware');

  const avLinux = preflightDriver('apple-virt-arm64', {
    platform: 'linux',
    arch: 'arm64',
    spawnSyncImpl: () => fakeSpawn(0, '/usr/bin/vfkit\n'),
  });
  assert.equal(avLinux.available, false);
  assert.equal(avLinux.errorCode, 'SANDBOX_DRIVER_UNAVAILABLE');

  // gvisor-docker requires runsc in docker info
  const gvOk = preflightDriver('gvisor-docker', {
    spawnSyncImpl: (cmd) =>
      cmd === 'which'
        ? fakeSpawn(0, '/usr/bin/docker\n')
        : fakeSpawn(0, '{"runc":{},"runsc":{"path":"/usr/bin/runsc"}}'),
  });
  assert.equal(gvOk.available, true);
  assert.equal(gvOk.isolationMode, 'hardware');

  // strict in-process-sim checks
  const simDeniedStrict = preflightDriver('in-process-sim', { strictMode: true, env: {} });
  assert.equal(simDeniedStrict.available, false);
  assert.equal(simDeniedStrict.errorCode, 'SIMULATED_SANDBOX_DISABLED');

  const simAllowedEnv = preflightDriver('in-process-sim', { strictMode: true, env: { GRANTBOUND_ALLOW_SIMULATED: 'true' } });
  assert.equal(simAllowedEnv.available, true);

  const simAllowedTestEnv = preflightDriver('in-process-sim', { strictMode: true, env: { NODE_ENV: 'test' } });
  assert.equal(simAllowedTestEnv.available, true);
});

test('in-process-sim with allowSimulated: false or strictMode throws SIMULATED_SANDBOX_DISABLED', () => {
  const denyAll = { mode: 'deny_all' as const, allowlistHosts: [] };
  const blocked = new ComputerSupervisor({ masterKey: 'k', driver: 'in-process-sim', allowSimulated: false });
  assert.throws(
    () => blocked.ensure({ orgId: 'acme', botId: 'b1', scopeKey: 's1', egressPolicy: denyAll }),
    /SIMULATED_SANDBOX_DISABLED/,
  );

  const allowed = new ComputerSupervisor({ masterKey: 'k', driver: 'in-process-sim', strictMode: true, allowSimulated: true });
  const rec = allowed.ensure({ orgId: 'acme', botId: 'b1', scopeKey: 's1', egressPolicy: denyAll });
  assert.equal(rec.isolationMode, 'simulated');
  assert.equal(rec.driver, 'in-process-sim');
});

test('gvisor-docker sets hardware isolationMode when preflight succeeds', () => {
  const sup = new ComputerSupervisor({
    masterKey: 'k',
    driver: 'gvisor-docker',
    preflightOverride: () => ({ driver: 'gvisor-docker', available: true, isolationMode: 'hardware' }),
  });
  const rec = sup.ensure({
    orgId: 'acme',
    botId: 'bot_gv',
    scopeKey: 'u1',
    egressPolicy: { mode: 'deny_all', allowlistHosts: [] },
    sandboxDir: '/tmp/sb-gv',
  });
  assert.equal(rec.driver, 'gvisor-docker');
  assert.equal(rec.isolationMode, 'hardware');
});

test('Token isolation prevents cross-bot computer authentication', () => {
  const sup = new ComputerSupervisor({ masterKey: 'cluster-master', allowSimulated: true });
  const tA = deriveComputerToken('cluster-master', 'acme', 'bot_a', 'u1');
  const tB = deriveComputerToken('cluster-master', 'acme', 'bot_b', 'u1');
  assert.notEqual(tA, tB);

  sup.ensure({ orgId: 'acme', botId: 'bot_a', scopeKey: 'u1', egressPolicy: { mode: 'deny_all', allowlistHosts: [] } });
  const entry = sup.getRuntime('acme', 'bot_a', 'u1');
  assert.ok(entry);
  assert.throws(() => entry.runtime.navigate(tB, 'https://example.com'), /COMPUTER_AUTH_DENIED/);
  assert.equal(entry.runtime.verifyToken(tA), true);
});

test('Take Control lock enforces single holder, auto-expires after 30 minutes, and cullIdle suspends and evicts', () => {
  const sup = new ComputerSupervisor({ masterKey: 'k', allowSimulated: true });
  sup.ensure({ orgId: 'acme', botId: 'bot_a', scopeKey: 'ch_1', egressPolicy: { mode: 'deny_all', allowlistHosts: [] } });

  const t0 = Date.parse('2026-12-18T10:00:00.000Z');
  sup.takeControl('acme', 'bot_a', 'ch_1', 'usr_alice', t0);
  assert.throws(() => sup.assertBotMayAct('acme', 'bot_a', 'ch_1', t0 + 60_000), /HUMAN_IN_CONTROL:usr_alice/);
  assert.throws(() => sup.takeControl('acme', 'bot_a', 'ch_1', 'usr_bob', t0 + 60_000), /CONTROL_LOCKED_BY:usr_alice/);

  // After 31 minutes, lock auto-expires so bot may act and Bob can take control
  const tExpired = t0 + 31 * 60_000;
  sup.assertBotMayAct('acme', 'bot_a', 'ch_1', tExpired);
  const rec = sup.takeControl('acme', 'bot_a', 'ch_1', 'usr_bob', tExpired);
  assert.equal(rec.controlledByUserId, 'usr_bob');

  // Non-holder cannot release without forceAdmin
  assert.throws(() => sup.releaseControl('acme', 'bot_a', 'ch_1', 'usr_alice', { nowMs: tExpired + 1000 }), /CONTROL_LOCKED_BY:usr_bob/);
  sup.releaseControl('acme', 'bot_a', 'ch_1', 'usr_admin', { forceAdmin: true, nowMs: tExpired + 1000 });
  sup.assertBotMayAct('acme', 'bot_a', 'ch_1', tExpired + 2000);

  // Idle auto-suspend after 10 minutes
  const suspended = sup.cullIdle(10 * 60_000, new Date(tExpired + 15 * 60_000));
  assert.equal(suspended.length, 1);
  assert.equal(sup.list('acme')[0]?.status, 'suspended');

  // Long-stopped computer eviction
  sup.stop('acme', 'bot_a', 'ch_1');
  sup.cullIdle(10 * 60_000, new Date(tExpired + 120 * 60_000));
  assert.equal(sup.list('acme').length, 0);
});

test('firecracker-kata, apple-virt-arm64, and gvisor-docker require sandboxDir and pass exact executionMode without downgrading to simulated', () => {
  const denyAll = { mode: 'deny_all' as const, allowlistHosts: [] };

  for (const driver of ['firecracker-kata', 'apple-virt-arm64', 'gvisor-docker'] as const) {
    const sup = new ComputerSupervisor({
      masterKey: 'k',
      driver,
      preflightOverride: () => ({ driver, available: true, isolationMode: 'hardware' }),
    });

    // Missing sandboxDir must fail closed
    assert.throws(
      () => sup.ensure({ orgId: 'acme', botId: 'bot_hw', scopeKey: 'u1', egressPolicy: denyAll }),
      /SANDBOX_DRIVER_UNAVAILABLE.*sandboxDir/,
    );

    const rec = sup.ensure({
      orgId: 'acme',
      botId: 'bot_hw',
      scopeKey: 'u1',
      egressPolicy: denyAll,
      sandboxDir: '/tmp/sb-hw',
    });
    assert.equal(rec.driver, driver);
    assert.equal(rec.isolationMode, 'hardware');

    const entry = sup.getRuntime('acme', 'bot_hw', 'u1');
    assert.ok(entry);
    assert.equal(entry.runtime.getExecutionMode(), driver, `Expected executionMode=${driver}, never simulated`);
  }
});

test('computerId includes orgId and prevents cross-org collisions', () => {
  const sup = new ComputerSupervisor({ masterKey: 'k', allowSimulated: true });
  const denyAll = { mode: 'deny_all' as const, allowlistHosts: [] };

  const a = sup.ensure({ orgId: 'org_acme', botId: 'bot_1', scopeKey: 'ch_1', egressPolicy: denyAll });
  const b = sup.ensure({ orgId: 'org_globex', botId: 'bot_1', scopeKey: 'ch_1', egressPolicy: denyAll });
  assert.notEqual(a.computerId, b.computerId);
  assert.ok(a.computerId.startsWith('vm_org_acme_'));
  assert.ok(b.computerId.startsWith('vm_org_globex_'));

  // Delimiter-ambiguous org/bot pairs must also produce distinct IDs
  const c = sup.ensure({ orgId: 'a_b', botId: 'c', scopeKey: 's', egressPolicy: denyAll });
  const d = sup.ensure({ orgId: 'a', botId: 'b_c', scopeKey: 's', egressPolicy: denyAll });
  assert.notEqual(c.computerId, d.computerId);
});

test('authorizeForceRelease enforces policy checks on forceAdmin releaseControl', () => {
  const sup = new ComputerSupervisor({
    masterKey: 'k',
    allowSimulated: true,
    authorizeForceRelease: (actorUserId, record) => actorUserId === 'usr_sec_admin' && record.orgId === 'acme',
  });
  sup.ensure({ orgId: 'acme', botId: 'bot_a', scopeKey: 'ch_1', egressPolicy: { mode: 'deny_all', allowlistHosts: [] } });
  const t0 = Date.parse('2026-12-18T12:00:00.000Z');
  sup.takeControl('acme', 'bot_a', 'ch_1', 'usr_alice', t0);

  // Unauthorized actor with forceAdmin: true must be refused
  assert.throws(
    () => sup.releaseControl('acme', 'bot_a', 'ch_1', 'usr_bob', { forceAdmin: true, nowMs: t0 + 1000 }),
    /FORCE_RELEASE_DENIED:usr_bob/,
  );

  // Authorized policy actor succeeds and clears both lock fields
  const released = sup.releaseControl('acme', 'bot_a', 'ch_1', 'usr_sec_admin', { forceAdmin: true, nowMs: t0 + 2000 });
  assert.equal(released.controlledByUserId, undefined);
  assert.equal(released.controlTakenAt, undefined);
});

test('cullIdle expires stale control locks (>30m) and lifecycle teardown methods call runtime.dispose() and clear controlTakenAt', () => {
  const sup = new ComputerSupervisor({ masterKey: 'k', allowSimulated: true });
  const denyAll = { mode: 'deny_all' as const, allowlistHosts: [] };

  sup.ensure({ orgId: 'acme', botId: 'bot_idle', scopeKey: 'ch_1', egressPolicy: denyAll });
  const idleEntry = sup.getRuntime('acme', 'bot_idle', 'ch_1')!;
  let idleDisposed = 0;
  idleEntry.runtime.dispose = async () => {
    idleDisposed += 1;
  };

  // Human takes control and abandons for 35 minutes -> cullIdle must expire lock, suspend, clear controlTakenAt, and dispose
  const t0 = Date.parse('2026-12-18T10:00:00.000Z');
  sup.takeControl('acme', 'bot_idle', 'ch_1', 'usr_ghost', t0);
  const suspended = sup.cullIdle(10 * 60_000, new Date(t0 + 35 * 60_000));
  assert.equal(suspended.length, 1);
  assert.equal(idleEntry.record.status, 'suspended');
  assert.equal(idleEntry.record.controlledByUserId, undefined);
  assert.equal(idleEntry.record.controlTakenAt, undefined);
  assert.equal(idleDisposed, 1);

  // Verify stop(), suspend(), stopAllForBot(), and stopAllForScope() all clear controlTakenAt and invoke dispose()
  sup.ensure({ orgId: 'acme', botId: 'bot_s1', scopeKey: 'sc_1', egressPolicy: denyAll });
  sup.ensure({ orgId: 'acme', botId: 'bot_s2', scopeKey: 'sc_2', egressPolicy: denyAll });
  sup.ensure({ orgId: 'acme', botId: 'bot_s3', scopeKey: 'sc_shared', egressPolicy: denyAll });

  const e1 = sup.getRuntime('acme', 'bot_s1', 'sc_1')!;
  const e2 = sup.getRuntime('acme', 'bot_s2', 'sc_2')!;
  const e3 = sup.getRuntime('acme', 'bot_s3', 'sc_shared')!;
  let d1 = 0;
  let d2 = 0;
  let d3 = 0;
  e1.runtime.dispose = async () => { d1 += 1; };
  e2.runtime.dispose = async () => { d2 += 1; };
  e3.runtime.dispose = async () => { d3 += 1; };

  sup.takeControl('acme', 'bot_s1', 'sc_1', 'usr_a', t0);
  sup.stop('acme', 'bot_s1', 'sc_1');
  assert.equal(e1.record.controlledByUserId, undefined);
  assert.equal(e1.record.controlTakenAt, undefined);
  assert.equal(d1, 1);

  sup.takeControl('acme', 'bot_s2', 'sc_2', 'usr_b', t0);
  sup.stopAllForBot('acme', 'bot_s2');
  assert.equal(e2.record.controlledByUserId, undefined);
  assert.equal(e2.record.controlTakenAt, undefined);
  assert.equal(d2, 1);

  sup.takeControl('acme', 'bot_s3', 'sc_shared', 'usr_c', t0);
  sup.stopAllForScope('acme', 'sc_shared');
  assert.equal(e3.record.controlledByUserId, undefined);
  assert.equal(e3.record.controlTakenAt, undefined);
  assert.equal(d3, 1);
});
