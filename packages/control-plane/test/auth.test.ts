import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { Server } from 'node:http';
import { hashPassword, SESSION_COOKIE_NAME, verifyPassword } from '../src/auth.js';
import { WorkforceEngine } from '../src/runtime.js';
import { createWorkforceServer } from '../src/server.js';

async function startHttpServer(dataDir: string): Promise<{ engine: WorkforceEngine; server: Server; origin: string; api: string }> {
  const engine = new WorkforceEngine({ dataDir });
  const server = createWorkforceServer({ engine });
  await new Promise<void>((resolveListen) => server.listen(0, '127.0.0.1', resolveListen));
  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : 0;
  const origin = `http://127.0.0.1:${port}`;
  return { engine, server, origin, api: `${origin}/api/v1/orgs/default` };
}

async function stopHttpServer(server: Server, engine: WorkforceEngine): Promise<void> {
  await new Promise<void>((resolveClose) => server.close(() => resolveClose()));
  engine.close();
}

function extractCookieHeader(res: Response): string {
  const raw = res.headers.get('set-cookie') ?? '';
  const firstPart = raw.split(';')[0]?.trim() ?? '';
  return firstPart;
}

test('hashPassword and verifyPassword use salted scrypt in constant time', () => {
  const hashA = hashPassword('correct-horse-battery');
  const hashB = hashPassword('correct-horse-battery');
  assert.notEqual(hashA, hashB, 'salted hashes must differ for the same password');
  assert.equal(verifyPassword('correct-horse-battery', hashA), true);
  assert.equal(verifyPassword('wrong-password', hashA), false);
  assert.equal(verifyPassword('correct-horse-battery', 'malformed-hash'), false);
  assert.equal(verifyPassword('correct-horse-battery', 'bcrypt$abc$def'), false);
});

test('Session auth lifecycle: signup cookie, session enforcement, logout, login, password change, deactivation, legacy upgrade, and restart persistence', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'gb-wf-auth-'));
  let ctx = await startHttpServer(dataDir);

  try {
    // 1. Fresh workspace reports unauthenticated + hasUsers=false
    const meInitial = await fetch(`${ctx.api}/auth/me`);
    assert.equal(meInitial.status, 200);
    const meInitialBody = (await meInitial.json()) as { authenticated: boolean; hasUsers: boolean };
    assert.equal(meInitialBody.authenticated, false);
    assert.equal(meInitialBody.hasUsers, false);

    // 2. First admin user signup issues HttpOnly session cookie
    const signupRes = await fetch(`${ctx.api}/users`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        displayName: 'Alex Admin',
        email: 'alex@acme.test',
        password: 'admin-password-123',
        roles: ['admin', 'member'],
        groups: ['all-employees', 'approvers'],
      }),
    });
    assert.equal(signupRes.status, 201);
    const setCookieHeader = signupRes.headers.get('set-cookie') ?? '';
    assert.match(setCookieHeader, new RegExp(`${SESSION_COOKIE_NAME}=`));
    assert.match(setCookieHeader, /HttpOnly/i);
    const adminCookie = extractCookieHeader(signupRes);
    const { user: admin } = (await signupRes.json()) as { user: { id: string; email: string } };

    // Duplicate email rejected with 409 (authenticated as admin)
    const dupRes = await fetch(`${ctx.api}/users`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
      body: JSON.stringify({ displayName: 'Alex Clone', email: 'ALEX@acme.test', password: 'another-password' }),
    });
    assert.equal(dupRes.status, 409);

    // Add a second user (Bob Member) with a password
    const bobRes = await fetch(`${ctx.api}/users`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
      body: JSON.stringify({
        displayName: 'Bob Member',
        email: 'bob@acme.test',
        password: 'bob-password-123',
        roles: ['member'],
      }),
    });
    assert.equal(bobRes.status, 201);
    assert.equal(bobRes.headers.get('set-cookie'), null, 'creating secondary users must not overwrite admin cookie');
    const { user: bob } = (await bobRes.json()) as { user: { id: string } };

    // 3. /auth/me validates cookie & /state ALWAYS enforces session and blocks ?userId= spoofing
    const meAuthed = await fetch(`${ctx.api}/auth/me`, { headers: { Cookie: adminCookie } });
    const meAuthedBody = (await meAuthed.json()) as { authenticated: boolean; hasUsers: boolean; user?: { id: string } };
    assert.equal(meAuthedBody.authenticated, true);
    assert.equal(meAuthedBody.hasUsers, true);
    assert.equal(meAuthedBody.user?.id, admin.id);

    const stateUnauth = await fetch(`${ctx.api}/state`);
    assert.equal(stateUnauth.status, 401);

    const stateSpoofed = await fetch(`${ctx.api}/state?userId=${bob.id}`, {
      headers: { Cookie: adminCookie },
    });
    assert.equal(stateSpoofed.status, 200);
    const stateSpoofedBody = (await stateSpoofed.json()) as { activeUser?: { id: string } };
    assert.equal(stateSpoofedBody.activeUser?.id, admin.id, 'session cookie must override spoofed userId query param');

    // 4. Logout clears cookie and deletes session from SQLite
    const logoutRes = await fetch(`${ctx.api}/auth/logout`, {
      method: 'POST',
      headers: { Cookie: adminCookie },
    });
    assert.equal(logoutRes.status, 200);
    assert.match(logoutRes.headers.get('set-cookie') ?? '', /Max-Age=0/i);

    const meAfterLogout = await fetch(`${ctx.api}/auth/me`, { headers: { Cookie: adminCookie } });
    assert.equal(((await meAfterLogout.json()) as { authenticated: boolean }).authenticated, false);
    const stateAfterLogout = await fetch(`${ctx.api}/state`, {
      headers: { Cookie: adminCookie },
    });
    assert.equal(stateAfterLogout.status, 401);

    // 5. Login with wrong password fails (401); valid password succeeds and survives a server restart
    const badLogin = await fetch(`${ctx.api}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'bob@acme.test', password: 'wrong-password' }),
    });
    assert.equal(badLogin.status, 401);

    const bobLogin = await fetch(`${ctx.api}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'bob@acme.test', password: 'bob-password-123' }),
    });
    assert.equal(bobLogin.status, 200);
    const bobCookie = extractCookieHeader(bobLogin);
    assert.ok(bobCookie.startsWith(`${SESSION_COOKIE_NAME}=`));

    // Create a second Bob session to verify password change revokes other sessions
    const bobLoginOther = await fetch(`${ctx.api}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'bob@acme.test', password: 'bob-password-123' }),
    });
    assert.equal(bobLoginOther.status, 200);
    const bobOtherCookie = extractCookieHeader(bobLoginOther);

    // Restart server on same dataDir and verify Bob's cookie still works
    await stopHttpServer(ctx.server, ctx.engine);
    ctx = await startHttpServer(dataDir);

    const meAfterRestart = await fetch(`${ctx.api}/auth/me`, { headers: { Cookie: bobCookie } });
    const meAfterRestartBody = (await meAfterRestart.json()) as { authenticated: boolean; user?: { id: string } };
    assert.equal(meAfterRestartBody.authenticated, true);
    assert.equal(meAfterRestartBody.user?.id, bob.id);

    // 6. Change password via /auth/password (revokes other sessions)
    const badChange = await fetch(`${ctx.api}/auth/password`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: bobCookie },
      body: JSON.stringify({ currentPassword: 'not-bobs-password', newPassword: 'bob-new-password-999' }),
    });
    assert.equal(badChange.status, 401);

    const goodChange = await fetch(`${ctx.api}/auth/password`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: bobCookie },
      body: JSON.stringify({ currentPassword: 'bob-password-123', newPassword: 'bob-new-password-999' }),
    });
    assert.equal(goodChange.status, 200);

    // Bob's other session must be revoked after password change
    const otherMeAfterPw = await fetch(`${ctx.api}/auth/me`, { headers: { Cookie: bobOtherCookie } });
    assert.equal(((await otherMeAfterPw.json()) as { authenticated: boolean }).authenticated, false);

    const oldPwLogin = await fetch(`${ctx.api}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'bob@acme.test', password: 'bob-password-123' }),
    });
    assert.equal(oldPwLogin.status, 401);

    const newPwLogin = await fetch(`${ctx.api}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'bob@acme.test', password: 'bob-new-password-999' }),
    });
    assert.equal(newPwLogin.status, 200);
    const bobCookie2 = extractCookieHeader(newPwLogin);

    // 7. Deactivating a user (authenticated as admin) immediately revokes their active sessions and blocks future login
    const adminRelogin = await fetch(`${ctx.api}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'alex@acme.test', password: 'admin-password-123' }),
    });
    assert.equal(adminRelogin.status, 200);
    const adminCookie2 = extractCookieHeader(adminRelogin);

    const deactivateRes = await fetch(`${ctx.api}/users/${bob.id}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', Cookie: adminCookie2 },
      body: JSON.stringify({ active: false }),
    });
    assert.equal(deactivateRes.status, 200);

    const bobMeRevoked = await fetch(`${ctx.api}/auth/me`, { headers: { Cookie: bobCookie2 } });
    assert.equal(((await bobMeRevoked.json()) as { authenticated: boolean }).authenticated, false);

    const bobLoginDeactivated = await fetch(`${ctx.api}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'bob@acme.test', password: 'bob-new-password-999' }),
    });
    assert.equal(bobLoginDeactivated.status, 403);

    // 8. Accounts without a password hash MUST fail closed on /auth/login (no passwordless takeover)
    const legacy = ctx.engine.createUser({
      displayName: 'Legacy User',
      email: 'legacy@acme.test',
      roles: ['member'],
    });
    const legacyTakeover = await fetch(`${ctx.api}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'legacy@acme.test', password: 'attacker-chosen-pw' }),
    });
    assert.equal(legacyTakeover.status, 401);

    // Admin assigns password via authenticated /auth/password -> login now succeeds
    const adminSetPw = await fetch(`${ctx.api}/auth/password`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: adminCookie2 },
      body: JSON.stringify({ targetUserId: legacy.id, newPassword: 'admin-assigned-pw-1' }),
    });
    assert.equal(adminSetPw.status, 200);

    const legacyLoginOk = await fetch(`${ctx.api}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'legacy@acme.test', password: 'admin-assigned-pw-1' }),
    });
    assert.equal(legacyLoginOk.status, 200);

    const legacyWrong = await fetch(`${ctx.api}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'legacy@acme.test', password: 'different-password' }),
    });
    assert.equal(legacyWrong.status, 401);
  } finally {
    await stopHttpServer(ctx.server, ctx.engine);
    rmSync(dataDir, { recursive: true, force: true });
  }
});
