import { createHash, randomBytes, scrypt, scryptSync, timingSafeEqual } from 'node:crypto';

export const SESSION_COOKIE_NAME = 'gb_wf_session';
export const SESSION_TTL_SECONDS = 7 * 24 * 60 * 60; // 7 days

function scryptAsync(password: string, salt: string, keylen: number): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    scrypt(password, salt, keylen, (err, derivedKey) => {
      if (err) reject(err);
      else resolve(derivedKey);
    });
  });
}

/**
 * Hashes a user password with Node built-in scrypt + 16-byte random salt (zero external deps).
 */
export function hashPassword(password: string): string {
  const salt = randomBytes(16).toString('hex');
  const derived = scryptSync(password, salt, 64).toString('hex');
  return `scrypt$${salt}$${derived}`;
}

export async function hashPasswordAsync(password: string): Promise<string> {
  const salt = randomBytes(16).toString('hex');
  const derived = (await scryptAsync(password, salt, 64)).toString('hex');
  return `scrypt$${salt}$${derived}`;
}

const DUMMY_SCRYPT_SALT = '00000000000000000000000000000000';

/**
 * Constant-time dummy scrypt work to prevent user-enumeration timing side channels.
 */
export function verifyPasswordDummy(password: string): void {
  scryptSync(password || 'dummy', DUMMY_SCRYPT_SALT, 64);
}

export async function verifyPasswordDummyAsync(password: string): Promise<void> {
  await scryptAsync(password || 'dummy', DUMMY_SCRYPT_SALT, 64);
}

/**
 * Verifies a plaintext password against a stored `scrypt$<salt>$<hash>` record in constant time.
 */
export function verifyPassword(password: string, stored: string): boolean {
  const parts = stored.split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt') {
    verifyPasswordDummy(password);
    return false;
  }
  const [, salt, expectedHex] = parts;
  if (!salt || !expectedHex) {
    verifyPasswordDummy(password);
    return false;
  }
  const actual = scryptSync(password, salt, 64);
  const expected = Buffer.from(expectedHex, 'hex');
  if (actual.length !== expected.length) return false;
  return timingSafeEqual(actual, expected);
}

export async function verifyPasswordAsync(password: string, stored: string): Promise<boolean> {
  const parts = stored.split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt') {
    await verifyPasswordDummyAsync(password);
    return false;
  }
  const [, salt, expectedHex] = parts;
  if (!salt || !expectedHex) {
    await verifyPasswordDummyAsync(password);
    return false;
  }
  const actual = await scryptAsync(password, salt, 64);
  const expected = Buffer.from(expectedHex, 'hex');
  if (actual.length !== expected.length) return false;
  return timingSafeEqual(actual, expected);
}

export function hashSessionToken(token: string): string {
  return createHash('sha256').update(token).digest('hex');
}

export function generateSessionToken(): { token: string; tokenHash: string } {
  const token = randomBytes(32).toString('base64url');
  return { token, tokenHash: hashSessionToken(token) };
}

export function parseCookies(cookieHeader?: string): Record<string, string> {
  const out: Record<string, string> = {};
  if (!cookieHeader) return out;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (!k) continue;
    try {
      out[k] = decodeURIComponent(v);
    } catch {
      out[k] = v;
    }
  }
  return out;
}

export function buildSessionCookie(token: string, maxAgeSec = SESSION_TTL_SECONDS, secure = false): string {
  const parts = [
    `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Strict',
    `Max-Age=${maxAgeSec}`,
  ];
  if (secure) parts.push('Secure');
  return parts.join('; ');
}

export function buildClearSessionCookie(secure = false): string {
  const parts = [`${SESSION_COOKIE_NAME}=`, 'Path=/', 'HttpOnly', 'SameSite=Strict', 'Max-Age=0'];
  if (secure) parts.push('Secure');
  return parts.join('; ');
}
