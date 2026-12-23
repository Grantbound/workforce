import {
  createCipheriv,
  createECDH,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  hkdfSync,
  randomBytes,
  sign as cryptoSign,
} from 'node:crypto';
import { assertSafeOutboundUrl, ssrfSafeFetch } from '@grantbound/workforce-model-router';

export interface PushSubscriptionRecord {
  id: string;
  orgId: string;
  userId: string;
  endpoint: string;
  p256dh: string;
  auth: string;
  userAgent?: string;
  createdAt: string;
}

export interface VapidKeyPair {
  publicKey: string; // base64url 65-byte uncompressed P-256 point
  privateKeyPem: string;
  subject: string;
}

export interface WebPushPayload {
  title: string;
  body: string;
  tag?: string;
  url?: string;
  data?: Record<string, unknown>;
}

export interface PushDeliveryResult {
  endpoint: string;
  ok: boolean;
  status?: number;
  expired?: boolean;
  error?: string;
}

function base64UrlEncode(buf: Buffer | Uint8Array): string {
  return Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function base64UrlDecode(str: string): Buffer {
  const padded = str.replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (padded.length % 4)) % 4;
  return Buffer.from(padded + '='.repeat(padLen), 'base64');
}

/**
 * Generates an RFC 8292 VAPID P-256 EC keypair suitable for browser `PushManager.subscribe()`.
 */
export function generateVapidKeyPair(subject = 'mailto:security@grantbound.local'): VapidKeyPair {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const jwk = publicKey.export({ format: 'jwk' }) as { x?: string; y?: string };
  if (!jwk.x || !jwk.y) {
    throw new Error('VAPID_KEYGEN_FAILED: Missing EC public coordinates.');
  }
  const xBuf = base64UrlDecode(jwk.x);
  const yBuf = base64UrlDecode(jwk.y);
  const uncompressed = Buffer.concat([Buffer.from([0x04]), xBuf, yBuf]);
  const privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  return {
    publicKey: base64UrlEncode(uncompressed),
    privateKeyPem,
    subject,
  };
}

/**
 * Signs an RFC 8292 VAPID ES256 JWT (IEEE P1363 raw 64-byte signature) for a target push endpoint.
 */
export function buildVapidAuthHeader(params: {
  endpoint: string;
  vapid: VapidKeyPair;
  ttlSeconds?: number;
  nowSec?: number;
}): { authorization: string; cryptoKey: string } {
  const origin = new URL(params.endpoint).origin;
  const nowSec = params.nowSec ?? Math.floor(Date.now() / 1000);
  const exp = nowSec + Math.min(Math.max(60, params.ttlSeconds ?? 12 * 3600), 24 * 3600);
  const headerB64 = base64UrlEncode(Buffer.from(JSON.stringify({ typ: 'JWT', alg: 'ES256' }), 'utf8'));
  const payloadB64 = base64UrlEncode(
    Buffer.from(JSON.stringify({ aud: origin, exp, sub: params.vapid.subject }), 'utf8'),
  );
  const signingInput = `${headerB64}.${payloadB64}`;
  const keyObj = createPrivateKey(params.vapid.privateKeyPem);
  const sig = cryptoSign('sha256', Buffer.from(signingInput, 'utf8'), {
    key: keyObj,
    dsaEncoding: 'ieee-p1363',
  });
  const jwt = `${signingInput}.${base64UrlEncode(sig)}`;
  return {
    authorization: `vapid t=${jwt}, k=${params.vapid.publicKey}`,
    cryptoKey: `p256ecdsa=${params.vapid.publicKey}`,
  };
}

/**
 * Encrypts a push message body using RFC 8291 (`aes128gcm` content coding) with ephemeral P-256 ECDH.
 */
export function encryptWebPushPayload(params: {
  plaintext: string | Buffer;
  p256dh: string;
  auth: string;
}): Buffer {
  const userPublicKey = base64UrlDecode(params.p256dh);
  const authSecret = base64UrlDecode(params.auth);
  if (userPublicKey.length !== 65 || userPublicKey[0] !== 0x04) {
    throw new Error('PUSH_INVALID_P256DH: Expected 65-byte uncompressed P-256 public key.');
  }
  if (authSecret.length !== 16) {
    throw new Error('PUSH_INVALID_AUTH: Expected 16-byte authentication secret.');
  }

  const localEcdh = createECDH('prime256v1');
  localEcdh.generateKeys();
  const localPublicKey = localEcdh.getPublicKey();
  const sharedSecret = localEcdh.computeSecret(userPublicKey);
  const salt = randomBytes(16);

  // RFC 8291 Section 3.3: IKM = HKDF(salt=auth_secret, ikm=ecdh_secret, info="WebPush: info\0" || ua_public || as_public, L=32)
  const keyInfo = Buffer.concat([Buffer.from('WebPush: info\0', 'utf8'), userPublicKey, localPublicKey]);
  const ikm = Buffer.from(hkdfSync('sha256', sharedSecret, authSecret, keyInfo, 32));

  // RFC 8188 CEK & Nonce derivation
  const cek = Buffer.from(hkdfSync('sha256', ikm, salt, Buffer.from('Content-Encoding: aes128gcm\0', 'utf8'), 16));
  const nonce = Buffer.from(hkdfSync('sha256', ikm, salt, Buffer.from('Content-Encoding: nonce\0', 'utf8'), 12));

  // Single final record delimiter 0x02 appended to plaintext
  const plainBuf = Buffer.isBuffer(params.plaintext) ? params.plaintext : Buffer.from(params.plaintext, 'utf8');
  const padded = Buffer.concat([plainBuf, Buffer.from([0x02])]);

  const cipher = createCipheriv('aes-128-gcm', cek, nonce);
  const ciphertext = Buffer.concat([cipher.update(padded), cipher.final(), cipher.getAuthTag()]);

  // RFC 8188 header: salt (16) || rs (4, uint32be=4096) || idlen (1, =65) || keyid (65)
  const rsBuf = Buffer.alloc(4);
  rsBuf.writeUInt32BE(4096, 0);
  const header = Buffer.concat([salt, rsBuf, Buffer.from([localPublicKey.length]), localPublicKey]);
  return Buffer.concat([header, ciphertext]);
}

export interface WebPushServiceOptions {
  loadVapid?: () => VapidKeyPair | undefined;
  saveVapid?: (vapid: VapidKeyPair) => void;
  subject?: string;
  fetchImpl?: typeof fetch;
  allowHttpLoopback?: boolean;
}

/**
 * Zero-dependency RFC 8291/8292 Web Push delivery service with persistent VAPID P-256 keys.
 */
export class WebPushService {
  private vapid?: VapidKeyPair;
  private readonly loadVapid?: () => VapidKeyPair | undefined;
  private readonly saveVapid?: (vapid: VapidKeyPair) => void;
  private readonly subject: string;
  private readonly fetchImpl?: typeof fetch;
  private readonly allowHttpLoopback: boolean;

  constructor(options: WebPushServiceOptions = {}) {
    this.loadVapid = options.loadVapid;
    this.saveVapid = options.saveVapid;
    this.subject = options.subject ?? process.env.GRANTBOUND_VAPID_SUBJECT ?? 'mailto:security@grantbound.local';
    this.fetchImpl = options.fetchImpl;
    this.allowHttpLoopback = options.allowHttpLoopback ?? false;
  }

  getVapidKeys(): VapidKeyPair {
    if (this.vapid) return this.vapid;
    const envPub = process.env.GRANTBOUND_VAPID_PUBLIC_KEY?.trim();
    const envPriv = process.env.GRANTBOUND_VAPID_PRIVATE_KEY_PEM?.trim();
    if (envPub && envPriv) {
      // Validate PEM parses cleanly
      createPublicKey(createPrivateKey(envPriv));
      this.vapid = { publicKey: envPub, privateKeyPem: envPriv, subject: this.subject };
      return this.vapid;
    }
    const existing = this.loadVapid?.();
    if (existing?.publicKey && existing?.privateKeyPem) {
      this.vapid = existing;
      return this.vapid;
    }
    const generated = generateVapidKeyPair(this.subject);
    this.saveVapid?.(generated);
    this.vapid = generated;
    return generated;
  }

  getPublicKey(): string {
    return this.getVapidKeys().publicKey;
  }

  async sendNotification(
    subscription: Pick<PushSubscriptionRecord, 'endpoint' | 'p256dh' | 'auth'>,
    payload: WebPushPayload,
    ttlSeconds = 300,
  ): Promise<PushDeliveryResult> {
    try {
      const vapid = this.getVapidKeys();
      const { authorization } = buildVapidAuthHeader({
        endpoint: subscription.endpoint,
        vapid,
        ttlSeconds,
      });
      const encryptedBody = encryptWebPushPayload({
        plaintext: JSON.stringify(payload),
        p256dh: subscription.p256dh,
        auth: subscription.auth,
      });
      const init: RequestInit = {
        method: 'POST',
        headers: {
          Authorization: authorization,
          'Content-Encoding': 'aes128gcm',
          'Content-Type': 'application/octet-stream',
          TTL: String(Math.max(0, Math.floor(ttlSeconds))),
          Urgency: 'high',
        },
        body: new Uint8Array(encryptedBody),
        redirect: 'error',
        signal: AbortSignal.timeout(8_000),
      };
      let res: Response;
      if (this.fetchImpl) {
        await assertSafeOutboundUrl(subscription.endpoint, {
          allowHttpLoopback: this.allowHttpLoopback,
          allowPrivateVpc: false,
        });
        res = await this.fetchImpl(subscription.endpoint, init);
      } else {
        res = await ssrfSafeFetch(subscription.endpoint, init, {
          allowHttpLoopback: this.allowHttpLoopback,
          allowPrivateVpc: false,
          maxRedirects: 0,
        });
      }
      if (res.status === 404 || res.status === 410) {
        return { endpoint: subscription.endpoint, ok: false, status: res.status, expired: true };
      }
      if (!res.ok) {
        return { endpoint: subscription.endpoint, ok: false, status: res.status, error: `HTTP ${res.status}` };
      }
      return { endpoint: subscription.endpoint, ok: true, status: res.status };
    } catch (err) {
      return {
        endpoint: subscription.endpoint,
        ok: false,
        error: err instanceof Error ? err.message : String(err),
      };
    }
  }
}
