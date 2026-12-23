import { connect as netConnect, type Socket } from 'node:net';
import { connect as tlsConnect, type TLSSocket } from 'node:tls';
import { assertSafeOutboundUrl } from '@grantbound/workforce-model-router';

export interface SmtpConfig {
  host: string;
  port: number;
  secure?: boolean;
  startTls?: boolean;
  user?: string;
  pass?: string;
  from: string;
  timeoutMs?: number;
}

export interface ImapConfig {
  host: string;
  port: number;
  secure?: boolean;
  user: string;
  pass: string;
  mailbox?: string;
  timeoutMs?: number;
}

export interface InboundEmailMessage {
  messageId: string;
  from: string;
  subject: string;
  body: string;
  receivedAt?: string;
}

function sanitizeHeaderValue(value: string): string {
  return value.replace(/[\r\n\0]+/g, ' ').replace(/[\x00-\x1f\x7f]/g, ' ').trim();
}

/**
 * Validates an RFC 5321 envelope email address for MAIL FROM / RCPT TO commands,
 * rejecting control characters, whitespace, angle brackets, and ESMTP parameter injection.
 */
export function assertValidSmtpEnvelopeAddress(raw: string, label: string): string {
  const value = String(raw ?? '').trim();
  if (!value || value.length > 254) {
    throw new Error(`SMTP_INVALID_ADDRESS: Invalid ${label} address length.`);
  }
  if (/[\x00-\x1f\x7f\s<>",;\\]/.test(value)) {
    throw new Error(`SMTP_INVALID_ADDRESS: Forbidden characters or ESMTP parameter injection in ${label} address.`);
  }
  const atIdx = value.indexOf('@');
  if (atIdx <= 0 || atIdx !== value.lastIndexOf('@') || atIdx >= value.length - 1) {
    throw new Error(`SMTP_INVALID_ADDRESS: Malformed ${label} email address.`);
  }
  return value;
}

/**
 * Normalizes bare CR (`\r` not followed by `\n`) and LF to CRLF before RFC 5321 dot-stuffing,
 * preventing SMTP smuggling attacks (`\r.\r\n`).
 */
export function dotStuffBody(body: string): string {
  return body
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n')
    .replace(/\n/g, '\r\n')
    .replace(/^\./gm, '..');
}

const MAX_MAIL_BUFFER_BYTES = 8 * 1024 * 1024; // 8 MiB

function createLineReader(socket: Socket | TLSSocket, timeoutMs: number) {
  let buffer = '';
  let bufferedBytes = 0;
  const waiters: Array<{ resolve: (line: string) => void; reject: (err: Error) => void }> = [];
  const lines: string[] = [];
  let closedErr: Error | null = null;

  socket.setTimeout(timeoutMs);
  socket.on('timeout', () => {
    const err = new Error('MAIL_SOCKET_TIMEOUT');
    socket.destroy(err);
  });
  socket.on('error', (err) => {
    closedErr = err;
    while (waiters.length > 0) waiters.shift()?.reject(err);
  });
  socket.on('close', () => {
    if (!closedErr) closedErr = new Error('MAIL_SOCKET_CLOSED');
    while (waiters.length > 0) waiters.shift()?.reject(closedErr);
  });
  socket.on('data', (chunk: Buffer | string) => {
    const strChunk = typeof chunk === 'string' ? chunk : chunk.toString('utf8');
    bufferedBytes += Buffer.byteLength(strChunk, 'utf8');
    if (bufferedBytes > MAX_MAIL_BUFFER_BYTES) {
      const err = new Error('MAIL_RESPONSE_TOO_LARGE');
      socket.destroy(err);
      return;
    }
    buffer += strChunk;
    let idx = buffer.indexOf('\n');
    while (idx !== -1) {
      const line = buffer.slice(0, idx).replace(/\r$/, '');
      buffer = buffer.slice(idx + 1);
      if (waiters.length > 0) {
        waiters.shift()?.resolve(line);
      } else {
        lines.push(line);
      }
      idx = buffer.indexOf('\n');
    }
  });

  return {
    nextLine(): Promise<string> {
      if (lines.length > 0) return Promise.resolve(lines.shift()!);
      if (closedErr) return Promise.reject(closedErr);
      return new Promise((resolve, reject) => waiters.push({ resolve, reject }));
    },
    async readSmtpResponse(): Promise<{ code: number; lines: string[] }> {
      const respLines: string[] = [];
      for (;;) {
        const line = await this.nextLine();
        respLines.push(line);
        const m = /^(\d{3})([ -])/.exec(line);
        if (m && m[2] === ' ') {
          return { code: Number(m[1]), lines: respLines };
        }
      }
    },
  };
}

export function loadSmtpConfigFromEnv(env: Record<string, string | undefined> = process.env): SmtpConfig | undefined {
  const host = env.GRANTBOUND_SMTP_HOST?.trim() || env.SMTP_HOST?.trim();
  if (!host) return undefined;
  const port = Number(env.GRANTBOUND_SMTP_PORT ?? env.SMTP_PORT ?? 587) || 587;
  const secure =
    env.GRANTBOUND_SMTP_SECURE === 'true' ||
    env.SMTP_SECURE === 'true' ||
    port === 465;
  const startTls = env.GRANTBOUND_SMTP_STARTTLS !== 'false' && !secure;
  return {
    host,
    port,
    secure,
    startTls,
    user: env.GRANTBOUND_SMTP_USER?.trim() || env.SMTP_USER?.trim(),
    pass: env.GRANTBOUND_SMTP_PASS?.trim() || env.SMTP_PASS?.trim(),
    from: env.GRANTBOUND_SMTP_FROM?.trim() || env.SMTP_FROM?.trim() || 'workforce@grantbound.local',
    timeoutMs: Number(env.GRANTBOUND_SMTP_TIMEOUT_MS ?? 15_000) || 15_000,
  };
}

export function loadImapConfigFromEnv(env: Record<string, string | undefined> = process.env): ImapConfig | undefined {
  const host = env.GRANTBOUND_IMAP_HOST?.trim() || env.IMAP_HOST?.trim();
  const user = env.GRANTBOUND_IMAP_USER?.trim() || env.IMAP_USER?.trim();
  const pass = env.GRANTBOUND_IMAP_PASS?.trim() || env.IMAP_PASS?.trim();
  if (!host || !user || !pass) return undefined;
  const port = Number(env.GRANTBOUND_IMAP_PORT ?? env.IMAP_PORT ?? 993) || 993;
  const secure = env.GRANTBOUND_IMAP_SECURE !== 'false' && port !== 143;
  return {
    host,
    port,
    secure,
    user,
    pass,
    mailbox: env.GRANTBOUND_IMAP_MAILBOX?.trim() || 'INBOX',
    timeoutMs: Number(env.GRANTBOUND_IMAP_TIMEOUT_MS ?? 15_000) || 15_000,
  };
}

/**
 * Zero-dependency RFC 5321 SMTP submission client supporting TLS, STARTTLS, and AUTH PLAIN.
 */
export async function sendMailViaSmtp(
  config: SmtpConfig,
  message: { to: string; subject: string; body: string; from?: string },
): Promise<{ sent: boolean; messageId: string; response: string }> {
  await assertSafeOutboundUrl(`https://${config.host}:${config.port}/`, {
    allowHttpLoopback: true,
    allowPrivateVpc: true,
  });

  const timeoutMs = config.timeoutMs ?? 15_000;
  let socket: Socket | TLSSocket = config.secure
    ? tlsConnect({ host: config.host, port: config.port, servername: config.host })
    : netConnect({ host: config.host, port: config.port });

  await new Promise<void>((resolve, reject) => {
    const ev = config.secure ? 'secureConnect' : 'connect';
    socket.once(ev, () => resolve());
    socket.once('error', reject);
  });

  let reader = createLineReader(socket, timeoutMs);
  const sendCmd = async (cmd: string, expectedCodes: number[]): Promise<{ code: number; lines: string[] }> => {
    socket.write(`${cmd}\r\n`);
    const resp = await reader.readSmtpResponse();
    if (!expectedCodes.includes(resp.code)) {
      throw new Error(`SMTP_ERROR_${resp.code}: ${resp.lines.join(' | ')}`);
    }
    return resp;
  };

  try {
    const greeting = await reader.readSmtpResponse();
    if (greeting.code !== 220) throw new Error(`SMTP_GREETING_ERROR_${greeting.code}`);

    let ehlo = await sendCmd('EHLO grantbound.local', [250]);
    if (!config.secure && config.startTls) {
      if (!ehlo.lines.some((l) => /STARTTLS/i.test(l))) {
        throw new Error('SMTP_STARTTLS_UNSUPPORTED: STARTTLS was required but not advertised by the SMTP server.');
      }
      await sendCmd('STARTTLS', [220]);
      socket.removeAllListeners('data');
      socket.removeAllListeners('timeout');
      socket.removeAllListeners('error');
      socket.removeAllListeners('close');
      socket = tlsConnect({ socket, servername: config.host });
      await new Promise<void>((resolve, reject) => {
        socket.once('secureConnect', () => resolve());
        socket.once('error', reject);
      });
      reader = createLineReader(socket, timeoutMs);
      ehlo = await sendCmd('EHLO grantbound.local', [250]);
    }

    if (config.user && config.pass) {
      const authToken = Buffer.from(`\0${config.user}\0${config.pass}`, 'utf8').toString('base64');
      await sendCmd(`AUTH PLAIN ${authToken}`, [235]);
    }

    const fromAddr = assertValidSmtpEnvelopeAddress(message.from || config.from, 'MAIL FROM');
    const toAddr = assertValidSmtpEnvelopeAddress(message.to, 'RCPT TO');
    const subject = sanitizeHeaderValue(message.subject);
    const msgId = `<gb-${Date.now()}-${Math.random().toString(36).slice(2, 10)}@grantbound.local>`;

    await sendCmd(`MAIL FROM:<${fromAddr}>`, [250]);
    await sendCmd(`RCPT TO:<${toAddr}>`, [250, 251]);
    await sendCmd('DATA', [354]);

    const mime = [
      `From: ${fromAddr}`,
      `To: ${toAddr}`,
      `Subject: ${subject}`,
      `Message-ID: ${msgId}`,
      `Date: ${new Date().toUTCString()}`,
      'MIME-Version: 1.0',
      'Content-Type: text/plain; charset=utf-8',
      '',
      dotStuffBody(message.body),
      '.',
    ].join('\r\n');
    const dataResp = await sendCmd(mime, [250]);
    try {
      await sendCmd('QUIT', [221]);
    } catch {
      // Ignore QUIT disconnect errors after 250 DATA acceptance
    }
    return { sent: true, messageId: msgId, response: dataResp.lines.join(' ') };
  } finally {
    socket.destroy();
  }
}

/**
 * Zero-dependency IMAP4rev1 reader fetching a specific message sequence/UID or latest inbox message.
 */
export async function fetchMailViaImap(
  config: ImapConfig,
  messageId: string,
): Promise<InboundEmailMessage> {
  await assertSafeOutboundUrl(`https://${config.host}:${config.port}/`, {
    allowHttpLoopback: true,
    allowPrivateVpc: true,
  });

  const timeoutMs = config.timeoutMs ?? 15_000;
  const socket: Socket | TLSSocket = config.secure
    ? tlsConnect({ host: config.host, port: config.port, servername: config.host })
    : netConnect({ host: config.host, port: config.port });

  await new Promise<void>((resolve, reject) => {
    const ev = config.secure ? 'secureConnect' : 'connect';
    socket.once(ev, () => resolve());
    socket.once('error', reject);
  });

  const reader = createLineReader(socket, timeoutMs);
  let tagSeq = 1;
  const runCommand = async (cmd: string): Promise<string[]> => {
    const tag = `A${tagSeq++}`;
    socket.write(`${tag} ${cmd}\r\n`);
    const collected: string[] = [];
    for (;;) {
      const line = await reader.nextLine();
      if (line.startsWith(`${tag} `)) {
        if (!line.startsWith(`${tag} OK`)) {
          throw new Error(`IMAP_COMMAND_FAILED: ${line}`);
        }
        return collected;
      }
      collected.push(line);
    }
  };

  try {
    await reader.nextLine(); // greeting
    const escapedUser = sanitizeHeaderValue(config.user).replace(/["\\]/g, '\\$&');
    const escapedPass = sanitizeHeaderValue(config.pass).replace(/["\\]/g, '\\$&');
    const safeMailbox = sanitizeHeaderValue(config.mailbox || 'INBOX').replace(/["\\]/g, '');
    await runCommand(`LOGIN "${escapedUser}" "${escapedPass}"`);
    await runCommand(`SELECT "${safeMailbox}"`);

    const seqNum = /^\d+$/.test(messageId) ? messageId : '1';
    const fetched = await runCommand(`FETCH ${seqNum} (BODY[HEADER.FIELDS (FROM SUBJECT DATE)] BODY[TEXT])`);
    const joined = fetched.join('\n');
    const fromMatch = /^From:\s*(.+)$/im.exec(joined);
    const subjectMatch = /^Subject:\s*(.+)$/im.exec(joined);
    const dateMatch = /^Date:\s*(.+)$/im.exec(joined);
    const bodyLines = fetched.filter(
      (l) => !l.startsWith('* ') && !/^(From|Subject|Date):/i.test(l) && l.trim() !== ')',
    );
    try {
      await runCommand('LOGOUT');
    } catch {
      // ignore
    }
    return {
      messageId,
      from: fromMatch?.[1]?.trim() || 'unknown@external',
      subject: subjectMatch?.[1]?.trim() || '(no subject)',
      body: bodyLines.join('\n').trim(),
      receivedAt: dateMatch?.[1]?.trim(),
    };
  } finally {
    socket.destroy();
  }
}
