import { randomUUID } from 'node:crypto';
import {
  existsSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { dirname, relative, resolve, sep } from 'node:path';

export interface FileCheckpoint {
  id: string;
  sandboxKey: string;
  botId: string;
  scopeKey: string;
  relPath: string;
  existedBefore: boolean;
  previousContent?: string;
  trashedPath?: string;
  revertedAt?: string;
  createdAt: string;
}

export interface CheckpointPersistenceHook {
  onSave: (cp: FileCheckpoint) => void;
  onLoad: (checkpointId: string) => FileCheckpoint | undefined;
  onReverted?: (checkpointId: string, revertedAt: string) => void;
}

const MAX_SANDBOX_FILE_BYTES = 10 * 1024 * 1024; // 10 MiB
const MAX_CACHED_CHECKPOINTS = 500;
const MAX_CHECKPOINT_CACHE_BYTES = 32 * 1024 * 1024; // 32 MiB RAM cap

/**
 * Per-(Bot, PrincipalScope) isolated workspace filesystem jail.
 * - Prevents path traversal and symlink escapes (realpath + segment lstat).
 * - Blocks direct access to `.grantbound-trash/`.
 * - Caps file sizes and in-memory checkpoint cache by entry count AND total RAM bytes.
 * - Captures pre-write checkpoints for every mutation (persisted when hook is provided).
 * - Routes deletions into versioned `.grantbound-trash/` (never irreversible bulk rm).
 */
export class BotWorkspaceSandbox {
  private readonly baseDir: string;
  private readonly checkpoints = new Map<string, { cp: FileCheckpoint; bytes: number }>();
  private cachedCheckpointBytes = 0;
  private readonly hook?: CheckpointPersistenceHook;

  constructor(baseDir: string, hook?: CheckpointPersistenceHook) {
    mkdirSync(resolve(baseDir), { recursive: true });
    this.baseDir = realpathSync(resolve(baseDir));
    this.hook = hook;
  }

  private cacheCheckpoint(cp: FileCheckpoint): void {
    const bytes = cp.previousContent ? Buffer.byteLength(cp.previousContent, 'utf8') : 256;
    const prev = this.checkpoints.get(cp.id);
    if (prev) {
      this.cachedCheckpointBytes -= prev.bytes;
      this.checkpoints.delete(cp.id);
    }
    this.checkpoints.set(cp.id, { cp, bytes });
    this.cachedCheckpointBytes += bytes;
    while (
      this.checkpoints.size > MAX_CACHED_CHECKPOINTS ||
      (this.cachedCheckpointBytes > MAX_CHECKPOINT_CACHE_BYTES && this.checkpoints.size > 1)
    ) {
      const oldestKey = this.checkpoints.keys().next().value;
      if (oldestKey === undefined) break;
      const entry = this.checkpoints.get(oldestKey);
      if (entry) this.cachedCheckpointBytes -= entry.bytes;
      this.checkpoints.delete(oldestKey);
    }
  }

  sandboxRoot(botId: string, scopeKey: string): string {
    const safeBot = botId.replace(/[^a-zA-Z0-9_-]/g, '_');
    const safeScope = scopeKey.replace(/[^a-zA-Z0-9_-]/g, '_');
    const dir = resolve(this.baseDir, safeBot, safeScope);
    mkdirSync(dir, { recursive: true });
    return realpathSync(dir);
  }

  private resolveSafePath(root: string, relPath: string): string {
    if (!relPath || relPath.startsWith('/') || relPath.startsWith('\\') || relPath.includes('\0') || relPath.includes('\\')) {
      throw new Error(`SANDBOX_PATH_DENIED: Invalid relative path "${relPath}"`);
    }
    const realRoot = realpathSync(root);
    const target = resolve(realRoot, relPath);
    const rel = relative(realRoot, target);
    if (!rel || rel.startsWith('..') || rel.includes(`..${sep}`) || rel === '.') {
      throw new Error(`SANDBOX_PATH_ESCAPE: Path "${relPath}" escapes sandbox root`);
    }

    const segments = rel.split(sep).filter(Boolean);
    if (segments[0] === '.grantbound-trash') {
      throw new Error('SANDBOX_TRASH_DENIED: Direct access to .grantbound-trash is forbidden.');
    }

    // Walk every existing segment from root to target and reject any symlink or canonical escape
    let current = realRoot;
    for (const seg of segments) {
      current = resolve(current, seg);
      if (existsSync(current)) {
        const lstat = lstatSync(current);
        if (lstat.isSymbolicLink()) {
          throw new Error(`SANDBOX_SYMLINK_DENIED: Symbolic links are forbidden inside sandbox ("${relPath}")`);
        }
        const realCur = realpathSync(current);
        if (realCur !== realRoot && !realCur.startsWith(realRoot + sep)) {
          throw new Error(`SANDBOX_PATH_ESCAPE: Canonical path "${relPath}" escapes sandbox root`);
        }
      } else {
        // Also check dangling symlinks (existsSync is false for broken symlinks, lstatSync catches them!)
        try {
          const lstat = lstatSync(current);
          if (lstat.isSymbolicLink()) {
            throw new Error(`SANDBOX_SYMLINK_DENIED: Symbolic links are forbidden inside sandbox ("${relPath}")`);
          }
        } catch (err) {
          if (err instanceof Error && err.message.startsWith('SANDBOX_')) throw err;
        }
        break;
      }
    }

    return target;
  }

  readFile(botId: string, scopeKey: string, relPath: string): string {
    const root = this.sandboxRoot(botId, scopeKey);
    const target = this.resolveSafePath(root, relPath);
    if (!existsSync(target)) {
      throw new Error(`FILE_NOT_FOUND: ${relPath}`);
    }
    const st = statSync(target);
    if (!st.isFile()) {
      throw new Error(`SANDBOX_NOT_A_FILE: ${relPath}`);
    }
    if (st.size > MAX_SANDBOX_FILE_BYTES) {
      throw new Error(`SANDBOX_FILE_TOO_LARGE: File exceeds ${MAX_SANDBOX_FILE_BYTES} bytes limit.`);
    }
    return readFileSync(target, 'utf8');
  }

  writeFile(botId: string, scopeKey: string, relPath: string, content: string): { path: string; checkpointId: string } {
    if (Buffer.byteLength(content, 'utf8') > MAX_SANDBOX_FILE_BYTES) {
      throw new Error(`SANDBOX_FILE_TOO_LARGE: Content exceeds ${MAX_SANDBOX_FILE_BYTES} bytes limit.`);
    }
    const root = this.sandboxRoot(botId, scopeKey);
    const target = this.resolveSafePath(root, relPath);
    const existedBefore = existsSync(target);
    let previousContent: string | undefined;
    if (existedBefore) {
      const st = statSync(target);
      if (st.isFile() && st.size <= MAX_SANDBOX_FILE_BYTES) {
        previousContent = readFileSync(target, 'utf8');
      }
    }

    const checkpoint: FileCheckpoint = {
      id: `chk_${randomUUID()}`,
      sandboxKey: `${botId}:${scopeKey}`,
      botId,
      scopeKey,
      relPath,
      existedBefore,
      previousContent,
      createdAt: new Date().toISOString(),
    };
    this.cacheCheckpoint(checkpoint);
    this.hook?.onSave(checkpoint);

    mkdirSync(dirname(target), { recursive: true });
    // Re-verify canonical parent after mkdirSync
    this.resolveSafePath(root, relPath);
    writeFileSync(target, content, 'utf8');
    return { path: relPath, checkpointId: checkpoint.id };
  }

  /**
   * Soft-delete into `.grantbound-trash/` with full restore checkpoint.
   */
  softDeleteFile(
    botId: string,
    scopeKey: string,
    relPath: string,
  ): { path: string; trashedPath: string; checkpointId: string } {
    const root = this.sandboxRoot(botId, scopeKey);
    const target = this.resolveSafePath(root, relPath);
    if (!existsSync(target)) {
      throw new Error(`FILE_NOT_FOUND: ${relPath}`);
    }

    const st = statSync(target);
    if (!st.isFile()) {
      throw new Error(`SANDBOX_NOT_A_FILE: ${relPath}`);
    }
    if (st.size > MAX_SANDBOX_FILE_BYTES) {
      throw new Error(`SANDBOX_FILE_TOO_LARGE: File exceeds ${MAX_SANDBOX_FILE_BYTES} bytes limit.`);
    }
    const previousContent = readFileSync(target, 'utf8');
    const trashRel = `.grantbound-trash/${Date.now()}_${randomUUID()}_${relPath.replace(/\//g, '__')}`;
    const trashAbs = resolve(root, trashRel);
    mkdirSync(dirname(trashAbs), { recursive: true });
    renameSync(target, trashAbs);

    const checkpoint: FileCheckpoint = {
      id: `chk_${randomUUID()}`,
      sandboxKey: `${botId}:${scopeKey}`,
      botId,
      scopeKey,
      relPath,
      existedBefore: true,
      previousContent,
      trashedPath: trashRel,
      createdAt: new Date().toISOString(),
    };
    this.cacheCheckpoint(checkpoint);
    this.hook?.onSave(checkpoint);
    return { path: relPath, trashedPath: trashRel, checkpointId: checkpoint.id };
  }

  revertCheckpoint(botId: string, scopeKey: string, checkpointId: string): { restored: boolean; relPath: string } {
    const cp = this.getCheckpoint(checkpointId);
    if (!cp || cp.sandboxKey !== `${botId}:${scopeKey}`) {
      throw new Error(`CHECKPOINT_NOT_FOUND: ${checkpointId}`);
    }
    const root = this.sandboxRoot(botId, scopeKey);
    const target = this.resolveSafePath(root, cp.relPath);
    if (cp.existedBefore && cp.previousContent !== undefined) {
      mkdirSync(dirname(target), { recursive: true });
      writeFileSync(target, cp.previousContent, 'utf8');
    } else if (existsSync(target)) {
      unlinkSync(target);
    }
    const revertedAt = new Date().toISOString();
    cp.revertedAt = revertedAt;
    this.hook?.onReverted?.(checkpointId, revertedAt);
    return { restored: true, relPath: cp.relPath };
  }

  getCheckpoint(checkpointId: string): FileCheckpoint | undefined {
    const mem = this.checkpoints.get(checkpointId);
    if (mem) return mem.cp;
    const loaded = this.hook?.onLoad(checkpointId);
    if (loaded) this.cacheCheckpoint(loaded);
    return loaded;
  }
}
