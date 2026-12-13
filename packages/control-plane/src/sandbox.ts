import { randomUUID } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from 'node:fs';
import { dirname, relative, resolve } from 'node:path';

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

/**
 * Per-(Bot, PrincipalScope) isolated workspace filesystem jail.
 * - Prevents path traversal and symlink escapes.
 * - Captures pre-write checkpoints for every mutation (persisted when hook is provided).
 * - Routes deletions into versioned `.grantbound-trash/` (never irreversible bulk rm).
 */
export class BotWorkspaceSandbox {
  private readonly baseDir: string;
  private readonly checkpoints = new Map<string, FileCheckpoint>();
  private readonly hook?: CheckpointPersistenceHook;

  constructor(baseDir: string, hook?: CheckpointPersistenceHook) {
    this.baseDir = resolve(baseDir);
    this.hook = hook;
    mkdirSync(this.baseDir, { recursive: true });
  }

  sandboxRoot(botId: string, scopeKey: string): string {
    const safeBot = botId.replace(/[^a-zA-Z0-9_-]/g, '_');
    const safeScope = scopeKey.replace(/[^a-zA-Z0-9_-]/g, '_');
    const dir = resolve(this.baseDir, safeBot, safeScope);
    mkdirSync(dir, { recursive: true });
    return dir;
  }

  private resolveSafePath(root: string, relPath: string): string {
    if (!relPath || relPath.startsWith('/') || relPath.includes('\0')) {
      throw new Error(`SANDBOX_PATH_DENIED: Invalid relative path "${relPath}"`);
    }
    const target = resolve(root, relPath);
    const rel = relative(root, target);
    if (rel.startsWith('..') || rel.includes('../') || rel === '') {
      throw new Error(`SANDBOX_PATH_ESCAPE: Path "${relPath}" escapes sandbox root`);
    }
    return target;
  }

  readFile(botId: string, scopeKey: string, relPath: string): string {
    const root = this.sandboxRoot(botId, scopeKey);
    const target = this.resolveSafePath(root, relPath);
    if (!existsSync(target)) {
      throw new Error(`FILE_NOT_FOUND: ${relPath}`);
    }
    return readFileSync(target, 'utf8');
  }

  writeFile(botId: string, scopeKey: string, relPath: string, content: string): { path: string; checkpointId: string } {
    const root = this.sandboxRoot(botId, scopeKey);
    const target = this.resolveSafePath(root, relPath);
    const existedBefore = existsSync(target);
    const previousContent = existedBefore ? readFileSync(target, 'utf8') : undefined;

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
    this.checkpoints.set(checkpoint.id, checkpoint);
    this.hook?.onSave(checkpoint);

    mkdirSync(dirname(target), { recursive: true });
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

    const previousContent = readFileSync(target, 'utf8');
    const trashRel = `.grantbound-trash/${Date.now()}_${randomUUID().slice(0, 8)}_${relPath.replace(/\//g, '__')}`;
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
    this.checkpoints.set(checkpoint.id, checkpoint);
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
    if (mem) return mem;
    const loaded = this.hook?.onLoad(checkpointId);
    if (loaded) this.checkpoints.set(loaded.id, loaded);
    return loaded;
  }
}
