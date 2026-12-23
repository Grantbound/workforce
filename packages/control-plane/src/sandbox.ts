import { randomUUID } from 'node:crypto';
import {
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { dirname, relative, resolve, sep } from 'node:path';
import { gunzipSync, gzipSync } from 'node:zlib';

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
const PROTECTED_ALWAYS_SEGMENTS = new Set(['.grantbound-trash', '.harness']);
const PROTECTED_WRITE_SEGMENTS = new Set([
  '.grantbound',
  '.grantbound-trash',
  '.harness',
  '.git',
  'skills',
  'agents.md',
]);

/**
 * Validates that a user/agent-supplied regular expression cannot trigger
 * catastrophic backtracking (ReDoS) in JavaScript's backtracking RegExp engine.
 * Rejects nested quantifiers, quantified alternations `(a|aa)+`, repeated unbounded wildcards `.*.*`,
 * backreferences, excessive quantifier counts, and large repetition bounds.
 */
export function assertSafeRegexPattern(pattern: string): void {
  if (!pattern) throw new Error('GREP_EMPTY_QUERY: Search query must not be empty.');
  if (pattern.length > 200) throw new Error('GREP_PATTERN_TOO_LONG: Search pattern must be <= 200 characters.');

  // Track group stack to detect nested quantifiers, quantified alternations, and excessive nesting
  const groupStack: Array<{ hasQuantifier: boolean; hasAlternation: boolean }> = [];
  let inCharClass = false;
  let totalQuantifiers = 0;
  let lastTokenWasQuantifier = false;

  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i]!;
    if (ch === '\\') {
      const next = pattern[i + 1] ?? '';
      if (!inCharClass && /^[1-9]$/.test(next)) {
        throw new Error('GREP_UNSAFE_REGEX: Regex backreferences are not allowed.');
      }
      lastTokenWasQuantifier = false;
      i++;
      continue;
    }
    if (inCharClass) {
      if (ch === ']') {
        inCharClass = false;
      }
      continue;
    }
    if (ch === '[') {
      inCharClass = true;
      lastTokenWasQuantifier = false;
      continue;
    }
    if (ch === '(') {
      if (groupStack.length >= 4) {
        throw new Error('GREP_UNSAFE_REGEX: Excessive regex group nesting depth.');
      }
      groupStack.push({ hasQuantifier: false, hasAlternation: false });
      lastTokenWasQuantifier = false;
      continue;
    }
    if (ch === '|') {
      if (groupStack.length > 0) {
        groupStack[groupStack.length - 1]!.hasAlternation = true;
      }
      lastTokenWasQuantifier = false;
      continue;
    }
    if (ch === ')') {
      const closed = groupStack.pop();
      // Inspect if the closed group is immediately quantified (ignoring lazy `?` only if preceded by quantifier)
      const next = pattern[i + 1] ?? '';
      const isQuantified = next === '*' || next === '+' || next === '?' || next === '{';
      if (closed && isQuantified) {
        if (closed.hasQuantifier) {
          throw new Error('GREP_UNSAFE_REGEX: Nested quantifiers are not allowed.');
        }
        if (closed.hasAlternation && next !== '?') {
          throw new Error('GREP_UNSAFE_REGEX: Quantified alternation groups are not allowed.');
        }
      }
      // Propagate inner quantifier/alternation status up to enclosing group
      if (closed && groupStack.length > 0) {
        const parent = groupStack[groupStack.length - 1]!;
        if (closed.hasQuantifier || isQuantified) parent.hasQuantifier = true;
        if (closed.hasAlternation) parent.hasAlternation = true;
      }
      lastTokenWasQuantifier = false;
      continue;
    }
    if (ch === '*' || ch === '+' || ch === '?' || ch === '{') {
      if (ch === '?' && lastTokenWasQuantifier) {
        // Non-greedy modifier (e.g. `*?`, `+?`) on a single quantifier — ensure it isn't followed by another quantifier
        const next = pattern[i + 1] ?? '';
        if (next === '*' || next === '+' || next === '?' || next === '{') {
          throw new Error('GREP_UNSAFE_REGEX: Nested quantifiers are not allowed.');
        }
        continue;
      }
      if (lastTokenWasQuantifier) {
        throw new Error('GREP_UNSAFE_REGEX: Nested quantifiers are not allowed.');
      }
      if (ch === '{') {
        const braceMatch = pattern.slice(i).match(/^\{(\d+)(?:,(\d*))?\}/);
        if (braceMatch) {
          const min = Number.parseInt(braceMatch[1]!, 10);
          const hasComma = braceMatch[0]!.includes(',');
          const max = braceMatch[2] ? Number.parseInt(braceMatch[2], 10) : undefined;
          if (min > 50 || (max !== undefined && max > 100) || (hasComma && max === undefined && min > 10)) {
            throw new Error('GREP_UNSAFE_REGEX: Repetition bounds are too large.');
          }
          i += braceMatch[0]!.length - 1;
        }
      }
      totalQuantifiers++;
      if (totalQuantifiers > 12) {
        throw new Error('GREP_UNSAFE_REGEX: Excessive number of quantifiers in regex.');
      }
      if (groupStack.length > 0) {
        groupStack[groupStack.length - 1]!.hasQuantifier = true;
      }
      lastTokenWasQuantifier = true;
      continue;
    }
    lastTokenWasQuantifier = false;
  }

  // Reject repeated unbounded wildcard/class quantifiers that cause quadratic/polynomial backtracking (e.g. `.*.*`, `.+.+`, `\w+.*\w+`)
  const unboundedWildcard = String.raw`(?:\.|\\[sSwWdD]|\[[^\]]+\])(?:[+*]|\{\d+,\s*\d*\})\??`;
  if (new RegExp(`${unboundedWildcard}[^()]{0,12}${unboundedWildcard}`).test(pattern)) {
    throw new Error('GREP_UNSAFE_REGEX: Repeated unbounded wildcards are not allowed.');
  }
  if (/\{[0-9]{3,}\}/.test(pattern)) {
    throw new Error('GREP_UNSAFE_REGEX: Unbounded or oversized repetition counts are not allowed.');
  }
}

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

  private resolveSafePath(root: string, relPath: string, mode: 'read' | 'write' = 'read'): string {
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
    const lowerSegments = segments.map((s) => s.toLowerCase());
    if (lowerSegments[0] === '.grantbound-trash' || lowerSegments.includes('.grantbound-trash')) {
      throw new Error('SANDBOX_TRASH_DENIED: Direct access to .grantbound-trash is forbidden.');
    }
    if (lowerSegments[0] === '.harness' || lowerSegments.includes('.harness')) {
      throw new Error('SANDBOX_HARNESS_DENIED: Direct access to internal .harness runtime state is forbidden.');
    }
    if (mode === 'write') {
      for (const segLower of lowerSegments) {
        if (PROTECTED_WRITE_SEGMENTS.has(segLower)) {
          throw new Error(
            `SANDBOX_PROTECTED_PATH_DENIED: Modifying or deleting protected harness/config path "${relPath}" is forbidden.`,
          );
        }
      }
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

  listFiles(
    botId: string,
    scopeKey: string,
    relDir = '',
    maxEntries = 500,
  ): Array<{ path: string; sizeBytes: number; modifiedAt: string }> {
    const root = this.sandboxRoot(botId, scopeKey);
    const startDir = relDir && relDir !== '.' ? this.resolveSafePath(root, relDir, 'read') : root;
    if (!existsSync(startDir)) return [];
    const stStart = lstatSync(startDir);
    if (stStart.isSymbolicLink() || !stStart.isDirectory()) {
      throw new Error(`SANDBOX_NOT_A_DIRECTORY: ${relDir || '.'}`);
    }
    const out: Array<{ path: string; sizeBytes: number; modifiedAt: string }> = [];
    const walk = (absDir: string) => {
      if (out.length >= maxEntries) return;
      for (const entry of readdirSync(absDir, { withFileTypes: true })) {
        if (out.length >= maxEntries) return;
        if (PROTECTED_ALWAYS_SEGMENTS.has(entry.name.toLowerCase())) continue;
        if (entry.isSymbolicLink()) continue;
        const absChild = resolve(absDir, entry.name);
        const rel = relative(root, absChild).split(sep).join('/');
        if (!rel || rel.startsWith('..')) continue;
        const relFirstLower = rel.split('/')[0]?.toLowerCase() ?? '';
        if (PROTECTED_ALWAYS_SEGMENTS.has(relFirstLower)) continue;
        if (entry.isDirectory()) {
          walk(absChild);
        } else if (entry.isFile()) {
          const st = statSync(absChild);
          out.push({ path: rel, sizeBytes: st.size, modifiedAt: st.mtime.toISOString() });
        }
      }
    };
    walk(startDir);
    out.sort((a, b) => a.path.localeCompare(b.path));
    return out;
  }

  readFile(botId: string, scopeKey: string, relPath: string): string {
    const root = this.sandboxRoot(botId, scopeKey);
    const target = this.resolveSafePath(root, relPath, 'read');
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
    const target = this.resolveSafePath(root, relPath, 'write');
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
    this.resolveSafePath(root, relPath, 'write');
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
    const target = this.resolveSafePath(root, relPath, 'write');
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
    const target = this.resolveSafePath(root, cp.relPath, 'write');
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

  /**
   * Targeted find-and-replace edit inside an existing sandbox file with automatic reversible checkpoint.
   */
  editFile(
    botId: string,
    scopeKey: string,
    relPath: string,
    oldText: string,
    newText: string,
    options?: { replaceAll?: boolean },
  ): { path: string; replacements: number; checkpointId: string } {
    if (!oldText) {
      throw new Error('EDIT_INVALID_TARGET: oldText must be a non-empty string.');
    }
    // C-2: Validate write permission before reading so protected harness paths always fail immediately.
    const root = this.sandboxRoot(botId, scopeKey);
    this.resolveSafePath(root, relPath, 'write');
    const existing = this.readFile(botId, scopeKey, relPath);
    const occurrences = existing.split(oldText).length - 1;
    if (occurrences === 0) {
      throw new Error(`EDIT_TARGET_NOT_FOUND: Could not find target text in "${relPath}".`);
    }
    if (occurrences > 1 && !options?.replaceAll) {
      throw new Error(
        `EDIT_NOT_UNIQUE: Target text matched ${occurrences} times in "${relPath}". Provide more surrounding context or set replaceAll=true.`,
      );
    }
    const updated = options?.replaceAll ? existing.split(oldText).join(newText) : existing.replace(oldText, newText);
    const written = this.writeFile(botId, scopeKey, relPath, updated);
    return {
      path: written.path,
      replacements: options?.replaceAll ? occurrences : 1,
      checkpointId: written.checkpointId,
    };
  }

  /**
   * ReDoS-safe text/regex search across files in a coworker's isolated workspace sandbox.
   */
  grepFiles(
    botId: string,
    scopeKey: string,
    query: string,
    options?: { dir?: string; isRegex?: boolean; caseSensitive?: boolean; maxMatches?: number },
  ): Array<{ path: string; line: number; text: string }> {
    const pattern = String(query ?? '');
    if (!pattern) throw new Error('GREP_EMPTY_QUERY: Search query must not be empty.');
    if (pattern.length > 200) throw new Error('GREP_PATTERN_TOO_LONG: Search pattern must be <= 200 characters.');
    const MAX_GREP_LINE_CHARS = 4096;
    let matcher: (line: string) => boolean;
    if (options?.isRegex) {
      assertSafeRegexPattern(pattern);
      const re = new RegExp(pattern, options.caseSensitive ? '' : 'i');
      matcher = (line) => re.test(line.length > MAX_GREP_LINE_CHARS ? line.slice(0, MAX_GREP_LINE_CHARS) : line);
    } else if (options?.caseSensitive) {
      matcher = (line) => line.includes(pattern);
    } else {
      const lower = pattern.toLowerCase();
      matcher = (line) => line.toLowerCase().includes(lower);
    }

    const maxMatches = Math.max(1, Math.min(500, options?.maxMatches ?? 100));
    const files = this.listFiles(botId, scopeKey, options?.dir ?? '');
    const matches: Array<{ path: string; line: number; text: string }> = [];

    for (const f of files) {
      if (matches.length >= maxMatches) break;
      if (f.sizeBytes > MAX_SANDBOX_FILE_BYTES) continue;
      let content: string;
      try {
        content = this.readFile(botId, scopeKey, f.path);
      } catch {
        continue;
      }
      if (content.includes('\0')) continue; // skip binary files
      const lines = content.split(/\r?\n/);
      for (let i = 0; i < lines.length; i++) {
        if (matches.length >= maxMatches) break;
        const lineText = lines[i]!;
        if (matcher(lineText)) {
          matches.push({ path: f.path, line: i + 1, text: lineText.slice(0, 400) });
        }
      }
    }
    return matches;
  }

  // --- Workspace Lifecycle Cleanup & Compressed Archive Storage ---

  private archivesRoot(): string {
    const dir = resolve(this.baseDir, '.archives');
    mkdirSync(dir, { recursive: true });
    return realpathSync(dir);
  }

  /**
   * Lists all active per-(botId, scopeKey) sandbox workspaces on disk with file counts, size, and lastActivityAt.
   */
  listActiveWorkspaces(): Array<{
    botId: string;
    scopeKey: string;
    fileCount: number;
    totalBytes: number;
    lastActivityAt: string;
  }> {
    if (!existsSync(this.baseDir)) return [];
    const results: Array<{
      botId: string;
      scopeKey: string;
      fileCount: number;
      totalBytes: number;
      lastActivityAt: string;
    }> = [];
    for (const botEntry of readdirSync(this.baseDir, { withFileTypes: true })) {
      if (!botEntry.isDirectory() || botEntry.isSymbolicLink()) continue;
      if (botEntry.name.startsWith('.')) continue; // skip .archives
      const botDir = resolve(this.baseDir, botEntry.name);
      for (const scopeEntry of readdirSync(botDir, { withFileTypes: true })) {
        if (!scopeEntry.isDirectory() || scopeEntry.isSymbolicLink()) continue;
        if (scopeEntry.name.startsWith('.')) continue;
        const files = this.listFiles(botEntry.name, scopeEntry.name, '', 5000);
        if (files.length === 0) continue;
        let totalBytes = 0;
        let latestMs = 0;
        for (const f of files) {
          totalBytes += f.sizeBytes;
          const m = Date.parse(f.modifiedAt);
          if (Number.isFinite(m) && m > latestMs) latestMs = m;
        }
        const scopeStat = statSync(resolve(botDir, scopeEntry.name));
        if (latestMs === 0) latestMs = scopeStat.mtimeMs;
        results.push({
          botId: botEntry.name,
          scopeKey: scopeEntry.name,
          fileCount: files.length,
          totalBytes,
          lastActivityAt: new Date(latestMs).toISOString(),
        });
      }
    }
    return results;
  }

  /**
   * Packages all user files in `(botId, scopeKey)` into a compressed `.gb-workspace.json.gz` archive
   * and removes the active workspace directory so inactive workspaces stop accumulating disk usage.
   */
  archiveWorkspaceToFile(
    botId: string,
    scopeKey: string,
    archiveId: string,
  ): {
    archivePath: string;
    fileCount: number;
    totalBytes: number;
    compressedBytes: number;
    lastActivityAt: string;
    files: Array<{ path: string; sizeBytes: number; modifiedAt: string; preview: string }>;
    searchText: string;
  } {
    const files = this.listFiles(botId, scopeKey, '', 5000);
    if (files.length === 0) {
      throw new Error(`WORKSPACE_EMPTY: No active files found in workspace "${botId}/${scopeKey}".`);
    }

    const bundleEntries: Array<{ path: string; sizeBytes: number; modifiedAt: string; contentBase64: string; isText: boolean }> = [];
    const fileIndex: Array<{ path: string; sizeBytes: number; modifiedAt: string; preview: string }> = [];
    const searchChunks: string[] = [];
    let totalBytes = 0;
    let latestMs = 0;
    let searchBytes = 0;
    const MAX_SEARCH_BYTES = 256 * 1024;
    const MAX_ARCHIVE_BYTES = 64 * 1024 * 1024; // 64 MiB total uncompressed workspace archive cap

    const root = this.sandboxRoot(botId, scopeKey);
    for (const f of files) {
      const target = this.resolveSafePath(root, f.path);
      const st = statSync(target);
      if (totalBytes + st.size > MAX_ARCHIVE_BYTES) {
        throw new Error(`ARCHIVE_TOO_LARGE: Workspace exceeds ${MAX_ARCHIVE_BYTES} byte archive cap.`);
      }
      const raw = readFileSync(target);
      totalBytes += raw.length;
      const m = Date.parse(f.modifiedAt);
      if (Number.isFinite(m) && m > latestMs) latestMs = m;
      const isText = !raw.includes(0);
      const text = isText ? raw.toString('utf8') : '';
      const preview = isText ? text.slice(0, 240).replace(/\s+/g, ' ').trim() : `[binary ${raw.length} bytes]`;
      bundleEntries.push({
        path: f.path,
        sizeBytes: raw.length,
        modifiedAt: f.modifiedAt,
        contentBase64: raw.toString('base64'),
        isText,
      });
      fileIndex.push({
        path: f.path,
        sizeBytes: raw.length,
        modifiedAt: f.modifiedAt,
        preview,
      });
      if (searchBytes < MAX_SEARCH_BYTES) {
        const chunk = `${f.path}\n${text.slice(0, 4096)}\n`;
        searchChunks.push(chunk);
        searchBytes += Buffer.byteLength(chunk, 'utf8');
      }
    }

    const safeArchiveId = archiveId.replace(/[^a-zA-Z0-9_-]/g, '_');
    const archivePath = resolve(this.archivesRoot(), `${safeArchiveId}.gb-workspace.json.gz`);
    const payload = JSON.stringify({
      version: 1,
      archiveId: safeArchiveId,
      botId,
      scopeKey,
      archivedAt: new Date().toISOString(),
      entries: bundleEntries,
    });
    const compressed = gzipSync(Buffer.from(payload, 'utf8'), { level: 6 });
    writeFileSync(archivePath, compressed);

    // Clean up active workspace files (preserving root cleanup cleanly)
    rmSync(root, { recursive: true, force: true });

    return {
      archivePath,
      fileCount: files.length,
      totalBytes,
      compressedBytes: compressed.length,
      lastActivityAt: new Date(latestMs || Date.now()).toISOString(),
      files: fileIndex,
      searchText: searchChunks.join('\n').slice(0, MAX_SEARCH_BYTES),
    };
  }

  private assertSafeArchivePath(archivePath: string): string {
    const root = this.archivesRoot();
    const real = realpathSync(resolve(archivePath));
    if (!real.startsWith(root + sep)) {
      throw new Error('ARCHIVE_PATH_DENIED: Archive path escapes .archives directory.');
    }
    return real;
  }

  readArchivedFile(archivePath: string, relPath: string): { path: string; content: string; sizeBytes: number } {
    const safePath = this.assertSafeArchivePath(archivePath);
    const MAX_ARCHIVE_JSON_BYTES = 96 * 1024 * 1024; // 64 MiB base64-encoded + metadata
    const raw = gunzipSync(readFileSync(safePath), { maxOutputLength: MAX_ARCHIVE_JSON_BYTES }).toString('utf8');
    const parsed = JSON.parse(raw) as {
      entries: Array<{ path: string; sizeBytes: number; contentBase64: string; isText?: boolean }>;
    };
    const entry = parsed.entries.find((e) => e.path === relPath);
    if (!entry) throw new Error(`ARCHIVED_FILE_NOT_FOUND: ${relPath}`);
    const content = Buffer.from(entry.contentBase64, 'base64').toString('utf8');
    return { path: entry.path, content, sizeBytes: entry.sizeBytes };
  }

  restoreArchiveFromFile(
    archivePath: string,
    botId: string,
    scopeKey: string,
    options?: { overwrite?: boolean },
  ): { restoredFiles: number; skippedFiles: number } {
    const safePath = this.assertSafeArchivePath(archivePath);
    const MAX_ARCHIVE_JSON_BYTES = 96 * 1024 * 1024;
    const raw = gunzipSync(readFileSync(safePath), { maxOutputLength: MAX_ARCHIVE_JSON_BYTES }).toString('utf8');
    const parsed = JSON.parse(raw) as {
      entries: Array<{ path: string; contentBase64: string; isText?: boolean }>;
    };
    const root = this.sandboxRoot(botId, scopeKey);
    let restoredFiles = 0;
    let skippedFiles = 0;
    for (const entry of parsed.entries) {
      const target = this.resolveSafePath(root, entry.path, 'write');
      if (!options?.overwrite && existsSync(target)) {
        skippedFiles += 1;
        continue;
      }
      const buf = Buffer.from(entry.contentBase64, 'base64');
      if (entry.isText !== false) {
        this.writeFile(botId, scopeKey, entry.path, buf.toString('utf8'));
      } else {
        mkdirSync(dirname(target), { recursive: true });
        this.resolveSafePath(root, entry.path, 'write');
        writeFileSync(target, buf);
      }
      restoredFiles += 1;
    }
    return { restoredFiles, skippedFiles };
  }

  deleteArchiveFile(archivePath: string): boolean {
    if (!existsSync(archivePath)) return false;
    const safePath = this.assertSafeArchivePath(archivePath);
    unlinkSync(safePath);
    return true;
  }
}
