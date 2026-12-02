import { closeSync, existsSync, openSync, readFileSync, readSync, readdirSync, realpathSync, statSync } from 'node:fs';
import { isAbsolute, join, relative, resolve, basename } from 'node:path';
import { WorkApiError, type Uploader, type WorkApi, BRAIN_BATCH } from './http.js';
import { repoContext, type RepoContext } from './git.js';
import {
  readConfig,
  writeWatcherState,
  type SessionMemory,
  type UploadedPart,
  type WatchConfig,
  type WatcherState,
  type WorkPaths,
  rememberSessionId,
  readSessionIds,
} from './local.js';
import { ClaudeCodeReader } from './records/claude-code.js';
import { CodexReader, readCodexRollout } from './records/codex.js';
import { pushBytes } from './records/shared.js';
import { redact } from './redact.js';
import { buildState, type WorkState } from './state.js';
import { TokenSourceError } from './token-source.js';
import { buildTranscriptParts, tailOf } from './transcript.js';
import type { SessionFacts, WorkClient, WorkEvent } from './types.js';

/**
 * The watcher: follows the session records of Claude Code and Codex for the chosen folders and keeps each session's
 * hand-off state and transcripts current on the server. It reads records and runs git read-only; it calls no model.
 */

export const STILL_MS = 8_000;
export const BUSY_MS = 30_000;
export const MIN_WRITE_GAP_MS = 6_000;
export const QUIET_CLOSE_MS = 20 * 60_000;
export const QUIET_CLOSE_MIN_CHARS = 4_000;
const DISCOVER_MS = 10_000;
const RECENT_DAYS = 7;
const WINDOW_BYTES = 64 * 1024 * 1024;
const UPLOAD_RETRY_MS = 10 * 60_000;
const BACKOFF_MS = 60_000;
const GIT_CACHE_MS = 5_000;
const UUID_FILE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.jsonl$/i;
const ROLLOUT_FILE = /^rollout-.*\.jsonl(?:\.zst)?$/;

export interface WatcherDeps {
  paths: WorkPaths;
  api: WorkApi;
  uploader: Uploader;
  state: WatcherState;
  now?: () => number;
  repo?: (cwd: string) => RepoContext;
  /** Called with a code only, never with content. */
  log?: (code: string) => void;
  save?: (state: WatcherState) => void;
  config?: () => WatchConfig | null;
  platform?: NodeJS.Platform;
}

interface Tracked {
  file: string;
  client: WorkClient;
  zst: boolean;
  fileId: string;
  reader: ClaudeCodeReader | CodexReader | null;
  events: WorkEvent[];
  /** Index in the session's whole list of events of `events[0]`. */
  base: number;
  facts: SessionFacts | null;
  size: number;
  mtime: number;
  lastChangeAt: number;
  lastProcessedAt: number;
  lastWriteAt: number;
  dirty: boolean;
  ignored: null | 'skipped' | 'outside';
  resumedFrom: string | null;
  scanned: boolean;
  openChars: number;
  holdUntil: number;
  uploadHoldUntil: number;
  stuck: boolean;
  /** The final write of a quiet session has been sent (and the record has not changed since). */
  endedDone: boolean;
}

export class WatcherStop extends Error {
  constructor(readonly code: string) {
    super(code);
  }
}

const isoOf = (value: string | number | null | undefined, fallback: number): string => {
  const ms = typeof value === 'number' ? value : value ? Date.parse(value) : Number.NaN;
  return new Date(Number.isNaN(ms) ? fallback : ms).toISOString();
};

/** The API's shape of the state (`WorkState` of the work schemas) from the library's. */
export function toApiState(state: WorkState, nowMs: number): Record<string, unknown> {
  return {
    asked: state.asked,
    reported: state.reported,
    tasks: state.tasks.map((task) => ({ text: task.content, state: task.status })),
    git: {
      branch: state.git?.branch ?? null,
      head: state.git?.head ?? null,
      ahead: state.git?.ahead ?? null,
      behind: state.git?.behind ?? null,
      changed_files: state.git?.changed ?? [],
    },
    in_flight: state.in_flight,
    turn_finished: state.turn_finished,
    client: state.client,
    title: state.title,
    at: isoOf(state.at, nowMs),
  };
}

/** Every string of a value through `redact`, except the keys whose values are identifiers that look like long hex. */
export function redactDeep<T>(value: T, skip: ReadonlySet<string> = new Set(['repository_key'])): T {
  if (typeof value === 'string') return redact(value) as T;
  if (Array.isArray(value)) return value.map((item) => redactDeep(item, skip)) as T;
  if (value && typeof value === 'object') {
    const copy: Record<string, unknown> = {};
    for (const [key, item] of Object.entries(value)) copy[key] = skip.has(key) ? item : redactDeep(item, skip);
    return copy as T;
  }
  return value;
}

export function insideFolders(cwd: string, folders: readonly string[], platform: NodeJS.Platform = process.platform): boolean {
  let real = resolve(cwd);
  try {
    real = realpathSync(real);
  } catch {
    /* a folder that is gone: compare the path as written */
  }
  const fold = (text: string): string => (platform === 'win32' || platform === 'darwin' ? text.toLowerCase() : text);
  return folders.some((folder) => {
    const rel = relative(fold(folder), fold(real));
    return rel === '' || (!rel.startsWith('..') && !isAbsolute(rel));
  });
}

const memoryOf = (state: WatcherState, client: string, id: string): SessionMemory => {
  const key = `${client}:${id}`;
  return (state.sessions[key] ??= { client, client_session_id: id, state_writes: 0, last_state_at: null, last_upload_at: null, uploaded: [], last_sent: null });
};

export class Watcher {
  private readonly tracked = new Map<string, Tracked>();
  private lastDiscover = Number.NEGATIVE_INFINITY;
  private configKey = '';
  private readonly gitCache = new Map<string, { at: number; ctx: RepoContext }>();
  private readonly now: () => number;
  private dirtyState = false;
  /** Set when the loop must stop: the sign-in is gone. */
  fatal: string | null = null;

  constructor(private readonly deps: WatcherDeps) {
    this.now = deps.now ?? Date.now;
  }

  private get platform(): NodeJS.Platform {
    return this.deps.platform ?? process.platform;
  }

  private loadConfig(): WatchConfig | null {
    const config = (this.deps.config ?? (() => readConfig(this.deps.paths)))();
    const key = JSON.stringify(config?.folders ?? []) + (config?.machine_label ?? '');
    if (key !== this.configKey) {
      this.configKey = key;
      // A folder was added or removed: sessions judged outside are looked at again.
      for (const [file, t] of this.tracked) if (t.ignored === 'outside') this.tracked.delete(file);
    }
    return config;
  }

  private fail(error: unknown, t?: Tracked): void {
    const now = this.now();
    let code = 'error';
    if (error instanceof TokenSourceError) code = error.code;
    else if (error instanceof WorkApiError) code = `api_${error.status}`;
    else if (error instanceof WatcherStop) code = error.code;
    this.deps.state.last_error = { code, at: new Date(now).toISOString() };
    this.dirtyState = true;
    this.deps.log?.(code);
    const authLost = (error instanceof TokenSourceError && (error.code === 'invalid_grant' || error.code === 'not_signed_in')) || (error instanceof WorkApiError && error.status === 401);
    if (authLost) this.fatal = code === 'api_401' ? 'auth' : code;
    if (t && error instanceof WorkApiError && (error.status === 429 || error.status >= 500)) t.holdUntil = now + BACKOFF_MS;
  }

  // ── Finding records ─────────────────────────────────────────────────

  private discover(now: number): void {
    const home = this.deps.paths.home;
    const oldest = now - RECENT_DAYS * 86_400_000;
    const consider = (file: string, client: WorkClient, fileId: string, zst: boolean): void => {
      if (this.tracked.has(file)) return;
      let mtime: number;
      try {
        mtime = statSync(file).mtimeMs;
      } catch {
        return;
      }
      if (mtime < oldest) return;
      this.tracked.set(file, {
        file, client, zst, fileId, reader: null, events: [], base: 0, facts: null, size: -1, mtime: -1,
        lastChangeAt: Math.min(now, mtime), lastProcessedAt: 0, lastWriteAt: Number.NEGATIVE_INFINITY, dirty: true, ignored: null, resumedFrom: null,
        scanned: false, openChars: 0, holdUntil: 0, uploadHoldUntil: 0, stuck: false, endedDone: false,
      });
    };
    const claudeRoot = join(home, '.claude', 'projects');
    if (existsSync(claudeRoot)) {
      for (const project of safeReaddir(claudeRoot)) {
        for (const name of safeReaddir(join(claudeRoot, project))) {
          if (UUID_FILE.test(name)) consider(join(claudeRoot, project, name), 'claude_code', name.slice(0, -'.jsonl'.length), false);
        }
      }
    }
    const walk = (dir: string, depth: number): void => {
      for (const name of safeReaddir(dir)) {
        const full = join(dir, name);
        if (ROLLOUT_FILE.test(name)) {
          const id = /([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\.jsonl/i.exec(name)?.[1] ?? name;
          consider(full, 'codex', id, name.endsWith('.zst'));
        } else if (depth < 4 && !name.includes('.')) walk(full, depth + 1);
      }
    };
    const codexRoot = join(home, '.codex', 'sessions');
    if (existsSync(codexRoot)) walk(codexRoot, 0);
  }

  // ── Reading ─────────────────────────────────────────────────────────

  private trimTo(t: Tracked, end: number): void {
    const drop = Math.min(t.events.length, Math.max(0, end - t.base));
    if (drop > 0) {
      t.events.splice(0, drop);
      t.base += drop;
    }
  }

  private uploadedEnd(t: Tracked): number {
    const mem = this.deps.state.sessions[`${t.client}:${t.facts?.sessionId ?? t.fileId}`];
    return mem?.uploaded.length ? Math.max(...mem.uploaded.map((part) => part.event_end)) : 0;
  }

  private readNew(t: Tracked): void {
    const stat = statSync(t.file);
    if (t.zst) {
      if (stat.size === t.size) return;
      const bytes = readFileSync(t.file);
      const result = readCodexRollout(new Uint8Array(bytes));
      t.events = result.events;
      t.base = 0;
      t.facts = result.facts;
      t.size = stat.size;
      t.mtime = stat.mtimeMs;
      this.trimTo(t, this.uploadedEnd(t));
      return;
    }
    if (!t.reader || stat.size < (t.reader.cursor ?? 0)) {
      t.reader = t.client === 'claude_code' ? new ClaudeCodeReader({ sessionId: t.fileId }) : new CodexReader();
      t.events = [];
      t.base = 0;
      t.scanned = false;
    }
    const reader = t.reader;
    const fd = openSync(t.file, 'r');
    try {
      for (;;) {
        const cursor = reader.cursor;
        const length = Math.min(stat.size - cursor, WINDOW_BYTES);
        if (length <= 0) break;
        const buffer = Buffer.alloc(length);
        const read = readSync(fd, buffer, 0, length, cursor);
        if (read <= 0) break;
        const chunk = read === length ? buffer : buffer.subarray(0, read);
        if (!t.scanned) {
          t.scanned = true;
          t.resumedFrom = resumedFromOf(t.client, chunk.toString('utf8'), t.fileId);
        }
        for (const event of pushBytes(reader, chunk)) t.events.push(event);
        if (reader.cursor === cursor) {
          t.stuck = length === WINDOW_BYTES;
          break;
        }
      }
    } finally {
      closeSync(fd);
    }
    t.facts = reader.facts();
    t.size = stat.size;
    t.mtime = stat.mtimeMs;
    this.trimTo(t, this.uploadedEnd(t));
  }

  private repo(cwd: string, now: number): RepoContext {
    const cached = this.gitCache.get(cwd);
    if (cached && now - cached.at < GIT_CACHE_MS) return cached.ctx;
    const ctx = (this.deps.repo ?? ((folder: string) => repoContext(folder)))(cwd);
    this.gitCache.set(cwd, { at: now, ctx });
    return ctx;
  }

  // ── One pass ────────────────────────────────────────────────────────

  /** One pass over every record. Returns the number of state writes it made. */
  async tick(): Promise<number> {
    const now = this.now();
    const config = this.loadConfig();
    this.deps.state.last_run_at = new Date(now).toISOString();
    if (!config || config.folders.length === 0) return 0;
    if (now - this.lastDiscover >= DISCOVER_MS) {
      this.lastDiscover = now;
      this.discover(now);
    }
    let writes = 0;
    for (const t of this.tracked.values()) {
      if (this.fatal) break;
      if (t.ignored) continue;
      try {
        const stat = statSync(t.file);
        if (stat.size !== t.size || stat.mtimeMs !== t.mtime) {
          if (t.size !== -1 || !t.dirty) t.lastChangeAt = now;
          t.dirty = true;
        }
        const quiet = now - t.lastChangeAt >= QUIET_CLOSE_MS;
        const due = t.dirty && (now - t.lastChangeAt >= STILL_MS || now - t.lastProcessedAt >= BUSY_MS);
        const quietDue = !t.dirty && quiet && (!t.endedDone || t.openChars >= QUIET_CLOSE_MIN_CHARS);
        if (!due && !quietDue) continue;
        if (now < t.holdUntil) continue;
        if ((t.dirty || !t.endedDone) && now - t.lastWriteAt < MIN_WRITE_GAP_MS) continue;
        if (await this.process(t, now, quiet, config)) writes += 1;
      } catch (error) {
        this.fail(error, t);
      }
    }
    if (this.dirtyState) {
      this.dirtyState = false;
      (this.deps.save ?? ((state) => writeWatcherState(this.deps.paths, state)))(this.deps.state);
    }
    return writes;
  }

  private async process(t: Tracked, now: number, quiet: boolean, config: WatchConfig): Promise<boolean> {
    if (t.dirty) this.readNew(t);
    const facts = t.facts;
    if (!facts) return false;
    if (facts.skipped) {
      t.ignored = 'skipped';
      return false;
    }
    if (!facts.cwd) return false;
    if (!insideFolders(facts.cwd, config.folders, this.platform)) {
      t.ignored = 'outside';
      t.events = [];
      t.reader = null;
      return false;
    }
    const sessionId = facts.sessionId ?? t.fileId;
    const memory = memoryOf(this.deps.state, t.client, sessionId);
    const ctx = this.repo(facts.cwd, now);
    let wrote = false;

    // A restart reads the record again: if the final write was sent for exactly this record, it is not sent again, and nothing else is written.
    if (t.dirty && memory.ended_sent_at && memory.ended_record?.size === t.size && memory.ended_record?.mtime === t.mtime) {
      t.dirty = false;
      t.endedDone = true;
    }
    // A session whose record has not changed for the quiet time has ended: one last write says so, so the task list it left open becomes owed.
    const endedWrite = !t.dirty && quiet && !t.endedDone;

    if (t.dirty || endedWrite) {
      const label = t.client === 'codex' ? 'Codex' : 'Claude Code';
      const state = buildState(facts, ctx.summary, { now: isoOf(facts.lastAt, now) });
      const tail = tailOf(t.events, 0, { clientLabel: label, replyLabel: t.client === 'codex' ? 'Codex' : 'Claude' });
      const body = redactDeep({
        state: toApiState(state, now),
        ...(tail ? { tail } : {}),
        repository_key: ctx.key.key,
        repository_label: ctx.key.label.slice(0, 200) || 'folder',
        branch: ctx.branch,
        on_default_branch: ctx.onDefaultBranch,
        linked_worktree: ctx.linkedWorktree,
        ...(t.resumedFrom ? { resumed_from: t.resumedFrom } : {}),
        machine_label: config.machine_label,
        observed_paths: ctx.summary.changed.slice(0, 200),
        ended: endedWrite,
      });
      t.lastWriteAt = now;
      const result = await this.deps.api.call<{ work_id: string; session_id: string }>('PUT', `/v1/work/sessions/${t.client}/${encodeURIComponent(sessionId)}/state`, { body });
      if (endedWrite) {
        t.endedDone = true;
        memory.ended_sent_at = new Date(now).toISOString();
        memory.ended_record = { size: t.size, mtime: t.mtime };
      } else {
        // Written again after an end: the session is open again, and a later quiet time ends it again.
        t.dirty = false;
        t.lastProcessedAt = now;
        t.endedDone = false;
        memory.ended_sent_at = null;
        memory.ended_record = null;
      }
      wrote = true;
      memory.state_writes += 1;
      memory.last_state_at = new Date(now).toISOString();
      memory.last_sent = {
        at: new Date(now).toISOString(),
        work_id: result.work_id,
        session_id: result.session_id,
        repository_key: ctx.key.key,
        branch: ctx.branch,
        state: body.state as Record<string, unknown>,
        tail: (body as { tail?: string }).tail ?? null,
      };
      rememberSessionId(this.deps.paths, `${t.client}:${sessionId}`, result.session_id);
      this.dirtyState = true;
    }

    if (readSessionIds(this.deps.paths)[`${t.client}:${sessionId}`] && now >= t.uploadHoldUntil) {
      try {
        await this.transcripts(t, memory, facts, ctx, quiet, now);
      } catch (error) {
        t.uploadHoldUntil = now + UPLOAD_RETRY_MS;
        this.fail(error, t);
      }
    }
    return wrote;
  }

  private async transcripts(t: Tracked, memory: SessionMemory, facts: SessionFacts, ctx: RepoContext, quiet: boolean, now: number): Promise<void> {
    const sessionId = facts.sessionId ?? t.fileId;
    const nextPart = (memory.uploaded.at(-1)?.number ?? 0) + 1;
    const project = ctx.key.label.split('/').pop() || basename(facts.cwd ?? '') || 'project';
    const parts = buildTranscriptParts(
      t.events,
      { clientLabel: t.client === 'codex' ? 'Codex' : 'Claude Code', replyLabel: t.client === 'codex' ? 'Codex' : 'Claude', project, sessionId, title: facts.title },
      { firstPart: nextPart },
    );
    const open = parts.find((part) => !part.closed);
    if (open && quiet && open.text.length >= QUIET_CLOSE_MIN_CHARS) open.closed = true;
    t.openChars = open && !open.closed ? open.text.length : 0;

    let lastEnd = -1;
    for (const part of parts.filter((candidate) => candidate.closed)) {
      const file_id = await this.deps.uploader.uploadMarkdown(part.name, part.text);
      const uploaded: UploadedPart = {
        number: part.number,
        name: part.name,
        event_end: t.base + part.eventEnd,
        started_at: isoOf(part.startedAt ?? facts.lastAt, now),
        file_id,
        brain_added: false,
        linked: false,
        at: new Date(now).toISOString(),
      };
      memory.uploaded.push(uploaded);
      memory.last_upload_at = uploaded.at;
      lastEnd = part.eventEnd;
      this.dirtyState = true;
    }
    if (lastEnd >= 0) {
      this.trimTo(t, t.base + lastEnd);
      if (open && !open.closed) t.openChars = open.text.length;
    }

    const toAdd = memory.uploaded.filter((part) => !part.brain_added);
    for (let i = 0; i < toAdd.length; i += BRAIN_BATCH) {
      const batch = toAdd.slice(i, i + BRAIN_BATCH);
      await this.deps.uploader.addToBrain(batch.map((part) => part.file_id));
      for (const part of batch) part.brain_added = true;
      this.dirtyState = true;
    }
    for (const part of memory.uploaded.filter((candidate) => !candidate.linked)) {
      await this.deps.api.call('POST', `/v1/work/sessions/${t.client}/${encodeURIComponent(sessionId)}/transcripts`, {
        body: { file_id: part.file_id, part: part.number, started_at: part.started_at },
      });
      part.linked = true;
      this.dirtyState = true;
    }
  }

  /** The loop: a pass every two seconds until `stop` is aborted or the sign-in is lost. */
  async run(stop: AbortSignal, intervalMs = 2_000): Promise<void> {
    while (!stop.aborted && !this.fatal) {
      await this.tick();
      await new Promise<void>((resolveWait) => {
        const timer = setTimeout(resolveWait, intervalMs);
        stop.addEventListener('abort', () => {
          clearTimeout(timer);
          resolveWait();
        }, { once: true });
      });
    }
    if (this.dirtyState) (this.deps.save ?? ((state) => writeWatcherState(this.deps.paths, state)))(this.deps.state);
  }
}

function safeReaddir(dir: string): string[] {
  try {
    return readdirSync(dir);
  } catch {
    return [];
  }
}

const SESSION_ID = /^[A-Za-z0-9._:-]{1,120}$/;

/** The session a record says it was resumed or forked from, when its early lines carry another session's id. */
export function resumedFromOf(client: WorkClient, text: string, ownId: string): string | null {
  const pattern = client === 'claude_code' ? /"sessionId"\s*:\s*"([^"]+)"/g : /"forked_from_id"\s*:\s*"([^"]+)"/g;
  for (const match of text.matchAll(pattern)) {
    const id = match[1] ?? '';
    if (id !== ownId && SESSION_ID.test(id)) return id;
  }
  return null;
}
