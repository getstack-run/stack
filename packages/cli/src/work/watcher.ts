import { closeSync, existsSync, openSync, readFileSync, readSync, readdirSync, realpathSync, statSync } from 'node:fs';
import { isAbsolute, join, relative, resolve, basename } from 'node:path';
import { WorkApiError, type Uploader, type WorkApi, BRAIN_BATCH } from './http.js';
import { repoContext, type RepoContext } from './git.js';
import {
  readConfig,
  writeWatcherState,
  writeWatcherStatus,
  readWatcherStatus,
  emptyWatcherStatus,
  type WatcherStatus,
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
import { clearPickup, entryFor, freshPickupFor, noteEmptyNewerWork, writePickup } from './pickup.js';
import { NO_RECORD_QUERY, PICKUP_JOIN_WINDOW_MS, joinedWorkId, pickedUpField, pickedUpNote } from './pickup-wire.js';
import { clampStateWrite } from './limits.js';
import type { PutWorkSessionStateResult } from '@getstackrun/sdk';
import { redact } from './redact.js';
import { formatResume, type ResumeResult } from './resume.js';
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
/** How many days back past sessions are gone through unless the person says otherwise (`watch backlog --days`). */
export const DEFAULT_BACKLOG_DAYS = 30;
/** The session's start, read from its record's first line, goes with every state write as `started_at`. */
export const SEND_SESSION_START = true;
/** A record not touched for this long when the watcher first sees it is a past session, caught up gently, one at a time. */
export const BACKLOG_AFTER_MS = QUIET_CLOSE_MS;
/** Past sessions looked at in one pass; live sessions are always served first. */
export const BACKLOG_PER_PASS = 5;
/** Transcript files sent in any 60 seconds, so a first run cannot spend hundreds of metered actions in a minute. */
export const UPLOADS_PER_MINUTE = 30;
const SAVE_EVERY_MS = 5_000;
/** A folder's local copy of the pick-up is read again at most this often: it is a fallback for clients with no network, and each read costs the server. */
export const PICKUP_REFRESH_MS = 60_000;
/**
 * A folder's copy is read once more this long after its last state write: the server's live window for a session just seen (60 s) and a
 * margin. A session killed there has a work of its own that the pick-up skips for that minute; the read after it shows the killed one.
 */
export const PICKUP_SETTLE_MS = 75_000;
const WINDOW_BYTES = 64 * 1024 * 1024;
const UPLOAD_RETRY_MS = 10 * 60_000;
const BACKOFF_MS = 60_000;
const GIT_CACHE_MS = 5_000;
/** With the sign-in gone and the same one still in the file, the watcher asks again this often. A new sign-in is taken up at once. */
export const SIGN_IN_RETRY_MS = 15 * 60_000;
/** A 401 may be one access token that was ended early: the sign-in itself is tried again this soon. */
export const SIGN_IN_RETRY_401_MS = 60_000;
/** The person is told once the sign-in has been gone this long (not while they are signing in again), at most once a day. */
export const SIGN_IN_WARN_AFTER_MS = 2 * 60_000;
const SIGN_IN_WARN_EVERY_MS = 24 * 60 * 60_000;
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
  saveStatus?: (status: WatcherStatus) => void;
  config?: () => WatchConfig | null;
  platform?: NodeJS.Platform;
  /** The sign-in the requests are made with, so the watcher can wait for it to come back. */
  signIn?: {
    /** The refresh token in the file now, or null. Compared, never kept on disk or logged. */
    current(): string | null;
    /** Gets a bearer token, renewing when needed; throws when the sign-in is refused. */
    check(): Promise<unknown>;
  };
  /** Tells the person, outside any terminal, that nothing is being saved. */
  warnSignInLost?: () => void;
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
  /** The record's size and time as of the last look, which is not always the last read: a change is noticed once, when it first shows. */
  seenSize: number;
  seenMtime: number;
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
  /** Found already quiet: a past session, written once as a plain write and never as ended unless it changes later. */
  backlog: boolean;
  /** When the record says the session began. */
  startedAt: string | null;
  /** Closed transcript parts are waiting for the upload budget. */
  pendingUploads: boolean;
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

export interface RecordFile {
  file: string;
  client: WorkClient;
  fileId: string;
  zst: boolean;
  mtime: number;
  size: number;
}

const UUID_IN_NAME = /([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\.jsonl/i;

/** The session records of Claude Code and Codex under a home folder that were touched in the last `days` days. */
export function listRecords(home: string, now: number, days: number = DEFAULT_BACKLOG_DAYS): RecordFile[] {
  const oldest = now - days * 86_400_000;
  const found: RecordFile[] = [];
  const consider = (file: string, client: WorkClient, fileId: string, zst: boolean): void => {
    try {
      const stat = statSync(file);
      if (stat.mtimeMs >= oldest) found.push({ file, client, fileId, zst, mtime: stat.mtimeMs, size: stat.size });
    } catch {
      /* gone */
    }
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
      if (ROLLOUT_FILE.test(name)) consider(full, 'codex', UUID_IN_NAME.exec(name)?.[1] ?? name, name.endsWith('.zst'));
      else if (depth < 4 && !name.includes('.')) walk(full, depth + 1);
    }
  };
  const codexRoot = join(home, '.codex', 'sessions');
  if (existsSync(codexRoot)) walk(codexRoot, 0);
  return found;
}

/** The working folder a record names near its start, read from its first 256 KiB; null when it names none. */
export function recordCwd(record: Pick<RecordFile, 'file' | 'zst' | 'size'>): string | null {
  try {
    if (record.zst) return readCodexRollout(new Uint8Array(readFileSync(record.file))).facts.cwd ?? null;
    const fd = openSync(record.file, 'r');
    let text: string;
    try {
      const buffer = Buffer.alloc(Math.min(256 * 1024, record.size));
      readSync(fd, buffer, 0, buffer.length, 0);
      text = buffer.toString('utf8');
    } finally {
      closeSync(fd);
    }
    const match = /"cwd"\s*:\s*("(?:[^"\\]|\\.)*")/.exec(text);
    return match?.[1] ? (JSON.parse(match[1]) as string) : null;
  } catch {
    return null;
  }
}

export interface BacklogCount {
  sessions: number;
  bytes: number;
  /** A rough count of the transcript parts those sessions will make, from the size of their records. */
  parts: number;
}

/** Roughly one transcript part for each megabyte of record: tool output, which is left out, is most of a record. */
const RECORD_BYTES_PER_PART = 1024 * 1024;

/** The past sessions `watch on` would send for these folders: records touched in the last days whose folder is inside one of them. */
export function countBacklog(home: string, folders: readonly string[], days: number = DEFAULT_BACKLOG_DAYS, now: number = Date.now(), platform: NodeJS.Platform = process.platform): BacklogCount {
  let sessions = 0;
  let bytes = 0;
  let parts = 0;
  for (const record of listRecords(home, now, days)) {
    const cwd = recordCwd(record);
    if (!cwd || !insideFolders(cwd, folders, platform)) continue;
    sessions += 1;
    bytes += record.size;
    parts += Math.max(1, Math.ceil(record.size / RECORD_BYTES_PER_PART));
  }
  return { sessions, bytes, parts };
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
  private lastSaveAt = Number.NEGATIVE_INFINITY;
  private readonly uploadTimes: number[] = [];
  /** Folders whose state was written and whose local copy of the pick-up is to be refreshed. */
  private readonly pickupDue = new Map<string, { repositoryKey: string; branch: string | null; force: boolean }>();
  private readonly pickupAt = new Map<string, number>();
  /** The last state write of each folder, until a read of its copy has been made PICKUP_SETTLE_MS after it. */
  private readonly pickupSettle = new Map<string, { at: number; repositoryKey: string; branch: string | null }>();
  /** The last note the server gave, for each folder, for a `picked_up` it did not use. */
  private readonly pickupNotes = new Map<string, { note: string; at: string }>();
  private backlogTotal = 0;
  private backlogDone = 0;
  private writesTotal = 0;
  private readonly startedAt: string;
  private lastStatus: WatcherStatus = emptyWatcherStatus();
  /** Set while the sign-in is gone: nothing is sent, and `run` waits for it to come back. */
  fatal: string | null = null;
  private lostAt: number | null = null;
  private refusedSignIn: string | null = null;
  private signInRetryAt = 0;
  private lastWarnedAt = Number.NEGATIVE_INFINITY;

  constructor(private readonly deps: WatcherDeps) {
    this.now = deps.now ?? Date.now;
    this.startedAt = new Date(this.now()).toISOString();
    const earlier = readWatcherStatus(deps.paths);
    this.writesTotal = earlier?.writes_total ?? 0;
    for (const note of earlier?.pickup_notes ?? []) this.pickupNotes.set(note.folder, { note: note.note, at: note.at });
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
    // For an API refusal the server's own code and message are kept: a validation message names a field, never content.
    const detail = error instanceof WorkApiError ? redact(`${error.code ?? ''} ${error.message}`.trim()).slice(0, 300) : undefined;
    this.deps.state.last_error = { code, at: new Date(now).toISOString(), ...(detail ? { detail } : {}) };
    this.dirtyState = true;
    this.deps.log?.(code);
    const authLost = (error instanceof TokenSourceError && (error.code === 'invalid_grant' || error.code === 'not_signed_in')) || (error instanceof WorkApiError && error.status === 401);
    if (authLost && this.fatal === null) {
      this.fatal = code === 'api_401' ? 'auth' : code;
      this.refusedSignIn = this.deps.signIn?.current() ?? null;
      // Soon only the first time: an account STACK keeps refusing is not asked, with a renewal each time, every minute.
      this.signInRetryAt = now + (this.fatal === 'auth' && this.lostAt === null ? SIGN_IN_RETRY_401_MS : SIGN_IN_RETRY_MS);
      this.lostAt ??= now;
    }
    // A refusal of the write itself (400) is not retried on every pass: it would be refused again, ten times a minute.
    if (t && error instanceof WorkApiError && (error.status === 400 || error.status === 429 || error.status >= 500)) t.holdUntil = now + BACKOFF_MS;
  }

  // ── Finding records ─────────────────────────────────────────────────

  private discover(now: number): void {
    const days = (this.deps.config ?? (() => readConfig(this.deps.paths)))()?.backlog_days ?? DEFAULT_BACKLOG_DAYS;
    for (const record of listRecords(this.deps.paths.home, now, days)) {
      if (this.tracked.has(record.file)) continue;
      const memory = this.deps.state.sessions[`${record.client}:${record.fileId}`];
      const t: Tracked = {
        file: record.file, client: record.client, zst: record.zst, fileId: record.fileId, reader: null, events: [], base: 0, facts: null, size: -1, mtime: -1, seenSize: -1, seenMtime: -1,
        lastChangeAt: Math.min(now, record.mtime), lastProcessedAt: 0, lastWriteAt: Number.NEGATIVE_INFINITY, dirty: true, ignored: null, resumedFrom: null,
        scanned: false, openChars: 0, holdUntil: 0, uploadHoldUntil: 0, stuck: false, endedDone: false,
        backlog: now - record.mtime >= BACKLOG_AFTER_MS, startedAt: memory?.started_at ?? null, pendingUploads: false,
      };
      // A record the watcher already wrote exactly as it is now needs neither reading nor sending again after a restart.
      const known = memory?.record_seen;
      if (memory && known && known.size === record.size && known.mtime === record.mtime && (memory.open_chars ?? 0) < QUIET_CLOSE_MIN_CHARS) {
        t.size = record.size;
        t.mtime = record.mtime;
        t.seenSize = record.size;
        t.seenMtime = record.mtime;
        t.dirty = false;
        t.backlog = false;
        t.openChars = memory.open_chars ?? 0;
        t.endedDone = Boolean(memory.ended_sent_at);
      }
      if (t.backlog) this.backlogTotal += 1;
      this.tracked.set(record.file, t);
    }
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

  private async readNew(t: Tracked): Promise<void> {
    const stat = statSync(t.file);
    if (t.zst) {
      if (stat.size === t.size) return;
      const bytes = readFileSync(t.file);
      const result = readCodexRollout(new Uint8Array(bytes));
      t.events = result.events;
      t.base = 0;
      t.facts = result.facts;
      t.startedAt ??= result.events.find((event) => event.at)?.at ?? null;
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
        await yieldToLoop();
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
    t.startedAt ??= t.base === 0 ? (t.events.find((event) => event.at)?.at ?? null) : null;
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

  private takeUploadSlot(now: number): boolean {
    while (this.uploadTimes.length > 0 && (this.uploadTimes[0] as number) <= now - 60_000) this.uploadTimes.shift();
    if (this.uploadTimes.length >= UPLOADS_PER_MINUTE) return false;
    this.uploadTimes.push(now);
    return true;
  }

  private writeStatus(now: number, passStarted: number, writesLastPass: number): void {
    const state = this.deps.state;
    this.lastStatus = {
      version: 1,
      started_at: this.startedAt,
      last_pass_at: new Date(now).toISOString(),
      last_pass_ms: Math.max(0, now - passStarted),
      sessions_followed: [...this.tracked.values()].filter((t) => !t.ignored).length,
      writes_last_pass: writesLastPass,
      writes_total: this.writesTotal,
      catching_up: this.backlogDone < this.backlogTotal ? { done: this.backlogDone, total: this.backlogTotal } : null,
      last_error: state.last_error,
      sign_in_lost_at: this.lostAt === null ? null : new Date(this.lostAt).toISOString(),
      pickup_notes: [...this.pickupNotes].map(([folder, { note, at }]) => ({ folder, note, at })),
      sessions: Object.values(state.sessions).map((memory) => ({
        session: `${memory.client}:${memory.client_session_id.slice(0, 8)}`,
        state_writes: memory.state_writes,
        last_state_at: memory.last_state_at,
        transcript_parts_uploaded: memory.uploaded.length,
        last_upload_at: memory.last_upload_at,
        ended_sent_at: memory.ended_sent_at ?? null,
      })),
    };
    try {
      (this.deps.saveStatus ?? ((status) => writeWatcherStatus(this.deps.paths, status)))(this.lastStatus);
    } catch {
      /* the status is for a person to read; a failure to write it must not stop the watcher */
    }
  }

  /** After each session: the heavy state at most every few seconds, the small status always, so a long first pass shows progress. */
  private checkpoint(now: number, passStarted: number, writes: number, force = false): void {
    if (this.dirtyState && (force || now - this.lastSaveAt >= SAVE_EVERY_MS)) {
      this.dirtyState = false;
      this.lastSaveAt = now;
      (this.deps.save ?? ((state) => writeWatcherState(this.deps.paths, state)))(this.deps.state);
    }
    this.writeStatus(now, passStarted, writes);
  }

  /** One pass over every record. Returns the number of state writes it made. */
  async tick(): Promise<number> {
    const started = this.now();
    const config = this.loadConfig();
    this.deps.state.last_run_at = new Date(started).toISOString();
    if (!config || config.folders.length === 0) {
      this.checkpoint(started, started, 0, true);
      return 0;
    }
    if (started - this.lastDiscover >= DISCOVER_MS) {
      this.lastDiscover = started;
      this.discover(started);
    }

    // What is due. Live sessions come first; past sessions (found already quiet) follow, newest first, a few a pass.
    const live: Array<{ t: Tracked; quiet: boolean }> = [];
    const past: Array<{ t: Tracked; quiet: boolean }> = [];
    for (const t of this.tracked.values()) {
      if (t.ignored) continue;
      try {
        const stat = statSync(t.file);
        if (stat.size !== t.seenSize || stat.mtimeMs !== t.seenMtime) {
          if (t.seenSize !== -1) {
            // It changed while this process watched: the session is live, and no longer a past one. The time is taken once, when the
            // change first shows, so a record being written keeps pushing it forward and a still one lets the quiet time run.
            t.lastChangeAt = started;
            if (t.backlog) {
              t.backlog = false;
              this.backlogTotal -= 1;
            }
          }
          t.seenSize = stat.size;
          t.seenMtime = stat.mtimeMs;
        }
        if (stat.size !== t.size || stat.mtimeMs !== t.mtime) t.dirty = true;
        const quiet = started - t.lastChangeAt >= QUIET_CLOSE_MS;
        const due = t.dirty && (started - t.lastChangeAt >= STILL_MS || started - t.lastProcessedAt >= BUSY_MS);
        const quietDue = !t.dirty && quiet && (!t.endedDone || t.openChars >= QUIET_CLOSE_MIN_CHARS);
        const uploadDue = t.pendingUploads && started >= t.uploadHoldUntil;
        if (!due && !quietDue && !uploadDue) continue;
        if (started < t.holdUntil) continue;
        if ((t.dirty || !t.endedDone) && started - t.lastWriteAt < MIN_WRITE_GAP_MS) continue;
        (t.backlog ? past : live).push({ t, quiet });
      } catch (error) {
        this.fail(error, t);
      }
    }
    past.sort((a, b) => b.t.lastChangeAt - a.t.lastChangeAt);

    let writes = 0;
    const handle = async (item: { t: Tracked; quiet: boolean }): Promise<void> => {
      const { t } = item;
      const wasBacklog = t.backlog;
      try {
        if (await this.process(t, this.now(), item.quiet, config)) {
          writes += 1;
          this.writesTotal += 1;
        }
      } catch (error) {
        this.fail(error, t);
        if (wasBacklog) t.holdUntil = this.now() + BACKOFF_MS;
      }
      if (wasBacklog) {
        t.backlog = false;
        this.backlogDone += 1;
      }
      // A session quiet for good keeps no events in memory: the next one is read on its own.
      if (item.quiet && t.endedDone && !t.dirty && !t.pendingUploads) {
        t.reader = null;
        t.events = [];
        t.base = 0;
      }
      this.checkpoint(this.now(), started, writes);
    };
    for (const item of live) {
      if (this.fatal) break;
      await handle(item);
    }
    for (const item of past.slice(0, BACKLOG_PER_PASS)) {
      if (this.fatal) break;
      await handle(item);
      await yieldToLoop();
    }
    await this.refreshPickups();
    this.checkpoint(this.now(), started, writes, true);
    return writes;
  }

  /**
   * Writes the copy of a folder, except when that would put a work with nothing in it in the place of an open work that has something:
   * a session that just started here has a work of its own that is empty, and the copy must keep showing what the person left.
   */
  private keepPickup(folder: string, due: { repositoryKey: string; branch: string | null }, result: ResumeResult, now: number): void {
    const empty = isEmptyWork(result);
    const earlier = entryFor(this.deps.paths, folder)?.entry;
    if (earlier && result.work && empty && earlier.work_id && earlier.work_id !== result.work.id && earlier.work_open === true && earlier.empty === false) {
      noteEmptyNewerWork(this.deps.paths, folder, result.work.id, new Date(now));
      return;
    }
    writePickup(this.deps.paths, folder, formatResume(result, null), { repository_key: due.repositoryKey, branch: due.branch, work_id: result.work?.id ?? null, work_open: result.work?.status === 'open', empty }, new Date(now));
  }

  /**
   * The pick-up this session made, from a `resume` that ran off the local copy: the first session to start in the folder within the window
   * of it, one that resumed none of its own and is not in a linked worktree. Records older than the window are dropped.
   */
  private pickedUpFor(folder: string, startedAt: string | null, resumedFrom: string | null, linkedWorktree: boolean, now: number): { work_id: string; at: string } | null {
    if (resumedFrom || linkedWorktree || !startedAt) return null;
    const record = freshPickupFor(this.deps.paths, folder, now);
    if (!record) return null;
    const started = Date.parse(startedAt);
    if (Number.isNaN(started) || Math.abs(started - Date.parse(record.at)) > PICKUP_JOIN_WINDOW_MS) return null;
    return { work_id: record.work_id, at: record.at };
  }

  /**
   * The local copy of the pick-up of each folder whose state was just written: what `resume` prints, from a free read of the same
   * route, kept on disk so a client with no network still finds it. At most once a minute for a folder, and only after a write that changed
   * something; no model, not metered.
   */
  /** One read of the pick-up for a folder, written to its copy; a failure is the watcher's error, not the caller's. */
  private async readPickup(folder: string, due: { repositoryKey: string; branch: string | null }, now: number): Promise<void> {
    this.pickupAt.set(folder, now);
    try {
      const result = await this.deps.api.call<ResumeResult>('GET', '/v1/work/resume', { query: { repository_key: due.repositoryKey, branch: due.branch ?? undefined, ...NO_RECORD_QUERY } });
      if (result && (Array.isArray(result.todos) || Array.isArray(result.owed))) this.keepPickup(folder, due, result, now);
    } catch (error) {
      this.fail(error);
    }
  }

  private async refreshPickups(): Promise<void> {
    for (const [folder, due] of [...this.pickupDue]) {
      if (this.fatal) return;
      const now = this.now();
      // A session just joined to the work a pick-up showed, or one that has ended, refreshes the copy at once; any other change waits for the minute.
      if (!due.force && now - (this.pickupAt.get(folder) ?? Number.NEGATIVE_INFINITY) < PICKUP_REFRESH_MS) continue;
      this.pickupDue.delete(folder);
      await this.readPickup(folder, due, now);
    }
    // A folder whose sessions stopped writing is read once more after the settle time, unless a read has been made since: the one made at the
    // last write may have shown an older work while the server still counted the session as live.
    for (const [folder, last] of [...this.pickupSettle]) {
      if (this.fatal) return;
      const now = this.now();
      if (now - last.at < PICKUP_SETTLE_MS) continue;
      this.pickupSettle.delete(folder);
      this.pickupDue.delete(folder);
      if ((this.pickupAt.get(folder) ?? Number.NEGATIVE_INFINITY) >= last.at + PICKUP_SETTLE_MS) continue;
      await this.readPickup(folder, last, now);
    }
  }

  private async process(t: Tracked, now: number, quiet: boolean, config: WatchConfig): Promise<boolean> {
    // A first look at a record that names a folder nobody asked to follow reads no more of it than its first lines.
    if (!t.facts && t.size === -1 && !t.zst) {
      let size: number;
      try {
        size = statSync(t.file).size;
      } catch {
        return false;
      }
      const cwd = recordCwd({ file: t.file, zst: false, size });
      if (cwd && !insideFolders(cwd, config.folders, this.platform)) {
        t.ignored = 'outside';
        return false;
      }
    }
    if (t.dirty || !t.facts) await this.readNew(t);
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

    if (t.startedAt && memory.started_at !== t.startedAt) {
      memory.started_at = t.startedAt;
      this.dirtyState = true;
    }

    // A restart reads the record again: if the final write was sent for exactly this record, it is not sent again, and nothing else is written.
    if (t.dirty && memory.ended_sent_at && memory.ended_record?.size === t.size && memory.ended_record?.mtime === t.mtime) {
      t.dirty = false;
      t.endedDone = true;
    }
    // A session whose record has not changed for the quiet time has ended, whether it ended a minute ago or before the watcher existed:
    // one write says so (a past session's first write is that write), so the task list it left open is not forgotten.
    const endedWrite = quiet && !t.endedDone;

    if (t.dirty || endedWrite) {
      const folder = ctx.topLevel ?? facts.cwd;
      const pickedUp = this.pickedUpFor(folder, t.startedAt ?? memory.started_at ?? null, t.resumedFrom, ctx.linkedWorktree, now);
      const label = t.client === 'codex' ? 'Codex' : 'Claude Code';
      // `at` is when the session last changed: the time of its last line, else the record's own time; never the time of this pass.
      const state = buildState(facts, ctx.summary, { now: isoOf(facts.lastAt, t.mtime) });
      const tail = tailOf(t.events, 0, { clientLabel: label, replyLabel: t.client === 'codex' ? 'Codex' : 'Claude' });
      const body = clampStateWrite(redactDeep({
        state: toApiState(state, t.mtime),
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
        ...pickedUpField(pickedUp),
        ...(SEND_SESSION_START && memory.started_at ? { started_at: isoOf(memory.started_at, t.mtime) } : {}),
      }));
      t.lastWriteAt = now;
      const result = await this.deps.api.call<Pick<PutWorkSessionStateResult, 'work_id' | 'session_id'> & Partial<Pick<PutWorkSessionStateResult, 'joined_work_id' | 'picked_up_note'>>>('PUT', `/v1/work/sessions/${t.client}/${encodeURIComponent(sessionId)}/state`, { body });
      memory.record_seen = { size: t.size, mtime: t.mtime };
      if (endedWrite) {
        t.endedDone = true;
        t.dirty = false;
        t.lastProcessedAt = now;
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
      const earlierSent = memory.last_sent;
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
      // Told the server which work a pick-up showed: once is enough. When it joined this session to that work, the folder's copy is refreshed now.
      if (pickedUp) clearPickup(this.deps.paths, folder);
      // A pick-up the server did not use says why; that is kept for `watch status` and never fails the write.
      const note = pickedUpNote(result);
      if (note) this.pickupNotes.set(folder, { note: redact(note).slice(0, 300), at: new Date(now).toISOString() });
      else if (pickedUp) this.pickupNotes.delete(folder);
      // The copy is read again only when this write changed something for the folder, at once when it joined a session to a work or ended one.
      const changed = !earlierSent || earlierSent.work_id !== result.work_id || (earlierSent.tail ?? null) !== (memory.last_sent.tail ?? null) || withoutTime(earlierSent.state) !== withoutTime(memory.last_sent.state);
      const force = joinedWorkId(result) !== null || endedWrite;
      this.pickupSettle.set(folder, { at: now, repositoryKey: ctx.key.key, branch: ctx.branch });
      if (changed || force) this.pickupDue.set(folder, { repositoryKey: ctx.key.key, branch: ctx.branch, force: force || (this.pickupDue.get(folder)?.force ?? false) });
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
    memory.open_chars = t.openChars;

    let lastEnd = -1;
    t.pendingUploads = false;
    for (const part of parts.filter((candidate) => candidate.closed)) {
      // A past session can hold many parts: they go at a bounded rate, the rest on a later pass.
      if (!this.takeUploadSlot(now)) {
        t.pendingUploads = true;
        break;
      }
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
      memory.open_chars = t.openChars;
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

  /**
   * One turn while the sign-in is gone: true once it works again. Another sign-in in the file is tried at once and the refused
   * one now and then (an account that was paused comes back with the same one); in between nothing is asked of STACK.
   */
  private async signInIsBack(): Promise<boolean> {
    const now = this.now();
    if (this.lostAt !== null && now - this.lostAt >= SIGN_IN_WARN_AFTER_MS && now - this.lastWarnedAt >= SIGN_IN_WARN_EVERY_MS) {
      this.lastWarnedAt = now;
      this.deps.warnSignInLost?.();
    }
    const current = this.deps.signIn?.current() ?? null;
    if ((current === null || current === this.refusedSignIn) && now < this.signInRetryAt) return false;
    this.fatal = null;
    try {
      await this.deps.signIn?.check();
    } catch (error) {
      this.fail(error);
      // No answer (no network, STACK away) says nothing about the sign-in: it is still taken as gone, and asked again in a minute.
      if (this.fatal === null) {
        this.fatal = 'refresh_failed';
        this.refusedSignIn = this.deps.signIn?.current() ?? null;
        this.signInRetryAt = now + SIGN_IN_RETRY_401_MS;
      }
      return false;
    }
    return true;
  }

  /** The loop: a pass every two seconds until `stop` is aborted. A lost sign-in is waited out, and one failed pass never ends it. */
  async run(stop: AbortSignal, intervalMs = 2_000): Promise<void> {
    while (!stop.aborted) {
      if (this.fatal === null || (await this.signInIsBack())) {
        try {
          await this.tick();
        } catch (error) {
          this.fail(error);
        }
        if (this.fatal === null && this.lostAt !== null) {
          this.lostAt = null;
          this.deps.state.last_error = null;
          this.dirtyState = true;
          this.checkpoint(this.now(), this.now(), 0, true);
        }
      }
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

const withoutTime = (state: Record<string, unknown>): string => JSON.stringify({ ...state, at: undefined });

/** A work with nothing asked and nothing reported: one a session has only just made. */
export function isEmptyWork(result: ResumeResult): boolean {
  const state = result.work?.state;
  const count = (value: unknown): number => (Array.isArray(value) ? value.length : 0);
  return !state || (count(state['asked']) === 0 && count(state['reported']) === 0);
}

const yieldToLoop = (): Promise<void> => new Promise((resolveYield) => setImmediate(resolveYield));
