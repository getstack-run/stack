import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import { randomBytes } from 'node:crypto';

/**
 * What the work commands keep on this machine, under the CLI's own state folder beside the credentials
 * (`~/.stack/work/`). Every file is created readable by its owner only. The home folder is a parameter so a test or a
 * trial run never touches the real one.
 */

export interface WorkPaths {
  home: string;
  /** `<home>/.stack`, where `credentials.json` and its lock live. */
  stackDir: string;
  /** `<home>/.stack/work`. */
  workDir: string;
}

export function workPaths(home: string = homedir()): WorkPaths {
  const stackDir = join(home, '.stack');
  return { home, stackDir, workDir: join(stackDir, 'work') };
}

export const configFile = (paths: WorkPaths): string => join(paths.workDir, 'config.json');
export const watcherStateFile = (paths: WorkPaths): string => join(paths.workDir, 'watcher-state.json');
export const sessionIdsFile = (paths: WorkPaths): string => join(paths.workDir, 'session-ids.json');
export const pidFile = (paths: WorkPaths): string => join(paths.workDir, 'watch.pid');
export const approvalsFile = (paths: WorkPaths): string => join(paths.workDir, 'approved-checks.json');
export const importsFile = (paths: WorkPaths): string => join(paths.workDir, 'imports.json');
export const logFile = (paths: WorkPaths): string => join(paths.workDir, 'watch.log');

export function readJson<T>(path: string): T | null {
  try {
    return JSON.parse(readFileSync(path, 'utf8')) as T;
  } catch {
    return null;
  }
}

/** Writes through a temporary file in the same folder and renames it, created `0600`, so a reader never sees half a file. */
export function writeJson(path: string, value: unknown): void {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  const temp = `${path}.${randomBytes(4).toString('hex')}.tmp`;
  writeFileSync(temp, JSON.stringify(value, null, 2), { encoding: 'utf8', mode: 0o600 });
  try {
    chmodSync(temp, 0o600);
  } catch {
    /* a file system with no modes */
  }
  renameSync(temp, path);
}

export function removeFile(path: string): void {
  try {
    rmSync(path, { force: true });
  } catch {
    /* already gone */
  }
}

export interface InstalledEntry {
  /** What was written: a start-up file, a unit file, or an instruction file. */
  kind: 'startup' | 'instructions';
  path: string;
  /** For an instruction file: the exact text that was added, so `off` takes out exactly that, and whether the file was new. */
  added?: string;
  created?: boolean;
}

export interface WatchConfig {
  version: 1;
  folders: string[];
  machine_label: string;
  installed: InstalledEntry[];
  /** The platform the start-up entry was written for. */
  platform: string | null;
}

export function readConfig(paths: WorkPaths): WatchConfig | null {
  const config = readJson<Partial<WatchConfig>>(configFile(paths));
  if (!config || !Array.isArray(config.folders)) return null;
  return {
    version: 1,
    folders: config.folders.filter((folder): folder is string => typeof folder === 'string'),
    machine_label: typeof config.machine_label === 'string' && config.machine_label ? config.machine_label : defaultMachineLabel(),
    installed: Array.isArray(config.installed) ? config.installed : [],
    platform: typeof config.platform === 'string' ? config.platform : null,
  };
}

export function writeConfig(paths: WorkPaths, config: WatchConfig): void {
  writeJson(configFile(paths), config);
}

/** A short random label for this machine; never its host name. */
export function defaultMachineLabel(): string {
  return `machine-${randomBytes(3).toString('hex')}`;
}

// ── What the watcher remembers ────────────────────────────────────────

export interface UploadedPart {
  number: number;
  name: string;
  /** Index in the session's events one past the part's last event. */
  event_end: number;
  started_at: string;
  file_id: string;
  brain_added: boolean;
  linked: boolean;
  at: string;
}

export interface SentState {
  at: string;
  work_id: string;
  session_id: string;
  repository_key: string;
  branch: string | null;
  state: Record<string, unknown>;
  tail: string | null;
}

export interface SessionMemory {
  client: string;
  client_session_id: string;
  state_writes: number;
  last_state_at: string | null;
  last_upload_at: string | null;
  uploaded: UploadedPart[];
  last_sent: SentState | null;
  /** When the final write with `ended: true` was sent, and the record's size and time then; a restart does not send it again while the record is as it was. */
  ended_sent_at?: string | null;
  ended_record?: { size: number; mtime: number } | null;
}

export interface WatcherState {
  version: 1;
  sessions: Record<string, SessionMemory>;
  last_error: { code: string; at: string } | null;
  last_run_at: string | null;
}

export const emptyWatcherState = (): WatcherState => ({ version: 1, sessions: {}, last_error: null, last_run_at: null });

export function readWatcherState(paths: WorkPaths): WatcherState {
  const state = readJson<Partial<WatcherState>>(watcherStateFile(paths));
  if (!state || typeof state.sessions !== 'object' || state.sessions === null) return emptyWatcherState();
  return { version: 1, sessions: state.sessions as Record<string, SessionMemory>, last_error: state.last_error ?? null, last_run_at: state.last_run_at ?? null };
}

export function writeWatcherState(paths: WorkPaths, state: WatcherState): void {
  writeJson(watcherStateFile(paths), state);
}

/** The server's session ids (`wsn_`) by `<client>:<client session id>`, shared by the watcher and the commands that need one. */
export function readSessionIds(paths: WorkPaths): Record<string, string> {
  return readJson<Record<string, string>>(sessionIdsFile(paths)) ?? {};
}

export function rememberSessionId(paths: WorkPaths, key: string, id: string): void {
  const all = readSessionIds(paths);
  if (all[key] === id) return;
  all[key] = id;
  writeJson(sessionIdsFile(paths), all);
}

// ── Approved checks ───────────────────────────────────────────────────

export function approvedCheckHashes(paths: WorkPaths): Set<string> {
  const stored = readJson<{ hashes?: Record<string, string> }>(approvalsFile(paths));
  return new Set(Object.keys(stored?.hashes ?? {}));
}

export function approveCheckHash(paths: WorkPaths, hash: string, now: Date = new Date()): void {
  const stored = readJson<{ hashes?: Record<string, string> }>(approvalsFile(paths)) ?? {};
  writeJson(approvalsFile(paths), { hashes: { ...(stored.hashes ?? {}), [hash]: now.toISOString() } });
}

export const fileExists = (path: string): boolean => existsSync(path);
