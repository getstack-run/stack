import { createHash } from 'node:crypto';
import { existsSync, readFileSync, rmSync } from 'node:fs';
import { join, posix, win32 } from 'node:path';
import { readJson, writeJson, writeText, type WorkPaths } from './local.js';
import { PICKUP_JOIN_WINDOW_MS } from './pickup-wire.js';

/**
 * The local copy of the pick-up. The watcher keeps, for every folder it follows, what `resume` prints for it, so a client that
 * cannot reach the API (a sandbox with no network, a sign-in it may not read) still finds it on disk. The copy is written when
 * that folder's state changes, from a read that is free and calls no model.
 */

export interface PickupEntry {
  /** The file name inside the pick-up folder. */
  file: string;
  written_at: string;
  repository_key: string;
  branch: string | null;
  /** The work the copy shows, so a reader of the copy can say which work it picked up. */
  work_id?: string | null;
  /** Whether that work is open, and whether it holds nothing yet (nothing asked, nothing reported). */
  work_open?: boolean;
  empty?: boolean;
  /** A newer work was found empty and the earlier copy was kept: which, and when. */
  newer_empty_work?: { work_id: string; at: string };
}

export interface PickupIndex {
  version: 1;
  folders: Record<string, PickupEntry>;
}

export const pickupDir = (paths: WorkPaths): string => join(paths.workDir, 'pickup');
export const pickupIndexFile = (paths: WorkPaths): string => join(pickupDir(paths), 'index.json');

const flavourOf = (platform: NodeJS.Platform) => (platform === 'win32' ? win32 : posix);
const fold = (path: string, platform: NodeJS.Platform): string => {
  const text = flavourOf(platform).resolve(path).replaceAll('\\', '/').replace(/\/+$/, '');
  return platform === 'win32' || platform === 'darwin' ? text.toLowerCase() : text;
};

/** A name that is the same for the same folder every time: the first 16 hex digits of the folder path's hash. */
export const pickupFileName = (folder: string, platform: NodeJS.Platform = process.platform): string =>
  `${createHash('sha256').update(fold(folder, platform), 'utf8').digest('hex').slice(0, 16)}.md`;

export function readPickupIndex(paths: WorkPaths): PickupIndex {
  const index = readJson<Partial<PickupIndex>>(pickupIndexFile(paths));
  return { version: 1, folders: index && typeof index.folders === 'object' && index.folders !== null ? (index.folders as Record<string, PickupEntry>) : {} };
}

/** Writes the copy for one folder, then the index that names it, each through a temporary file and a rename. */
export interface PickupMeta {
  repository_key: string;
  branch: string | null;
  work_id?: string | null;
  work_open?: boolean;
  empty?: boolean;
}

export function writePickup(paths: WorkPaths, folder: string, text: string, meta: PickupMeta, now: Date = new Date(), platform: NodeJS.Platform = process.platform): void {
  const key = flavourOf(platform).resolve(folder);
  const file = pickupFileName(key, platform);
  writeText(join(pickupDir(paths), file), text);
  const index = readPickupIndex(paths);
  // One entry for each folder, whichever way its case or slashes were written.
  for (const existing of Object.keys(index.folders)) if (fold(existing, platform) === fold(key, platform)) delete index.folders[existing];
  index.folders[key] = {
    file,
    written_at: now.toISOString(),
    repository_key: meta.repository_key,
    branch: meta.branch,
    ...(meta.work_id !== undefined ? { work_id: meta.work_id } : {}),
    ...(meta.work_open !== undefined ? { work_open: meta.work_open } : {}),
    ...(meta.empty !== undefined ? { empty: meta.empty } : {}),
  };
  writeJson(pickupIndexFile(paths), index);
}

/** The index entry of a folder (exactly that folder, not one above it), with the key it is stored under. */
export function entryFor(paths: WorkPaths, folder: string, platform: NodeJS.Platform = process.platform): { key: string; entry: PickupEntry } | null {
  const index = readPickupIndex(paths);
  for (const [key, entry] of Object.entries(index.folders)) if (fold(key, platform) === fold(folder, platform)) return { key, entry };
  return null;
}

/** Notes on the index entry of a folder that the earlier copy was kept because the newer work was empty. */
export function noteEmptyNewerWork(paths: WorkPaths, folder: string, work_id: string, now: Date, platform: NodeJS.Platform = process.platform): void {
  const found = entryFor(paths, folder, platform);
  if (!found) return;
  const index = readPickupIndex(paths);
  index.folders[found.key] = { ...found.entry, newer_empty_work: { work_id, at: now.toISOString() } };
  writeJson(pickupIndexFile(paths), index);
}

// ── Picked up from the local copy ─────────────────────────────────────

/**
 * When `resume` printed from the local copy it could not tell the server which work it showed. It records that here, per folder, and
 * the watcher sends it with the next state write of the session that started there (`picked_up`). Readable by its owner only.
 */
export interface PickupRecord {
  work_id: string;
  at: string;
  folder: string;
}

export const pickupsFile = (paths: WorkPaths): string => join(paths.workDir, 'pickups.json');

export function readPickups(paths: WorkPaths): Record<string, PickupRecord> {
  const stored = readJson<{ entries?: Record<string, PickupRecord> }>(pickupsFile(paths));
  return stored && typeof stored.entries === 'object' && stored.entries !== null ? stored.entries : {};
}

export function recordPickup(paths: WorkPaths, folder: string, workId: string, now: Date = new Date(), platform: NodeJS.Platform = process.platform): void {
  const entries = readPickups(paths);
  for (const key of Object.keys(entries)) if (fold(key, platform) === fold(folder, platform)) delete entries[key];
  entries[folder] = { work_id: workId, at: now.toISOString(), folder };
  writeJson(pickupsFile(paths), { version: 1, entries: dropOld(entries, now.getTime()) });
}

function dropOld(entries: Record<string, PickupRecord>, nowMs: number): Record<string, PickupRecord> {
  return Object.fromEntries(Object.entries(entries).filter(([, entry]) => nowMs - Date.parse(entry.at) <= PICKUP_JOIN_WINDOW_MS));
}

/** The record for a folder if it is still fresh, dropping every record older than the window. */
export function freshPickupFor(paths: WorkPaths, folder: string, nowMs: number, platform: NodeJS.Platform = process.platform): PickupRecord | null {
  const all = readPickups(paths);
  const fresh = dropOld(all, nowMs);
  if (Object.keys(fresh).length !== Object.keys(all).length) writeJson(pickupsFile(paths), { version: 1, entries: fresh });
  for (const [key, entry] of Object.entries(fresh)) if (fold(key, platform) === fold(folder, platform)) return entry;
  return null;
}

export function clearPickup(paths: WorkPaths, folder: string, platform: NodeJS.Platform = process.platform): void {
  const entries = readPickups(paths);
  for (const key of Object.keys(entries)) if (fold(key, platform) === fold(folder, platform)) delete entries[key];
  writeJson(pickupsFile(paths), { version: 1, entries });
}

export interface FoundPickup {
  folder: string;
  entry: PickupEntry;
  text: string;
}

/** The copy for this folder, or for the nearest folder above it that has one (a session may run in a subfolder of what is followed). */
export function findPickup(paths: WorkPaths, cwd: string, platform: NodeJS.Platform = process.platform): FoundPickup | null {
  const index = readPickupIndex(paths);
  const keys = new Map(Object.keys(index.folders).map((folder) => [fold(folder, platform), folder]));
  const flavour = flavourOf(platform);
  let at = flavour.resolve(cwd);
  for (;;) {
    const folder = keys.get(fold(at, platform));
    if (folder) {
      const entry = index.folders[folder] as PickupEntry;
      const file = join(pickupDir(paths), entry.file);
      if (existsSync(file)) return { folder, entry, text: readFileSync(file, 'utf8') };
    }
    const parent = flavour.dirname(at);
    if (parent === at) return null;
    at = parent;
  }
}

export function removePickups(paths: WorkPaths): void {
  rmSync(pickupDir(paths), { recursive: true, force: true });
  rmSync(pickupsFile(paths), { force: true });
}

/** How long ago, in words a person reads. */
export function ageOf(writtenAt: string, now: number = Date.now()): string {
  const seconds = Math.max(0, Math.round((now - Date.parse(writtenAt)) / 1000));
  if (Number.isNaN(seconds)) return 'an unknown time ago';
  if (seconds < 90) return 'a moment ago';
  const minutes = Math.round(seconds / 60);
  if (minutes < 90) return `${minutes} minutes ago`;
  const hours = Math.round(minutes / 60);
  if (hours < 48) return `${hours} hours ago`;
  return `${Math.round(hours / 24)} days ago`;
}

/** The to-do section of a copy: from its heading to the blank line after it. A copy written before the rename heads it "Owed". */
export function todoSectionOf(text: string): string | null {
  const found = text.indexOf('To-do (open');
  const start = found !== -1 ? found : text.indexOf('Owed (open');
  if (start === -1) return null;
  const end = text.indexOf('\n\n', start);
  return text.slice(start, end === -1 ? undefined : end).trimEnd();
}

