import { createHash } from 'node:crypto';
import { existsSync, readFileSync, rmSync } from 'node:fs';
import { join, posix, win32 } from 'node:path';
import { readJson, writeJson, writeText, type WorkPaths } from './local.js';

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
export function writePickup(paths: WorkPaths, folder: string, text: string, meta: { repository_key: string; branch: string | null }, now: Date = new Date(), platform: NodeJS.Platform = process.platform): void {
  const key = flavourOf(platform).resolve(folder);
  const file = pickupFileName(key, platform);
  writeText(join(pickupDir(paths), file), text);
  const index = readPickupIndex(paths);
  // One entry for each folder, whichever way its case or slashes were written.
  for (const existing of Object.keys(index.folders)) if (fold(existing, platform) === fold(key, platform)) delete index.folders[existing];
  index.folders[key] = { file, written_at: now.toISOString(), repository_key: meta.repository_key, branch: meta.branch };
  writeJson(pickupIndexFile(paths), index);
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

