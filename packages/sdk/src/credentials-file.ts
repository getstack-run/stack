import { StackError } from './errors.js';
import { writeFileAtomic } from './atomic-file.js';
// Shared read/write helpers for ~/.stack/credentials.json.
//
// Same file the CLI's `auth login` writes; same file the SDK's
// browser-bootstrap writes. Read by client.ts on every static-bearer
// resolve. Centralized here so the on-disk shape stays consistent
// across all three writers.

// The CLI imports this subpath; it writes its other secret files (an agent's private key) the same way.
export { writeFileAtomic, type AtomicWriteOptions } from './atomic-file.js';

export interface StoredCredentials {
  client_id: string;
  refresh_token: string;
  issued_at: number;
  refresh_expires_at: number;
  operator_email?: string;
  scope: string;
  /** The one-time key of a renewal that was started and whose answer is not stored yet (`beginRenewal`). */
  renewal_key?: string;
}

// One import, shared by every caller: calls that arrive together all get the same module, as the lock's contenders do.
let osModule: Promise<typeof import('node:os')> | undefined;

/** The sign-in file, in `dir` when one is given (a test, or a program that keeps its own state folder), else `~/.stack`. */
export async function credentialsFilePath(dir?: string): Promise<string> {
  const { join } = await import('node:path');
  if (dir !== undefined) return join(dir, 'credentials.json');
  osModule ??= import('node:os');
  const { homedir } = await osModule;
  return join(homedir(), '.stack', 'credentials.json');
}

export async function readCredentialsFile(dir?: string): Promise<StoredCredentials | null> {
  try {
    const { readFile } = await import('node:fs/promises');
    const path = await credentialsFilePath(dir);
    const raw = await readFile(path, 'utf8');
    const parsed: unknown = JSON.parse(raw);
    // A file that cannot sign anyone in is no sign-in at all (spec/credentials-files).
    if (parsed === null || typeof parsed !== 'object') return null;
    const { client_id: clientId, refresh_token: refreshToken } = parsed as Record<string, unknown>;
    if (typeof clientId !== 'string' || clientId === '' || typeof refreshToken !== 'string' || refreshToken === '') return null;
    return parsed as StoredCredentials;
  } catch {
    return null;
  }
}

export async function writeCredentialsFile(creds: StoredCredentials, dir?: string): Promise<void> {
  // Readable by the owner only (the refresh token is a bearer secret), and written whole through a rename: a reader that met a
  // half-written file would take it for no sign-in at all, and a failed write must leave the old sign-in in place.
  await writeFileAtomic(await credentialsFilePath(dir), JSON.stringify(creds, null, 2), { mode: 0o600 });
}

const RENEWAL_KEY_PATTERN = /^[A-Za-z0-9_-]{43}$/;

/**
 * The first half of a renewal: the key to send as `renewal_key` with `credentials.refresh_token`, on disk before anything
 * is sent (spec/credentials-files, section 4). The server spends the refresh token when it answers, so a process stopped
 * between that answer and the write below leaves a spent token in the file; the key in the same file is what lets the next
 * renewal finish it instead of looking like a thief with an old copy. A key already there belongs to a renewal that never
 * finished, and is sent again. Call it holding the lock, with the credentials read under it. A file that cannot be written
 * stops the renewal here, while the refresh token in it still works.
 */
export async function beginRenewal(credentials: { refresh_token: string }, dir?: string): Promise<string> {
  // Read once more, right before the write: a sign-in or a sign-out does not take the lock, and what it wrote is newer.
  const current = await readCredentialsFile(dir);
  if (!current) throw new CredentialsLockError('unavailable', 'the sign-in file is gone or cannot be read');
  if (current.refresh_token !== credentials.refresh_token) throw new CredentialsLockError('busy');
  const pending = current.renewal_key;
  if (pending !== undefined && RENEWAL_KEY_PATTERN.test(pending)) return pending;
  const { randomBytes } = await import('node:crypto');
  const key = randomBytes(32).toString('base64url');
  try {
    await writeFileAtomic(await credentialsFilePath(dir), JSON.stringify({ ...current, renewal_key: key }, null, 2), { mode: 0o600 });
  } catch (err) {
    throw new CredentialsLockError('unavailable', (err as NodeJS.ErrnoException).code ?? 'error');
  }
  return key;
}

/**
 * The second half: the new refresh token in and the key out, in one write. Nothing is written when the file no longer holds
 * the refresh token that was sent: the sign-in was ended, replaced or renewed by another process in the meantime (this one
 * slept past the lock's 30 seconds), and that file is the newer one. Answers whether it wrote.
 */
export async function finishRenewal(sentRefreshToken: string, refreshToken: string, options: { dir?: string; now?: number } = {}): Promise<boolean> {
  const current = await readCredentialsFile(options.dir);
  if (!current || current.refresh_token !== sentRefreshToken) return false;
  const { renewal_key: _finished, ...rest } = current;
  const seconds = Math.floor((options.now ?? Date.now()) / 1000);
  await writeCredentialsFile({ ...rest, refresh_token: refreshToken, issued_at: seconds, refresh_expires_at: seconds + 90 * 24 * 60 * 60 }, options.dir);
  return true;
}

export const LOCK_ACQUIRE_TIMEOUT_MS = 5_000;
export const LOCK_RETRY_INTERVAL_MS = 50;
export const LOCK_STALE_MS = 30_000;
/** The short wait for the lock a second time, once the file shows another process has renewed the sign-in. */
export const LOCK_RETAKE_TIMEOUT_MS = 2_000;
export const LOCK_FILE_NAME = 'credentials.lock';
/** How many creates in a row may fail with no lock file in sight before the folder is taken to be unwritable. */
export const LOCK_UNWRITABLE_TRIES = 4;

/**
 * The sign-in could not be renewed because the lock that keeps two processes from spending the same refresh token could
 * not be taken. Nothing was renewed and the credentials file was not touched. `SIGN_IN_RENEWAL_BUSY`: another command
 * holds the lock; run the command again. `SIGN_IN_LOCK_UNAVAILABLE`: the lock file could not be created at all.
 */
export class CredentialsLockError extends StackError {
  constructor(readonly reason: 'busy' | 'unavailable', detail?: string) {
    super(
      reason === 'busy'
        ? 'Another STACK command is renewing the sign-in. Run the command again.'
        : `STACK could not take the lock it needs to renew the sign-in (${detail ?? 'unknown error'}). Check that you can write to the .stack folder in your home folder, then run the command again.`,
      reason === 'busy' ? 'SIGN_IN_RENEWAL_BUSY' : 'SIGN_IN_LOCK_UNAVAILABLE',
      0,
    );
    this.name = 'CredentialsLockError';
  }
}

export interface CredentialsLockOptions {
  /** The folder of the sign-in file and its lock; `~/.stack` when left out. */
  dir?: string;
  /** How long to wait for the lock (default 5 s). */
  timeoutMs?: number;
  /** How long to wait the second time (default 2 s). */
  retakeMs?: number;
  /**
   * The refresh token this process read before it came here. When the lock is not free in time, the file is read once more:
   * a different refresh token means another process has renewed, so the lock is tried again for a short wait. Without it, a
   * lock that is not free in time is a refusal.
   */
  refreshTokenSeen?: string;
}

type Taken = 'held' | 'busy';

async function takeLock(lockPath: string, timeoutMs: number): Promise<Taken> {
  const { writeFile, stat, unlink } = await import('node:fs/promises');
  const deadline = Date.now() + timeoutMs;
  /** Tries in a row that failed to create the lock while no lock file was there to wait for. */
  let withoutHolder = 0;
  while (Date.now() < deadline) {
    try {
      // An exclusive create, readable by its owner only, holding the process id.
      await writeFile(lockPath, String(process.pid), { flag: 'wx', mode: 0o600 });
      return 'held';
    } catch (err) {
      // EEXIST: another holder has it. On Windows a create that meets a lock being made or deleted at that moment fails with
      // EPERM or EBUSY instead; that is the same contention, so it waits as well.
      const code = (err as NodeJS.ErrnoException).code;
      if (code !== 'EEXIST' && code !== 'EPERM' && code !== 'EBUSY') throw new CredentialsLockError('unavailable', code ?? 'error');
      try {
        if (Date.now() - (await stat(lockPath)).mtimeMs > LOCK_STALE_MS) {
          await unlink(lockPath).catch(() => undefined);
          continue;
        }
        withoutHolder = 0;
      } catch {
        // There is no lock file to wait for. For EEXIST it went away between the failed create and the look: take it. For EPERM and EBUSY
        // it is either a create that met a lock being made or removed (it passes in a moment) or a folder that cannot be written at all (it
        // never does): after a few tries a day-long wait for a lock nobody holds is not the answer, so it says so.
        if (code === 'EEXIST') continue;
        withoutHolder += 1;
        if (withoutHolder >= LOCK_UNWRITABLE_TRIES) throw new CredentialsLockError('unavailable', code ?? 'error');
      }
      await new Promise((resolve) => setTimeout(resolve, LOCK_RETRY_INTERVAL_MS));
    }
  }
  return 'busy';
}

/**
 * Run `work` holding `~/.stack/credentials.lock` (spec/credentials-files, section 5), so that two processes do not post the
 * same refresh token and have the server end the whole family. The lock is an exclusive create (mode 0600); a lock older than
 * 30 seconds is a dead holder's. A renewal is never made without the lock: when it cannot be taken this throws
 * `CredentialsLockError` (see `refreshTokenSeen` for the one second chance) and the credentials file is left as it is. `work`
 * must read the credentials file again itself: the holder before it may have rotated the token.
 */
export async function withCredentialsLock<T>(work: () => Promise<T>, options: CredentialsLockOptions = {}): Promise<T> {
  const { mkdir, unlink } = await import('node:fs/promises');
  const { dirname, join } = await import('node:path');
  const path = await credentialsFilePath(options.dir);
  const lockPath = join(dirname(path), LOCK_FILE_NAME);
  await mkdir(dirname(path), { recursive: true });
  let taken = await takeLock(lockPath, options.timeoutMs ?? LOCK_ACQUIRE_TIMEOUT_MS);
  if (taken === 'busy' && options.refreshTokenSeen !== undefined) {
    const now = await readCredentialsFile(options.dir);
    if (now && now.refresh_token !== options.refreshTokenSeen) taken = await takeLock(lockPath, options.retakeMs ?? LOCK_RETAKE_TIMEOUT_MS);
  }
  if (taken !== 'held') throw new CredentialsLockError('busy');
  try {
    return await work();
  } finally {
    await unlink(lockPath).catch(() => undefined);
  }
}
