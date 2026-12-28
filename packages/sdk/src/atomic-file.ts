// The one way the SDK and the CLI write a file that holds a secret (the sign-in, an agent's private key).
//
// The contents go to a new file in the same folder, created readable by its owner only (0600), are flushed to disk, and the
// new file is then renamed over the old one. A reader therefore sees either the whole old file or the whole new one, never an
// empty or half-written file it would take for "not signed in", and a write that fails part way leaves the old file as it was.

export interface AtomicWriteOptions {
  /** The mode of the file on systems that have modes. Defaults to 0600. */
  mode?: number;
}

/** How long a rename waits, on Windows, for a program that has the old file open to close it. */
export const RENAME_WAIT_MS = 2_000;
const RENAME_RETRY_INTERVAL_MS = 20;

/** Writes `data` to `path` through a temporary file in the same folder and a rename, creating the folder when it is missing. */
export async function writeFileAtomic(path: string, data: string | Uint8Array, options: AtomicWriteOptions = {}): Promise<void> {
  const { open, mkdir, chmod, rename, unlink } = await import('node:fs/promises');
  const { dirname, basename, join } = await import('node:path');
  const { randomUUID } = await import('node:crypto');
  const mode = options.mode ?? 0o600;
  const dir = dirname(path);
  await mkdir(dir, { recursive: true });
  // Same folder, so the rename stays on one file system; an exclusive create, so it never opens a file someone placed there.
  const temporaryPath = join(dir, `.${basename(path)}.${randomUUID()}.tmp`);
  let renamed = false;
  try {
    const handle = await open(temporaryPath, 'wx', mode);
    try {
      await handle.writeFile(data, typeof data === 'string' ? { encoding: 'utf8' } : {});
      await handle.sync();
    } finally {
      await handle.close();
    }
    try {
      // The create mode is filtered by the umask; the chmod makes it exact. Windows has no modes: the default ACL of the
      // user's profile folder already limits the file to its owner.
      await chmod(temporaryPath, mode);
    } catch {
      /* Windows / a file system with no modes */
    }
    await renameOver(rename, temporaryPath, path);
    renamed = true;
  } finally {
    if (!renamed) await unlink(temporaryPath).catch(() => undefined);
  }
  await syncDirectory(dir);
}

/**
 * The rename over the old file. Windows refuses it (EPERM, EACCES or EBUSY) for as long as any program has the old file open, even one
 * that only reads it, as another STACK command does without taking the lock: that passes in a moment, so it is tried again for a short
 * while. Every other system replaces a file that is open, and there such an answer is final.
 */
async function renameOver(rename: (from: string, to: string) => Promise<void>, from: string, to: string): Promise<void> {
  const deadline = Date.now() + RENAME_WAIT_MS;
  for (;;) {
    try {
      return await rename(from, to);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code ?? '';
      if (process.platform !== 'win32' || !['EPERM', 'EACCES', 'EBUSY'].includes(code) || Date.now() >= deadline) throw err;
    }
    await new Promise((resolve) => setTimeout(resolve, RENAME_RETRY_INTERVAL_MS));
  }
}

/** Flushes the folder entry so the rename itself survives a crash. Best effort: Windows cannot open a folder this way. */
async function syncDirectory(dir: string): Promise<void> {
  if (process.platform === 'win32') return;
  const { open } = await import('node:fs/promises');
  try {
    const handle = await open(dir, 'r');
    try {
      await handle.sync();
    } finally {
      await handle.close();
    }
  } catch {
    /* a file system that cannot sync a folder */
  }
}
