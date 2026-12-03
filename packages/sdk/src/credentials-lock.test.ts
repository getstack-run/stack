import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { CredentialsLockError, LOCK_UNWRITABLE_TRIES, withCredentialsLock } from './credentials-file.js';

// A folder that cannot be written is simulated by making the create of the lock fail with a chosen code; the lock file itself is made
// (or not) by the test, so "a lock someone holds" and "no lock at all" are told apart as they are on disk.
const create = vi.hoisted(() => ({ code: '', attempts: 0 }));
vi.mock('node:fs/promises', async (importOriginal) => {
  const real = await importOriginal<typeof import('node:fs/promises')>();
  return {
    ...real,
    writeFile: (async (path: unknown, ...rest: unknown[]) => {
      if (create.code && String(path).endsWith('credentials.lock')) {
        create.attempts += 1;
        throw Object.assign(new Error('simulated'), { code: create.code });
      }
      return (real.writeFile as (...args: unknown[]) => Promise<void>)(path, ...rest);
    }) as typeof real.writeFile,
  };
});

let dir: string;
beforeEach(async () => {
  create.code = '';
  create.attempts = 0;
  dir = await mkdtemp(join(tmpdir(), 'stack-lock-sdk-'));
});
afterEach(() => rm(dir, { recursive: true, force: true }));

const lock = (work: () => Promise<void>, timeoutMs = 5_000) => withCredentialsLock(work, { dir, timeoutMs });

describe('a lock that cannot be created', () => {
  it('fails at once, saying so, when the folder cannot be written (EACCES, EROFS), without waiting out the limit', async () => {
    for (const code of ['EACCES', 'EROFS']) {
      create.code = code;
      create.attempts = 0;
      const started = Date.now();
      let ran = false;
      await expect(lock(async () => { ran = true; })).rejects.toMatchObject({ code: 'SIGN_IN_LOCK_UNAVAILABLE', reason: 'unavailable' });
      expect(Date.now() - started).toBeLessThan(1_000);
      expect(create.attempts).toBe(1);
      expect(ran).toBe(false);
    }
  });

  it('fails within a moment on EPERM or EBUSY when there is no lock file to wait for, after a few tries that pause between them', async () => {
    for (const code of ['EPERM', 'EBUSY']) {
      create.code = code;
      create.attempts = 0;
      const started = Date.now();
      const failure = lock(async () => undefined);
      await expect(failure).rejects.toBeInstanceOf(CredentialsLockError);
      await expect(failure).rejects.toMatchObject({ code: 'SIGN_IN_LOCK_UNAVAILABLE' });
      await expect(failure).rejects.toThrow(/could not take the lock it needs to renew the sign-in \((EPERM|EBUSY)\)/);
      expect(Date.now() - started).toBeLessThan(2_000);
      // It tried LOCK_UNWRITABLE_TRIES times, with a pause between them: not thousands of times in a loop.
      expect(create.attempts).toBe(LOCK_UNWRITABLE_TRIES);
    }
  });

  it('waits for a lock that is there, pausing between tries, and then says another command holds it', async () => {
    await writeFile(join(dir, 'credentials.lock'), '4242');
    create.code = 'EPERM';
    const started = Date.now();
    await expect(lock(async () => undefined, 400)).rejects.toMatchObject({ code: 'SIGN_IN_RENEWAL_BUSY' });
    expect(Date.now() - started).toBeGreaterThanOrEqual(350);
    // About one try every 50 ms, not a spin.
    expect(create.attempts).toBeLessThanOrEqual(12);
    expect(create.attempts).toBeGreaterThanOrEqual(4);
  });
});
