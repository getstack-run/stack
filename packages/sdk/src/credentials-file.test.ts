import { mkdtemp, readFile, rm, stat, utimes, writeFile, mkdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { beginRenewal, CredentialsLockError, credentialsFilePath, finishRenewal, readCredentialsFile, withCredentialsLock, writeCredentialsFile, type StoredCredentials } from './credentials-file.js';

// The home folder is redirected by mocking homedir, not by setting HOME: Bun reads the home folder once at start, so a
// HOME set here would leave the test writing the real ~/.stack/credentials.json of whoever runs it.
const holder = vi.hoisted(() => ({ home: '' }));
vi.mock('node:os', async original => ({ ...await original<object>(), homedir: () => holder.home }));

// ~/.stack/credentials.json as spec/credentials-files describes it: what this client reads, what it writes, with which mode.

const CREDENTIALS: StoredCredentials = {
  client_id: 'oclient_example',
  refresh_token: 'refresh-one',
  issued_at: 1_790_000_000,
  refresh_expires_at: 1_792_592_000,
  operator_email: 'owner@example.test',
  scope: 'agents:read',
};

describe('the operator sign-in file', () => {
  let home = '';
  beforeEach(async () => {
    home = await mkdtemp(join(tmpdir(), 'stack-home-'));
    holder.home = home;
  });
  afterEach(async () => {
    holder.home = '';
    await rm(home, { recursive: true, force: true });
  });

  it('lives at .stack/credentials.json under the home directory', async () => {
    expect(await credentialsFilePath()).toBe(join(home, '.stack', 'credentials.json'));
  });

  it('writes what it reads, whole', async () => {
    await writeCredentialsFile(CREDENTIALS);
    expect(JSON.parse(await readFile(join(home, '.stack', 'credentials.json'), 'utf8'))).toEqual(CREDENTIALS);
    expect(await readCredentialsFile()).toEqual(CREDENTIALS);
  });

  it.runIf(process.platform !== 'win32')('creates the file readable by its owner only, and keeps it so when it rewrites one that was open to others', async () => {
    await writeCredentialsFile(CREDENTIALS);
    expect((await stat(join(home, '.stack', 'credentials.json'))).mode & 0o777).toBe(0o600);
    const path = join(home, '.stack', 'credentials.json');
    await rm(path);
    await mkdir(join(home, '.stack'), { recursive: true });
    await writeFile(path, '{}', { mode: 0o644 });
    await writeCredentialsFile(CREDENTIALS);
    expect((await stat(path)).mode & 0o777).toBe(0o600);
  });

  it('treats a file that cannot sign anyone in as no sign-in', async () => {
    const path = join(home, '.stack', 'credentials.json');
    await mkdir(join(home, '.stack'), { recursive: true });
    expect(await readCredentialsFile()).toBeNull(); // no file
    for (const body of ['', 'not json', '[]', 'null', '"text"', '{}', '{"client_id":"x"}', '{"refresh_token":"x"}', '{"client_id":"","refresh_token":"x"}', '{"client_id":"x","refresh_token":5}']) {
      await writeFile(path, body);
      expect(await readCredentialsFile(), body).toBeNull();
    }
  });

  describe('the lock', () => {
    const lockPath = () => join(home, '.stack', 'credentials.lock');

    it('is held while the renewal runs, holds the process id, and is gone after, whatever happened', async () => {
      await withCredentialsLock(async () => {
        expect(await readFile(lockPath(), 'utf8')).toBe(String(process.pid));
      });
      await expect(readFile(lockPath(), 'utf8')).rejects.toThrow();
      await expect(withCredentialsLock(async () => { throw new Error('the exchange failed'); })).rejects.toThrow('the exchange failed');
      await expect(readFile(lockPath(), 'utf8')).rejects.toThrow();
    });

    it('takes the lock of a holder that died, and waits for one that is alive', async () => {
      await mkdir(join(home, '.stack'), { recursive: true });
      await writeFile(lockPath(), '12345');
      const old = new Date(Date.now() - 60_000);
      await utimes(lockPath(), old, old);
      await withCredentialsLock(async () => {
        expect(await readFile(lockPath(), 'utf8')).toBe(String(process.pid));
      });

      await writeFile(lockPath(), '999');
      setTimeout(() => void rm(lockPath()), 300);
      const started = Date.now();
      await withCredentialsLock(async () => {
        expect(Date.now() - started).toBeGreaterThanOrEqual(250);
      });
    });

    it('is created for its owner only (mode 0600)', async (context) => {
      if (process.platform === 'win32') context.skip(); // Windows has no POSIX modes: the user profile's own permissions apply
      await withCredentialsLock(async () => {
        expect((await stat(lockPath())).mode & 0o777).toBe(0o600);
      });
    });

    it('runs no renewal when another process holds it past the wait, and leaves the sign-in file as it is', async () => {
      await writeCredentialsFile(CREDENTIALS);
      const before = await readFile(await credentialsFilePath());
      await writeFile(lockPath(), '999');
      let ran = false;
      const attempt = withCredentialsLock(async () => { ran = true; }, { timeoutMs: 300, refreshTokenSeen: CREDENTIALS.refresh_token });
      await expect(attempt).rejects.toBeInstanceOf(CredentialsLockError);
      await expect(attempt).rejects.toMatchObject({ code: 'SIGN_IN_RENEWAL_BUSY', status: 0, message: 'Another STACK command is renewing the sign-in. Run the command again.' });
      expect(ran).toBe(false);
      expect((await readFile(await credentialsFilePath())).equals(before)).toBe(true);
      // The lock was not ours, so it is still there.
      expect(await readFile(lockPath(), 'utf8')).toBe('999');
    });

    it('takes the lock a second time, briefly, when the file shows another process has renewed meanwhile', async () => {
      await writeCredentialsFile(CREDENTIALS);
      await writeFile(lockPath(), '999');
      let ran = false;
      const attempt = withCredentialsLock(async () => { ran = true; }, { timeoutMs: 1_000, retakeMs: 10_000, refreshTokenSeen: CREDENTIALS.refresh_token });
      // The holder renews during the first wait and lets go after it. The margins are wide because a busy machine can take
      // hundreds of milliseconds over one small write.
      const renewed = writeCredentialsFile({ ...CREDENTIALS, refresh_token: 'refresh-two' });
      setTimeout(() => void rm(lockPath()), 1_300);
      await Promise.all([attempt, renewed]);
      expect(ran).toBe(true);

      // With the file unchanged, there is no second chance.
      await writeFile(lockPath(), '999');
      await expect(withCredentialsLock(async () => undefined, { timeoutMs: 200, retakeMs: 2_000, refreshTokenSeen: 'refresh-two' })).rejects.toMatchObject({ code: 'SIGN_IN_RENEWAL_BUSY' });
    });

    it('runs no renewal when the lock cannot be created at all', async (context) => {
      if (process.platform === 'win32' || (process.getuid?.() ?? 1) === 0) context.skip(); // needs a folder that cannot be written, which Windows and root do not have
      await mkdir(join(home, '.stack'), { recursive: true });
      const { chmod } = await import('node:fs/promises');
      await chmod(join(home, '.stack'), 0o500);
      try {
        let ran = false;
        await expect(withCredentialsLock(async () => { ran = true; })).rejects.toMatchObject({ code: 'SIGN_IN_LOCK_UNAVAILABLE' });
        expect(ran).toBe(false);
      } finally {
        await chmod(join(home, '.stack'), 0o700);
      }
    });

    it('runs one renewal after another, never two at once', async () => {
      const order: string[] = [];
      const renew = (name: string) => withCredentialsLock(async () => {
        order.push(`${name} start`);
        await new Promise((resolve) => setTimeout(resolve, 100));
        order.push(`${name} end`);
      });
      await Promise.all([renew('a'), renew('b')]);
      expect(order.slice(0, 2).map((entry) => entry.split(' ')[0])).toHaveLength(2);
      expect(order[0]!.split(' ')[0]).toBe(order[1]!.split(' ')[0]);
      expect(order[2]!.split(' ')[0]).toBe(order[3]!.split(' ')[0]);
    });
  });

  it('never lets two holders in at once, when many take and release it in turn', async () => {
    // On Windows a create that meets a lock being made or removed fails with EPERM, not EEXIST; that must wait, not go on unlocked.
    let active = 0;
    let most = 0;
    const holder = async () => {
      for (let i = 0; i < 40; i += 1) {
        await withCredentialsLock(async () => {
          active += 1;
          most = Math.max(most, active);
          await new Promise((resolve) => setTimeout(resolve, 1));
          active -= 1;
        });
      }
    };
    await Promise.all([holder(), holder(), holder(), holder()]);
    expect(most).toBe(1);
  });

  describe('a renewal', () => {
    const stored = async () => JSON.parse(await readFile(join(home, '.stack', 'credentials.json'), 'utf8')) as Record<string, unknown>;

    it('puts a one-time key on disk before anything is sent, and takes it out with the write of the next token', async () => {
      await writeCredentialsFile({ ...CREDENTIALS, note: 'kept' } as StoredCredentials);
      const key = await beginRenewal((await readCredentialsFile())!);
      expect(key).toMatch(/^[A-Za-z0-9_-]{43}$/);
      expect(await stored()).toEqual({ ...CREDENTIALS, note: 'kept', renewal_key: key });
      expect(await finishRenewal('refresh-one', 'refresh-two', { now: 1_800_000_000_000 })).toBe(true);
      expect(await stored()).toEqual({ ...CREDENTIALS, note: 'kept', refresh_token: 'refresh-two', issued_at: 1_800_000_000, refresh_expires_at: 1_800_000_000 + 90 * 86_400 });
    });

    it('sends the key of a renewal that never finished again, and makes a new one for each renewal', async () => {
      await writeCredentialsFile(CREDENTIALS);
      const key = await beginRenewal((await readCredentialsFile())!);
      expect(await beginRenewal((await readCredentialsFile())!)).toBe(key);
      await finishRenewal('refresh-one', 'refresh-two');
      expect(await beginRenewal((await readCredentialsFile())!)).not.toBe(key);
    });

    it('replaces a key that is not one', async () => {
      for (const renewal_key of ['', 'short', `${'k'.repeat(42)}!`, 5, null]) {
        await writeCredentialsFile({ ...CREDENTIALS, renewal_key } as unknown as StoredCredentials);
        const key = await beginRenewal((await readCredentialsFile())!);
        expect(key).toMatch(/^[A-Za-z0-9_-]{43}$/);
        expect((await stored())['renewal_key']).toBe(key);
      }
    });

    it('leaves a file alone that no longer holds the token that was sent, or is gone', async () => {
      await writeCredentialsFile({ ...CREDENTIALS, refresh_token: 'refresh-newer' });
      expect(await finishRenewal('refresh-one', 'refresh-two')).toBe(false);
      expect((await stored())['refresh_token']).toBe('refresh-newer');
      await rm(join(home, '.stack', 'credentials.json'));
      expect(await finishRenewal('refresh-one', 'refresh-two')).toBe(false);
      await expect(stored()).rejects.toThrow();
    });

    it('stops before anything is sent when a new sign-in or a sign-out came in between, and leaves the file as that left it', async () => {
      await writeCredentialsFile({ ...CREDENTIALS, refresh_token: 'refresh-of-a-new-sign-in' });
      await expect(beginRenewal(CREDENTIALS)).rejects.toMatchObject({ code: 'SIGN_IN_RENEWAL_BUSY' });
      expect((await stored())['refresh_token']).toBe('refresh-of-a-new-sign-in');
      await rm(join(home, '.stack', 'credentials.json'));
      await expect(beginRenewal(CREDENTIALS)).rejects.toMatchObject({ code: 'SIGN_IN_LOCK_UNAVAILABLE' });
      await expect(stored()).rejects.toThrow();
    });

    it('stops before anything is sent when the key cannot be written', async () => {
      // A file where the folder should be: no write under it can succeed, on any system.
      await writeFile(join(home, 'not-a-folder'), '');
      await expect(beginRenewal(CREDENTIALS, join(home, 'not-a-folder'))).rejects.toMatchObject({ code: 'SIGN_IN_LOCK_UNAVAILABLE' });
    });
  });

  it('keeps the fields it does not know', async () => {
    await writeCredentialsFile({ ...CREDENTIALS, future_field: 'kept' } as StoredCredentials);
    expect((await readCredentialsFile()) as unknown as Record<string, unknown>).toMatchObject({ future_field: 'kept' });
  });
});
