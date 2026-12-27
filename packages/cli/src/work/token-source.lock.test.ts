import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { sdkUploader } from './uploader.js';
import { Watcher } from './watcher.js';
import { WorkApiError } from './http.js';
import { LOCK_FILE_NAME, LOCK_RETRY_MS, LOCK_STALE_MS, LOCK_TIMEOUT_MS, TokenSource, TokenSourceError } from './token-source.js';

// A lock that cannot be created for a reason other than "it exists" is simulated for one test.
const lockFailure = vi.hoisted(() => ({ code: '' }));
vi.mock('node:fs/promises', async (importOriginal) => {
  const real = await importOriginal<typeof import('node:fs/promises')>();
  return {
    ...real,
    writeFile: (async (path: unknown, ...rest: unknown[]) => {
      if (lockFailure.code && String(path).endsWith('credentials.lock')) throw Object.assign(new Error('simulated'), { code: lockFailure.code });
      return (real.writeFile as (...args: unknown[]) => Promise<void>)(path, ...rest);
    }) as typeof real.writeFile,
  };
});

let dir: string;
beforeEach(() => {
  lockFailure.code = '';
  dir = mkdtempSync(join(tmpdir(), 'stack-lock-test-'));
  writeFileSync(join(dir, 'credentials.json'), JSON.stringify({ client_id: 'client-1', refresh_token: 'refresh-A', scope: 'x' }));
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

const neverCalled = (): { fetchImpl: typeof fetch; calls: number[] } => {
  const calls: number[] = [];
  return { calls, fetchImpl: (async () => { calls.push(1); return new Response('{}', { status: 500 }); }) as typeof fetch };
};

describe('a refresh without the lock', () => {
  it('is never made when another process holds the lock past the timeout', async () => {
    writeFileSync(join(dir, LOCK_FILE_NAME), '4242');
    const fake = neverCalled();
    const tokens = new TokenSource({ stackDir: dir, apiUrl: 'https://api.test', fetchImpl: fake.fetchImpl, env: {}, lockTimeoutMs: 300 });
    await expect(tokens.token()).rejects.toMatchObject({ code: 'refresh_failed' });
    expect(fake.calls).toHaveLength(0);
    expect(tokens.refreshes).toBe(0);
    expect(JSON.parse(readFileSync(join(dir, 'credentials.json'), 'utf8')).refresh_token).toBe('refresh-A');
    // The other holder's lock is not ours to remove.
    expect(readFileSync(join(dir, LOCK_FILE_NAME), 'utf8')).toBe('4242');
  });

  it('is never made when the lock cannot be created for an unexpected reason', async () => {
    lockFailure.code = 'EACCES';
    const fake = neverCalled();
    const tokens = new TokenSource({ stackDir: dir, apiUrl: 'https://api.test', fetchImpl: fake.fetchImpl, env: {} });
    await expect(tokens.token()).rejects.toMatchObject({ code: 'refresh_failed' });
    expect(fake.calls).toHaveLength(0);
    expect(tokens.refreshes).toBe(0);
  });
});

describe('what the watcher does with each failure of the token source', () => {
  const quietClock = { now: Date.now() };

  async function runWith(error: Error): Promise<{ fatal: string | null; lastError: string | null }> {
    const home = mkdtempSync(join(tmpdir(), 'stack-lock-watch-'));
    try {
      const { mkdirSync, realpathSync } = await import('node:fs');
      const folder = realpathSync(home);
      mkdirSync(join(folder, '.claude', 'projects', 'p'), { recursive: true });
      const id = 'aaaaaaaa-1111-2222-3333-444444444444';
      writeFileSync(join(folder, '.claude', 'projects', 'p', `${id}.jsonl`), `${JSON.stringify({ type: 'user', sessionId: id, cwd: folder, timestamp: new Date().toISOString(), message: { role: 'user', content: 'hello' } })}\n`);
      const state = { version: 1 as const, sessions: {}, last_error: null as { code: string } | null, last_run_at: null };
      const watcher = new Watcher({
        paths: { home: folder, stackDir: join(folder, '.stack'), workDir: join(folder, '.stack', 'work') },
        api: { call: async () => { throw error; } },
        uploader: { uploadMarkdown: async () => 'x', addToBrain: async () => undefined },
        state: state as never,
        now: () => quietClock.now + 30_000,
        repo: () => ({ isRepo: false, key: { key: 'folder:p', label: 'p', canonical: null }, branch: null, defaultBranch: null, onDefaultBranch: false, linkedWorktree: false, topLevel: null, summary: { branch: null, head: null, ahead: null, behind: null, changed: [] } }),
        config: () => ({ version: 1, folders: [folder], machine_label: 'm', installed: [], platform: null }),
        save: () => undefined,
      });
      await watcher.tick();
      return { fatal: watcher.fatal, lastError: state.last_error?.code ?? null };
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  }

  it('keeps going and records the code when the sign-in could not be renewed this time (refresh_failed)', async () => {
    expect(await runWith(new TokenSourceError('refresh_failed', 'lock held'))).toEqual({ fatal: null, lastError: 'refresh_failed' });
  });

  it('stops sending with a clear last error when the sign-in is gone (invalid_grant, not_signed_in)', async () => {
    expect(await runWith(new TokenSourceError('invalid_grant', 'revoked'))).toEqual({ fatal: 'invalid_grant', lastError: 'invalid_grant' });
    expect(await runWith(new TokenSourceError('not_signed_in', 'none'))).toEqual({ fatal: 'not_signed_in', lastError: 'not_signed_in' });
    expect((await runWith(new WorkApiError(500, undefined, 'x'))).fatal).toBeNull();
  });
});

describe('the lock against spec/credentials-files section 5 and auth.ts', () => {
  const spec = readFileSync(new URL('../../../../spec/credentials-files/SPEC.md', import.meta.url), 'utf8');
  const auth = readFileSync(new URL('../auth.ts', import.meta.url), 'utf8');

  it('uses the file name, the exclusive create, the wait, the timeout and the stale time the spec gives', () => {
    expect(spec).toContain(`\`.stack/${LOCK_FILE_NAME}\``);
    expect(spec).toContain('`O_CREAT | O_EXCL`');
    expect(spec).toContain(`waits ${LOCK_RETRY_MS} milliseconds`);
    expect(spec).toContain(`for up to ${LOCK_TIMEOUT_MS / 1000} seconds`);
    expect(spec).toContain(`more than ${LOCK_STALE_MS / 1000} seconds old`);
    expect(spec).toContain('MUST read `credentials.json` again');
  });

  it('is one implementation: auth.ts and the token source take the SDK\'s lock and keep no lock code of their own', () => {
    const source = readFileSync(new URL('./token-source.ts', import.meta.url), 'utf8');
    for (const text of [auth, source]) {
      expect(text).toContain("from '@getstackrun/sdk/credentials-file'");
      expect(text).toContain('withCredentialsLock');
      expect(text).not.toContain("flag: 'wx'");
    }
    expect(auth).not.toContain('acquireRefreshLock');
    expect(auth).not.toContain('Proceed lock-free');
  });

  it('is the lock of section 5 and section 9 in the SDK: an exclusive create, mode 0600, and no renewal without it', () => {
    const sdk = readFileSync(new URL('../../../sdk/src/credentials-file.ts', import.meta.url), 'utf8');
    expect(sdk).toContain("flag: 'wx', mode: 0o600");
    expect(sdk).toContain("LOCK_FILE_NAME = 'credentials.lock'");
    expect(sdk).toContain('LOCK_RETRY_INTERVAL_MS = 50');
    expect(sdk).toContain('LOCK_ACQUIRE_TIMEOUT_MS = 5_000');
    expect(sdk).toContain('LOCK_STALE_MS = 30_000');
    expect(sdk).toContain("throw new CredentialsLockError('busy')");
    expect(spec).toContain('MUST create each of them, and the lock');
  });
});

describe('the uploader and a token that could not be renewed', () => {
  it('lets the token source\'s error through unchanged, so the watcher can tell "try again" from "stop"', async () => {
    const uploader = sdkUploader({ token: async () => { throw new TokenSourceError('refresh_failed', 'lock held'); } }, 'https://api.test', { call: async () => undefined as never });
    await expect(uploader.uploadMarkdown('a.md', 'text')).rejects.toMatchObject({ code: 'refresh_failed' });
  });
});
