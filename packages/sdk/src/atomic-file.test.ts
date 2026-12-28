import { mkdtemp, open, readFile, readdir, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { RENAME_WAIT_MS, writeFileAtomic } from './atomic-file.js';

// One write fails on purpose per test: half way through writing the contents (a full disk), or at the rename, with `code`, the first
// `times` times.
const failure = vi.hoisted(() => ({ at: '' as '' | 'write' | 'rename', code: 'EIO', times: Infinity, renames: 0 }));
vi.mock('node:fs/promises', async (importOriginal) => {
  const real = await importOriginal<typeof import('node:fs/promises')>();
  return {
    ...real,
    open: (async (...args: Parameters<typeof real.open>) => {
      const handle = await real.open(...args);
      if (failure.at !== 'write') return handle;
      return {
        writeFile: async () => {
          await handle.writeFile('{"half');
          throw Object.assign(new Error('simulated full disk'), { code: 'ENOSPC' });
        },
        sync: () => handle.sync(),
        close: () => handle.close(),
      };
    }) as typeof real.open,
    rename: (async (...args: Parameters<typeof real.rename>) => {
      failure.renames += 1;
      if (failure.at === 'rename' && failure.renames <= failure.times) {
        throw Object.assign(new Error('simulated rename failure'), { code: failure.code });
      }
      return real.rename(...args);
    }) as typeof real.rename,
  };
});

describe('writing a secret file', () => {
  let dir = '';
  const platform = process.platform;
  const runAs = (name: NodeJS.Platform) => Object.defineProperty(process, 'platform', { value: name, configurable: true });
  beforeEach(async () => {
    Object.assign(failure, { at: '', code: 'EIO', times: Infinity, renames: 0 });
    dir = await mkdtemp(join(tmpdir(), 'stack-atomic-'));
  });
  afterEach(async () => {
    failure.at = '';
    runAs(platform);
    await rm(dir, { recursive: true, force: true });
  });

  it('writes the whole contents, creating the folder, and leaves no temporary file behind', async () => {
    const path = join(dir, 'nested', 'credentials.json');
    await writeFileAtomic(path, '{"a":1}');
    expect(await readFile(path, 'utf8')).toBe('{"a":1}');
    expect(await readdir(join(dir, 'nested'))).toEqual(['credentials.json']);
  });

  it('replaces a file that exists', async () => {
    const path = join(dir, 'credentials.json');
    await writeFile(path, 'old');
    await writeFileAtomic(path, 'new');
    expect(await readFile(path, 'utf8')).toBe('new');
  });

  it.runIf(process.platform !== 'win32')('creates the file 0600, and keeps it 0600 when it replaces a file that was open to others', async () => {
    const path = join(dir, 'credentials.json');
    await writeFileAtomic(path, 'one');
    expect((await stat(path)).mode & 0o777).toBe(0o600);
    await writeFile(path, 'two', { mode: 0o644 });
    await writeFileAtomic(path, 'three');
    expect((await stat(path)).mode & 0o777).toBe(0o600);
  });

  for (const at of ['write', 'rename'] as const) {
    it(`leaves the old file whole when the ${at} fails, and removes the temporary file`, async () => {
      const path = join(dir, 'credentials.json');
      await writeFile(path, '{"refresh_token":"old"}');
      failure.at = at;
      await expect(writeFileAtomic(path, '{"refresh_token":"new"}')).rejects.toThrow(/simulated/);
      failure.at = '';
      expect(await readFile(path, 'utf8')).toBe('{"refresh_token":"old"}');
      expect(await readdir(dir)).toEqual(['credentials.json']);
    });
  }

  it('waits, on Windows, for a program that has the old file open: a refused rename is tried again until it works', async () => {
    const path = join(dir, 'credentials.json');
    for (const code of ['EPERM', 'EACCES', 'EBUSY']) {
      await writeFile(path, 'old');
      Object.assign(failure, { at: 'rename', code, times: 5, renames: 0 });
      runAs('win32');
      await writeFileAtomic(path, code);
      expect(failure.renames).toBe(6);
      expect(await readFile(path, 'utf8')).toBe(code);
      expect(await readdir(dir)).toEqual(['credentials.json']);
    }
  });

  it('gives up when the old file never comes free, and leaves it whole', async () => {
    const path = join(dir, 'credentials.json');
    await writeFile(path, 'old');
    Object.assign(failure, { at: 'rename', code: 'EPERM' });
    runAs('win32');
    const started = Date.now();
    await expect(writeFileAtomic(path, 'new')).rejects.toMatchObject({ code: 'EPERM' });
    expect(Date.now() - started).toBeGreaterThanOrEqual(RENAME_WAIT_MS - 50);
    // One try every 20 ms at most, not a spin.
    expect(failure.renames).toBeLessThanOrEqual(RENAME_WAIT_MS / 20 + 2);
    expect(await readFile(path, 'utf8')).toBe('old');
    expect(await readdir(dir)).toEqual(['credentials.json']);
  });

  it('does not wait on any other system, or for any other failure', async () => {
    const path = join(dir, 'credentials.json');
    for (const [name, code] of [['linux', 'EPERM'], ['darwin', 'EACCES'], ['win32', 'EIO']] as const) {
      Object.assign(failure, { at: 'rename', code, renames: 0 });
      runAs(name);
      await expect(writeFileAtomic(path, 'new')).rejects.toMatchObject({ code });
      expect(failure.renames).toBe(1);
    }
  });

  it('replaces a file another reader has open and closes a moment later', async () => {
    const path = join(dir, 'credentials.json');
    await writeFile(path, 'old');
    const reader = await open(path, 'r');
    const closed = new Promise((resolve) => setTimeout(resolve, 300)).then(() => reader.close());
    await writeFileAtomic(path, 'new');
    await closed;
    expect(await readFile(path, 'utf8')).toBe('new');
    expect(await readdir(dir)).toEqual(['credentials.json']);
  });
});
