import { mkdtemp, readFile, readdir, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { writeFileAtomic } from './atomic-file.js';

// One write fails on purpose per test: half way through writing the contents (a full disk), or at the rename.
const failure = vi.hoisted(() => ({ at: '' as '' | 'write' | 'rename' }));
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
      if (failure.at === 'rename') throw Object.assign(new Error('simulated rename failure'), { code: 'EIO' });
      return real.rename(...args);
    }) as typeof real.rename,
  };
});

describe('writing a secret file', () => {
  let dir = '';
  beforeEach(async () => {
    failure.at = '';
    dir = await mkdtemp(join(tmpdir(), 'stack-atomic-'));
  });
  afterEach(async () => {
    failure.at = '';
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
});
