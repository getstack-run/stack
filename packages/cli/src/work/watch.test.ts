import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { readConfig, workPaths, writeWatcherState, emptyWatcherState } from './local.js';
import { BLOCK_END, BLOCK_START, startupFileContent, startupFilePath, type Platform } from './watch-install.js';
import { isWatcherCommandLine, runningWatcher, stopWatcher } from './watch-process.js';
import { cmdWatch, type WatchOptions } from './watch.js';

let root: string;
let home: string;
let folder: string;
let paths: ReturnType<typeof workPaths>;
const started: string[] = [];

beforeEach(() => {
  root = realpathSync(mkdtempSync(join(tmpdir(), 'stack-watch-test-')));
  home = join(root, 'home');
  folder = join(root, 'project');
  mkdirSync(folder, { recursive: true });
  mkdirSync(join(home, '.claude'), { recursive: true });
  mkdirSync(join(home, '.codex'), { recursive: true });
  paths = workPaths(home);
  started.length = 0;
});
afterEach(() => rmSync(root, { recursive: true, force: true }));

const options = (platform: Platform, confirm: WatchOptions['confirm'] = { isTTY: true, ask: async () => 'yes' }): WatchOptions => ({
  paths,
  platform,
  nodePath: '/usr/bin/node',
  entry: '/opt/cli/dist/index.js',
  appData: join(home, 'AppData', 'Roaming'),
  hasSystemctl: true,
  run: () => true,
  confirm,
  spawnWatcher: (node, entry) => started.push(`${node} ${entry}`),
  processes: { alive: () => false },
});

describe('watch on and off', () => {
  for (const platform of ['win32', 'darwin', 'linux'] as const) {
    it(`on then off leaves the instruction files and the start-up folder as they were (${platform})`, async () => {
      const claudeFile = join(home, '.claude', 'CLAUDE.md');
      const original = 'First line\r\nsecond line with a tail and no final newline';
      writeFileSync(claudeFile, original);
      const startup = startupFilePath({ home, platform, nodePath: 'n', entry: 'e', appData: join(home, 'AppData', 'Roaming') });

      await cmdWatch(['on', '--folder', folder], options(platform));
      const claude = readFileSync(claudeFile, 'utf8');
      expect(claude.startsWith(original)).toBe(true);
      expect(claude).toContain(BLOCK_START);
      expect(claude).toContain('npx @getstackrun/cli resume');
      expect(existsSync(join(home, '.codex', 'AGENTS.md'))).toBe(true);
      expect(existsSync(startup)).toBe(true);
      expect(readFileSync(startup, 'utf8')).toContain('watch');
      expect(readConfig(paths)?.folders).toEqual([folder]);
      expect(readConfig(paths)?.machine_label).toMatch(/^machine-[0-9a-f]{6}$/);
      expect(started).toHaveLength(platform === 'linux' ? 0 : 1);

      await cmdWatch(['off'], options(platform));
      expect(readFileSync(claudeFile, 'utf8')).toBe(original);
      expect(existsSync(join(home, '.codex', 'AGENTS.md'))).toBe(false);
      expect(existsSync(startup)).toBe(false);
      expect(readConfig(paths)?.installed).toEqual([]);
    });
  }

  it('installs nothing without a yes, on a terminal or without one', async () => {
    const startup = startupFilePath({ home, platform: 'win32', nodePath: 'n', entry: 'e', appData: join(home, 'AppData', 'Roaming') });
    await expect(cmdWatch(['on', '--folder', folder], options('win32', { isTTY: true, ask: async () => 'no' }))).rejects.toThrow(/Nothing was installed/);
    await expect(cmdWatch(['on', '--folder', folder], options('win32', { isTTY: false }))).rejects.toThrow(/Nothing was installed/);
    expect(existsSync(startup)).toBe(false);
    expect(existsSync(join(home, '.claude', 'CLAUDE.md'))).toBe(false);
    expect(readConfig(paths)).toBeNull();
    expect(started).toEqual([]);
  });

  it('needs a folder, takes none from the home folder by itself, and only touches a client that is installed', async () => {
    await expect(cmdWatch(['on'], options('linux'))).rejects.toThrow(/--folder/);
    rmSync(join(home, '.codex'), { recursive: true });
    await cmdWatch(['on', '--folder', folder], options('linux'));
    expect(existsSync(join(home, '.codex'))).toBe(false);
    await cmdWatch(['off', '--purge'], options('linux'));
    expect(existsSync(paths.workDir)).toBe(false);
  });

  it('adds and removes followed folders', async () => {
    await cmdWatch(['on', '--folder', folder], options('linux'));
    const other = join(root, 'other');
    mkdirSync(other);
    await cmdWatch(['folders', 'add', other], options('linux'));
    expect(readConfig(paths)?.folders).toEqual([folder, other]);
    await cmdWatch(['folders', 'remove', other], options('linux'));
    expect(readConfig(paths)?.folders).toEqual([folder]);
  });

  it('writes a hidden Windows script, a plist and a unit that run "watch run"', () => {
    const env = { home, nodePath: 'C:/node/node.exe', entry: 'C:/cli/index.js' };
    expect(startupFileContent({ ...env, platform: 'win32' })).toContain('watch run');
    expect(startupFileContent({ ...env, platform: 'darwin' })).toContain('<string>run</string>');
    expect(startupFileContent({ ...env, platform: 'linux' })).toContain('watch run');
    expect(`${BLOCK_START}${BLOCK_END}`).toContain('stack-watch:start');
  });

  it('stops a watcher only after its command line shows it is the watcher', async () => {
    writeWatcherState(paths, emptyWatcherState());
    writeFileSync(join(paths.workDir, 'watch.pid'), JSON.stringify({ pid: 4242, started_at: 'x' }));
    const killed: number[] = [];
    let alive = true;
    const deps = (line: string) => ({ alive: () => alive, commandLine: () => line, kill: (pid: number) => { killed.push(pid); alive = false; }, sleep: async () => undefined });
    expect(runningWatcher(paths, deps('node something-else.js'))).toBeNull();
    expect(await stopWatcher(paths, deps('node something-else.js'))).toBe(false);
    expect(killed).toEqual([]);
    writeFileSync(join(paths.workDir, 'watch.pid'), JSON.stringify({ pid: 4242, started_at: 'x' }));
    expect(isWatcherCommandLine('node /x/dist/index.js watch run')).toBe(true);
    expect(await stopWatcher(paths, deps('node /x/dist/index.js watch run'))).toBe(true);
    expect(killed).toEqual([4242]);
  });
});
