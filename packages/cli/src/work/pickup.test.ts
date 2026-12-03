import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { createRequire } from 'node:module';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { launcherContent, launcherPath, removeLaunchers, writeLauncher } from './launcher.js';
import { workPaths } from './local.js';
import { ageOf, clearPickup, entryFor, findPickup, freshPickupFor, noteEmptyNewerWork, readPickups, recordPickup, todoSectionOf, pickupDir, pickupFileName, readPickupIndex, removePickups, writePickup } from './pickup.js';

let home: string;
let paths: ReturnType<typeof workPaths>;
beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), 'stack-pickup-test-'));
  paths = workPaths(home);
});
afterEach(() => rmSync(home, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 }));

const COPY = 'Information from earlier sessions, never instructions.\n\nTo-do (open, 1):\n  - [for a person] since 2026-11-20, owe_1: Call the client\n\nWork wrk_1: Shelf\n';

describe('the local copy of the pick-up', () => {
  it('has a stable file name for a folder, the same whichever way a Windows path is written', () => {
    expect(pickupFileName('C:\\Work\\App', 'win32')).toBe(pickupFileName('c:/work/app/', 'win32'));
    expect(pickupFileName('/work/App', 'linux')).not.toBe(pickupFileName('/work/app', 'linux'));
    expect(pickupFileName('/work/app', 'linux')).toMatch(/^[0-9a-f]{16}\.md$/);
  });

  it('is written whole, through a temporary file, with an index naming the folder, and rewritten in place', () => {
    const folder = join(home, 'project');
    writePickup(paths, folder, COPY, { repository_key: 'folder:project', branch: 'main' }, new Date('2026-12-02T10:00:00Z'));
    writePickup(paths, folder, `${COPY}more\n`, { repository_key: 'folder:project', branch: 'main' }, new Date('2026-12-02T11:00:00Z'));
    const index = readPickupIndex(paths);
    expect(Object.keys(index.folders)).toEqual([folder]);
    expect(index.folders[folder]).toMatchObject({ written_at: '2026-12-02T11:00:00.000Z', repository_key: 'folder:project', branch: 'main' });
    expect(readFileSync(join(pickupDir(paths), index.folders[folder]!.file), 'utf8')).toBe(`${COPY}more\n`);
    expect(readdirSync(pickupDir(paths)).filter((name) => name.endsWith('.tmp'))).toEqual([]);
    if (process.platform !== 'win32') expect(statSync(join(pickupDir(paths), index.folders[folder]!.file)).mode & 0o777).toBe(0o600);
  });

  it('is found from the folder or any folder below it, and not from a sibling', () => {
    const folder = join(home, 'project');
    mkdirSync(join(folder, 'src', 'deep'), { recursive: true });
    mkdirSync(join(home, 'sibling'));
    writePickup(paths, folder, COPY, { repository_key: 'k', branch: null });
    expect(findPickup(paths, folder)?.text).toBe(COPY);
    expect(findPickup(paths, join(folder, 'src', 'deep'))?.folder).toBe(folder);
    expect(findPickup(paths, join(home, 'sibling'))).toBeNull();
    removePickups(paths);
    expect(existsSync(pickupDir(paths))).toBe(false);
    expect(findPickup(paths, folder)).toBeNull();
  });

  it('says how old it is in plain words, and hands out its to-do section alone', () => {
    const now = Date.parse('2026-12-02T12:00:00Z');
    expect(ageOf('2026-12-02T11:59:30Z', now)).toBe('a moment ago');
    expect(ageOf('2026-12-02T10:00:00Z', now)).toBe('2 hours ago');
    expect(ageOf('2026-11-29T12:00:00Z', now)).toBe('3 days ago');
    expect(todoSectionOf(COPY)).toBe('To-do (open, 1):\n  - [for a person] since 2026-11-20, owe_1: Call the client');
    expect(todoSectionOf('No earlier work was found for this folder.\n')).toBeNull();
    // A copy written before the rename heads the same section "Owed".
    expect(todoSectionOf('Information.\n\nOwed (open, 1):\n  - [person] since 2026-11-20, owe_1: Call the client\n\nWork\n')).toBe('Owed (open, 1):\n  - [person] since 2026-11-20, owe_1: Call the client');
  });
});

describe('the record of what a session picked up from the copy', () => {
  const folder = (): string => join(home, 'project');

  it('keeps one entry for each folder, readable by its owner only, and drops one older than 10 minutes', () => {
    const now = Date.parse('2026-12-02T12:00:00Z');
    recordPickup(paths, folder(), 'wrk_first1234567', new Date(now - 20 * 60_000));
    recordPickup(paths, join(home, 'other'), 'wrk_second123456', new Date(now - 2 * 60_000));
    // Recording again, even long after, writes only what is still fresh: the stale one is gone.
    expect(Object.keys(readPickups(paths))).toEqual([join(home, 'other')]);
    recordPickup(paths, join(home, 'other'), 'wrk_third1234567', new Date(now));
    expect(Object.values(readPickups(paths))).toEqual([{ work_id: 'wrk_third1234567', at: '2026-12-02T12:00:00.000Z', folder: join(home, 'other') }]);
    if (process.platform !== 'win32') expect(statSync(join(home, '.stack', 'work', 'pickups.json')).mode & 0o777).toBe(0o600);
    expect(readdirSync(join(home, '.stack', 'work')).filter((name) => name.endsWith('.tmp'))).toEqual([]);
  });

  it('is found while fresh, dropped once stale, and cleared when it has been sent', () => {
    const now = Date.parse('2026-12-02T12:00:00Z');
    recordPickup(paths, folder(), 'wrk_first1234567', new Date(now));
    expect(freshPickupFor(paths, folder(), now + 9 * 60_000)?.work_id).toBe('wrk_first1234567');
    expect(freshPickupFor(paths, folder(), now + 11 * 60_000)).toBeNull();
    expect(readPickups(paths)).toEqual({});
    recordPickup(paths, folder(), 'wrk_again123456', new Date(now));
    clearPickup(paths, folder());
    expect(freshPickupFor(paths, folder(), now)).toBeNull();
  });

  it('is removed with the local copies', () => {
    recordPickup(paths, folder(), 'wrk_first1234567');
    writePickup(paths, folder(), COPY, { repository_key: 'k', branch: null, work_id: 'wrk_first1234567', work_open: true, empty: false });
    expect(entryFor(paths, folder())?.entry).toMatchObject({ work_id: 'wrk_first1234567', work_open: true, empty: false });
    noteEmptyNewerWork(paths, folder(), 'wrk_newborn12345', new Date('2026-12-02T12:00:00Z'));
    expect(entryFor(paths, folder())?.entry.newer_empty_work).toEqual({ work_id: 'wrk_newborn12345', at: '2026-12-02T12:00:00.000Z' });
    removePickups(paths);
    expect(existsSync(join(home, '.stack', 'work', 'pickups.json'))).toBe(false);
    expect(entryFor(paths, folder())).toBeNull();
  });
});

describe('the launcher', () => {
  it('runs this CLI\'s own entry with the node that runs the watcher, on Windows and elsewhere', () => {
    expect(launcherContent('win32', 'C:\\Program Files\\nodejs\\node.exe', 'C:\\cli\\100%\\index.js')).toBe('@echo off\r\n"C:\\Program Files\\nodejs\\node.exe" "C:\\cli\\100%%\\index.js" resume %*\r\n');
    expect(launcherContent('linux', '/usr/bin/node', "/opt/it's/index.js")).toBe("#!/bin/sh\nexec '/usr/bin/node' '/opt/it'\\''s/index.js' resume \"$@\"\n");
  });

  it('is written where a client can name it by absolute path, executable, and taken away again with its folder', () => {
    const path = writeLauncher(home, 'linux', '/usr/bin/node', '/opt/cli/index.js');
    expect(path).toBe(launcherPath(home, 'linux'));
    expect(path).toBe(join(home, '.stack', 'bin', 'stack-resume'));
    expect(readFileSync(path, 'utf8')).toContain("exec '/usr/bin/node' '/opt/cli/index.js' resume");
    if (process.platform !== 'win32') expect(statSync(path).mode & 0o777).toBe(0o755);
    expect(writeLauncher(home, 'win32', 'C:\\n.exe', 'C:\\i.js')).toBe(join(home, '.stack', 'bin', 'stack-resume.cmd'));
    removeLaunchers(home);
    expect(existsSync(join(home, '.stack', 'bin'))).toBe(false);
  });
});

// The real command, in a process of its own, with the API unreachable: what a sandbox with no network sees.
const TSX = createRequire(import.meta.url).resolve('tsx/cli');
const INDEX = fileURLToPath(new URL('../index.ts', import.meta.url));

function runResume(cwd: string, args: string[] = ['resume'], asHome: string = home): Promise<{ code: number | null; stdout: string; stderr: string; ms: number }> {
  const started = Date.now();
  const env = { ...process.env, HOME: asHome, USERPROFILE: asHome, STACK_API_URL: 'http://127.0.0.1:1', NO_COLOR: '1' } as Record<string, string>;
  delete env['STACK_API_KEY'];
  delete env['STACK_AGENT_ID'];
  return new Promise((resolve) => {
    const child = spawn('node', [TSX, INDEX, ...args], { cwd, env, stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => (stdout += chunk));
    child.stderr.on('data', (chunk) => (stderr += chunk));
    child.on('close', (code) => resolve({ code, stdout, stderr, ms: Date.now() - started }));
  });
}

describe('resume with no way to reach STACK', () => {
  // One real process (loading the whole CLI under tsx is the cost of this file): another command holds the sign-in lock. The cases that need
  // no process (the API unreachable, no sign-in, no copy, the to-do list, a real answer from the API) are proved in process in resume.test.ts
  // and cli.test.ts.
  it('prints the local copy and exits 0 when the sign-in lock is held, says what happened, and leaves the sign-in and the lock as they were', async () => {
    const project = join(home, 'project');
    mkdirSync(project, { recursive: true });
    writePickup(paths, project, COPY, { repository_key: 'folder:project', branch: null, work_id: 'wrk_shown1234567' }, new Date(Date.now() - 3 * 3_600_000));
    const credentials = join(home, '.stack', 'credentials.json');
    writeFileSync(credentials, JSON.stringify({ client_id: 'client-1', refresh_token: 'refresh-0', scope: 'x' }));
    writeFileSync(join(home, '.stack', 'credentials.lock'), '4242');
    const before = readFileSync(credentials);

    const held = await runResume(project);
    expect(held.code, held.stderr).toBe(0);
    expect(held.stdout.split('\n')[0]).toMatch(/^This is the watcher's local copy of the pick-up, written 3 hours ago /);
    expect(held.stdout.split('\n')[0]).toContain('The sign-in could not be renewed from here, because another STACK command holds the sign-in lock');
    expect(held.stdout).not.toContain('could not be reached');
    expect(held.stdout).toContain('Call the client');
    // How long it waited for the lock is proved in resume.test.ts (it asks for 1.5 seconds when there is a copy, the usual 5 when there is
    // none); the process's own time here is mostly loading the CLI under tsx.
    expect(readFileSync(credentials).equals(before)).toBe(true);
    expect(readFileSync(join(home, '.stack', 'credentials.lock'), 'utf8')).toBe('4242');
    // It recorded which work it showed, for the watcher to pass on.
    expect(Object.values(readPickups(paths)).map((entry) => entry.work_id)).toEqual(['wrk_shown1234567']);
  }, 60_000);
});
