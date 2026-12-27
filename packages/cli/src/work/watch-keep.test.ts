import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { emptyWatcherStatus, workPaths, writeJson, writeWatcherStatus, configFile, pidFile, type WorkPaths } from './local.js';
import { keepWatcherRunning, startCommand, type KeepOptions } from './watch-keep.js';
import { notifyCommand } from './watch-notify.js';

let home: string;
let paths: WorkPaths;
let startup: string;
let started: string[];
const NOW = Date.parse('2026-12-27T12:00:00Z');

beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), 'stack-keep-'));
  paths = workPaths(home);
  mkdirSync(paths.workDir, { recursive: true });
  startup = join(home, 'startup', 'stack-watch.vbs');
  mkdirSync(dirname(startup), { recursive: true });
  writeFileSync(startup, 'x');
  started = [];
});
afterEach(() => rmSync(home, { recursive: true, force: true }));

const turnedOn = (): void => writeJson(configFile(paths), { version: 1, folders: [home], machine_label: 'm', installed: [{ kind: 'startup', path: startup }], platform: 'win32' });
const pid = (): void => writeJson(pidFile(paths), { pid: 4242, started_at: '2026-12-27T09:00:00Z' });
const passAt = (at: string, lost: string | null = null): void => writeWatcherStatus(paths, { ...emptyWatcherStatus(), last_pass_at: at, sign_in_lost_at: lost });
const keep = (options: KeepOptions = {}) =>
  keepWatcherRunning({ paths, now: () => NOW, platform: 'win32', env: {}, processes: { alive: () => false, commandLine: () => null }, start: (command) => started.push(command.args.at(-1)!), ...options });

describe('keeping the watcher a person turned on running', () => {
  it('starts nothing that was never turned on, was turned off, or lost its start-up entry', () => {
    expect(keep().state).toBe('off');
    turnedOn();
    rmSync(startup);
    expect(keep().state).toBe('off');
    expect(started).toEqual([]);
  });

  it('starts one that ended, and says since when nothing was saved', () => {
    turnedOn();
    pid();
    passAt('2026-12-21T12:39:00Z');
    const result = keep();
    expect(result.state).toBe('started');
    expect(result.message).toContain('had stopped saving your sessions');
    expect(started).toEqual([startup]);
  });

  it('asks the system about the process only when its last pass is old', () => {
    turnedOn();
    pid();
    let asked = 0;
    const processes = { alive: () => true, commandLine: () => { asked += 1; return 'node index.js watch run'; } };
    passAt('2026-12-27T11:59:50Z');
    expect(keep({ processes })).toEqual({ state: 'running', message: null });
    expect(asked).toBe(0);
    passAt('2026-12-27T08:00:00Z');
    expect(keep({ processes }).state).toBe('running');
    expect(asked).toBe(1);
    // The pid now belongs to some other program.
    expect(keep({ processes: { alive: () => true, commandLine: () => 'notepad.exe' } }).state).toBe('started');
  });

  it('says so when the watcher runs and the sign-in is gone', () => {
    turnedOn();
    pid();
    passAt('2026-12-27T11:59:50Z', '2026-12-21T12:39:00Z');
    const result = keep({ processes: { alive: () => true } });
    expect(result.state).toBe('running');
    expect(result.message).toContain('because the sign-in was lost');
    expect(result.message).toContain('auth login');
    expect(started).toEqual([]);
  });

  it.each(['STACK_API_KEY', 'STACK_API_URL', 'STACK_AGENT_ID'])('starts nothing from a command with %s set, which may be another account, and says why', (name) => {
    turnedOn();
    const result = keep({ env: { [name]: 'value-of-it' } });
    expect(result.state).toBe('left');
    expect(result.message).toContain(name);
    expect(result.message).toContain('watch on');
    expect(result.message).not.toContain('value-of-it');
    expect(started).toEqual([]);
  });

  it('starts nothing from inside a client\'s sandbox, and says how to start it when it cannot', () => {
    turnedOn();
    expect(keep({ env: { CODEX_SANDBOX_NETWORK_DISABLED: '1' } }).state).toBe('left');
    expect(started).toEqual([]);
    const failed = keep({ start: () => { throw new Error('no'); } });
    expect(failed.state).toBe('left');
    expect(failed.message).toContain('watch on');
  });
});

describe('how it is started', () => {
  it('does not keep the folder the command ran in, and runs no program found by its name alone', () => {
    for (const platform of ['win32', 'linux'] as const) {
      const command = startCommand('C:/startup/stack-watch.vbs', platform, home);
      expect(command.cwd).toBe(home);
      expect(command.program).toMatch(/[\\/]/);
    }
  });
});

describe('the notification', () => {
  it('is one hidden command on each platform, with text that cannot close its quotes', () => {
    for (const platform of ['win32', 'darwin', 'linux'] as const) {
      const { program, args } = notifyCommand(platform, `a'b"c`, `run: npx @getstackrun/cli auth login'); calc #\\ $(x)\n`);
      expect(program).toMatch({ win32: /^[A-Za-z]:\\.*\\System32\\.*powershell\.exe$/, darwin: /^osascript$/, linux: /^notify-send$/ }[platform]);
      const all = args.join(' ');
      expect(all).toContain('run: npx @getstackrun/cli auth login calc');
      expect(all).toContain('abc');
      expect(all).not.toContain('$(x)');
      expect(all).not.toContain("login'");
    }
    expect(notifyCommand('win32', 'a', 'b').args).toContain('Hidden');
  });
});
