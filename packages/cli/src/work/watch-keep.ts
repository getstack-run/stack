import { accessSync, constants, existsSync } from 'node:fs';
import { spawn } from 'node:child_process';
import { invokeHint } from '../auth.js';
import { readConfig, readWatcherState, readWatcherStatus, workPaths, type WorkPaths } from './local.js';
import { when } from './render.js';
import { windowsProgram } from './windows-program.js';
import { isAlive, readPid, runningWatcher, type ProcessDeps } from './watch-process.js';

/**
 * Keeps the watcher a person turned on running. It is started at sign-in to the computer and by `watch on`; a watcher that ended in
 * between (it was stopped, it crashed, an older version gave up on a lost sign-in) would otherwise stay away until the next restart
 * with nobody told. `auth login` and `resume` call this, because they are what a person or a session runs first.
 */

/** A pass is noted every few seconds: with one this fresh, the process is taken for the watcher without asking the system about it. */
const FRESH_PASS_MS = 10 * 60_000;

export interface KeepOptions {
  paths?: WorkPaths;
  processes?: ProcessDeps;
  now?: () => number;
  platform?: NodeJS.Platform;
  env?: Record<string, string | undefined>;
  start?: (command: StartCommand) => void;
}

export interface KeepResult {
  state: 'off' | 'running' | 'started' | 'left';
  /** What the person should know, or null. */
  message: string | null;
}

export interface StartCommand {
  program: string;
  args: string[];
  cwd: string;
}

/**
 * On Windows the start-up entry itself, which runs the installed copy with no window; elsewhere this copy, as `watch on` does.
 * The watcher outlives the command that starts it, so it does not keep that command's folder as its own.
 */
export function startCommand(startupFile: string, platform: NodeJS.Platform, home: string): StartCommand {
  return platform === 'win32'
    ? { program: windowsProgram('wscript.exe'), args: ['//B', '//Nologo', startupFile], cwd: home }
    : { program: process.execPath, args: [process.argv[1] ?? '', 'watch', 'run'], cwd: home };
}

/**
 * Settings that say which account or which server a command talks to. The watcher sends what sessions said for as long as it runs,
 * so it is not started from a command that has one: it may belong to this project alone, and starting without it would be as wrong
 * where the person set it for the whole computer (an install of their own).
 */
const ACCOUNT_SETTINGS = ['STACK_API_KEY', 'STACK_API_URL', 'STACK_AGENT_ID'];

function startWatcher(command: StartCommand): void {
  const { program, args, cwd } = command;
  const child = spawn(program, args, { cwd, detached: true, stdio: 'ignore', windowsHide: true });
  child.on('error', () => undefined);
  child.unref();
}

function isRunning(paths: WorkPaths, options: KeepOptions, lastPass: string | null, now: number): boolean {
  const record = readPid(paths);
  if (!record || !(options.processes?.alive ?? isAlive)(record.pid)) return false;
  if (lastPass !== null && now - Date.parse(lastPass) < FRESH_PASS_MS) return true;
  return runningWatcher(paths, options.processes) !== null;
}

/** A client's sandbox cannot keep a program running and may not write the watcher's folder: there it is left alone. */
function mayStart(paths: WorkPaths, env: Record<string, string | undefined>): boolean {
  if (env['CODEX_SANDBOX'] || env['CODEX_SANDBOX_NETWORK_DISABLED']) return false;
  try {
    accessSync(paths.workDir, constants.W_OK);
    return true;
  } catch {
    return false;
  }
}

export function keepWatcherRunning(options: KeepOptions = {}): KeepResult {
  const paths = options.paths ?? workPaths();
  const platform = options.platform ?? process.platform;
  const now = (options.now ?? Date.now)();
  const startup = readConfig(paths)?.installed.find((entry) => entry.kind === 'startup');
  // Turned off, never turned on, or its start-up entry was taken away by hand: that is the person's choice.
  if (!startup || !existsSync(startup.path)) return { state: 'off', message: null };
  const status = readWatcherStatus(paths);
  const lastPass = status?.last_pass_at ?? readWatcherState(paths).last_run_at;
  if (isRunning(paths, options, lastPass, now)) {
    if (!status?.sign_in_lost_at) return { state: 'running', message: null };
    return { state: 'running', message: `STACK has not saved your sessions since ${when(status.sign_in_lost_at)}, because the sign-in was lost. Sign in again with ${invokeHint('auth login')}; it then goes on by itself.` };
  }
  const env = options.env ?? process.env;
  if (!mayStart(paths, env)) return { state: 'left', message: null };
  const setting = ACCOUNT_SETTINGS.find((name) => env[name]);
  if (setting) return { state: 'left', message: `STACK is not saving your sessions: its watcher is not running. It is not started from here because ${setting} is set, which may be another account. Open a new terminal and run: ${invokeHint('watch on')}.` };
  try {
    (options.start ?? startWatcher)(startCommand(startup.path, platform, paths.home));
  } catch {
    return { state: 'left', message: `STACK is not saving your sessions: its watcher is not running and could not be started. Start it with ${invokeHint('watch on')}.` };
  }
  return { state: 'started', message: `STACK had stopped saving your sessions${lastPass ? ` (last look: ${when(lastPass)})` : ''}. The watcher is started again.` };
}
