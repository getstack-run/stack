import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { powershellPath } from './windows-program.js';
import { pidFile, readJson, removeFile, writeJson, type WorkPaths } from './local.js';

/** The watcher's one-instance pid file, and stopping the process it names, but only if that process really is the watcher. */

export interface PidRecord {
  pid: number;
  started_at: string;
}

export const isAlive = (pid: number): boolean => {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === 'EPERM';
  }
};

/** The command line of a process, or null when it cannot be read. */
export function commandLineOf(pid: number): string | null {
  try {
    if (process.platform === 'win32') {
      const output = execFileSync(powershellPath(), ['-NoProfile', '-NonInteractive', '-Command', `(Get-CimInstance Win32_Process -Filter 'ProcessId=${pid}').CommandLine`], { encoding: 'utf8', timeout: 15_000, windowsHide: true, stdio: ['ignore', 'pipe', 'ignore'] });
      return output.trim() || null;
    }
    if (process.platform === 'linux') return readFileSync(`/proc/${pid}/cmdline`, 'utf8').replaceAll('\0', ' ').trim() || null;
    return execFileSync('ps', ['-p', String(pid), '-o', 'command='], { encoding: 'utf8', timeout: 5_000, stdio: ['ignore', 'pipe', 'ignore'] }).trim() || null;
  } catch {
    return null;
  }
}

/** True when a command line is a `watch run` of the CLI. */
export const isWatcherCommandLine = (line: string | null): boolean => line !== null && /\bwatch\b/.test(line) && /\brun\b/.test(line);

export function readPid(paths: WorkPaths): PidRecord | null {
  const record = readJson<PidRecord>(pidFile(paths));
  return record && Number.isInteger(record.pid) ? record : null;
}

export interface ProcessDeps {
  alive?: (pid: number) => boolean;
  commandLine?: (pid: number) => string | null;
  kill?: (pid: number) => void;
  sleep?: (ms: number) => Promise<void>;
}

/** The pid of a running watcher, or null. A pid file whose process is gone, or is something else, is stale. */
export function runningWatcher(paths: WorkPaths, deps: ProcessDeps = {}): number | null {
  const record = readPid(paths);
  if (!record) return null;
  if (!(deps.alive ?? isAlive)(record.pid)) return null;
  return isWatcherCommandLine((deps.commandLine ?? commandLineOf)(record.pid)) ? record.pid : null;
}

/** Claims the pid file for this process; false when another watcher runs. */
export function claimPid(paths: WorkPaths, deps: ProcessDeps = {}, pid: number = process.pid): boolean {
  const running = runningWatcher(paths, deps);
  if (running !== null && running !== pid) return false;
  writeJson(pidFile(paths), { pid, started_at: new Date().toISOString() } satisfies PidRecord);
  return true;
}

export function releasePid(paths: WorkPaths, pid: number = process.pid): void {
  if (readPid(paths)?.pid === pid) removeFile(pidFile(paths));
}

/** Stops the watcher named by the pid file, after checking its command line. Returns whether one was stopped. */
export async function stopWatcher(paths: WorkPaths, deps: ProcessDeps = {}): Promise<boolean> {
  const pid = runningWatcher(paths, deps);
  if (pid === null) {
    removeFile(pidFile(paths));
    return false;
  }
  (deps.kill ?? ((target: number) => process.kill(target)))(pid);
  const alive = deps.alive ?? isAlive;
  const sleep = deps.sleep ?? ((ms: number) => new Promise<void>((resolveSleep) => setTimeout(resolveSleep, ms)));
  for (let i = 0; i < 50 && alive(pid); i += 1) await sleep(100);
  removeFile(pidFile(paths));
  return true;
}
