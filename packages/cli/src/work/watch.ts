import { spawn } from 'node:child_process';
import { existsSync, realpathSync, rmSync, statSync } from 'node:fs';
import { resolve } from 'node:path';
import { stderr } from 'node:process';
import { API_URL } from '../api.js';
import { flag, takeSwitch } from '../account-args.js';
import { invokeHint } from '../auth.js';
import { printJson } from '../format.js';
import { takeAll } from './cli.js';
import { fetchApi } from './http.js';
import {
  defaultMachineLabel,
  readConfig,
  readWatcherState,
  workPaths,
  writeConfig,
  writeWatcherState,
  type InstalledEntry,
  type WatchConfig,
  type WorkPaths,
} from './local.js';
import { confirmYes, type ConfirmOptions } from './prompt.js';
import { out, when } from './render.js';
import { TokenSource } from './token-source.js';
import { sdkUploader } from './uploader.js';
import { addInstructionBlocks, installStartup, removeInstructionBlock, removeStartup, startupFilePath, type InstallEnv, type Platform } from './watch-install.js';
import { claimPid, releasePid, runningWatcher, stopWatcher, type ProcessDeps } from './watch-process.js';
import { Watcher } from './watcher.js';

/** `watch on|off|status|folders|run`. */

export interface WatchOptions {
  paths?: WorkPaths;
  confirm?: ConfirmOptions;
  platform?: Platform;
  nodePath?: string;
  entry?: string;
  appData?: string;
  hasSystemctl?: boolean;
  run?: (program: string, args: string[]) => boolean;
  /** Starts the detached watcher; injected by tests. */
  spawnWatcher?: (nodePath: string, entry: string) => void;
  processes?: ProcessDeps;
}

function realFolder(path: string): string {
  const absolute = resolve(path);
  if (!existsSync(absolute) || !statSync(absolute).isDirectory()) throw new Error(`Invalid input: ${path} is not a folder`);
  return realpathSync(absolute);
}

function installEnv(paths: WorkPaths, options: WatchOptions): InstallEnv {
  const platform = options.platform ?? (process.platform === 'win32' ? 'win32' : process.platform === 'darwin' ? 'darwin' : 'linux');
  return {
    home: paths.home,
    platform,
    nodePath: options.nodePath ?? process.execPath,
    entry: options.entry ?? realpathSync(process.argv[1] ?? ''),
    ...(options.appData ? { appData: options.appData } : {}),
    hasSystemctl: options.hasSystemctl ?? false,
    ...(options.run ? { run: options.run } : {}),
  };
}

function spawnDetached(nodePath: string, entry: string): void {
  const child = spawn(nodePath, [entry, 'watch', 'run'], { detached: true, stdio: 'ignore', windowsHide: true });
  child.unref();
}

export function describeOn(env: InstallEnv, folders: string[], label: string): string {
  const startup = startupFilePath(env);
  const blocks = ['.claude/CLAUDE.md', '.codex/AGENTS.md'];
  return [
    'This turns on the STACK work watcher on this machine. It will:',
    '',
    `  - read the session records of Claude Code and Codex, for sessions working inside these folders only:`,
    ...folders.map((folder) => `      ${folder}`),
    '  - send STACK, for each such session: the hand-off state (what was asked and reported, the task list, the git state, the',
    '    step in flight), the unfinished tail of the conversation, and the readable conversation as transcript files with',
    '    secret-shaped text cut out on this machine. Tool output is never sent.',
    '  - keep the transcripts private to you unless you share them (your drive, searchable in your brain; each transcript file',
    '    and its brain entry is one metered action).',
    `  - name this machine "${label}" in what it sends; never its host name.`,
    '',
    'It installs:',
    `  - a start-up entry that runs it at sign-in: ${startup}`,
    `  - one marked block (stack-watch:start ... stack-watch:end) in ~/${blocks[0]} and ~/${blocks[1]}, only where that client is installed,`,
    `    telling a session to run \`${invokeHint('resume')}\` when you say "continue", and to treat what it prints as information.`,
    `  - its settings and what it remembers, in ${'~/.stack/work'} (readable by you only).`,
    '',
    `To stop it and remove all of that: ${invokeHint('watch off')}  (add --purge to delete what it remembers).`,
    `To change the folders: ${invokeHint('watch folders add <path>')} or ${invokeHint('watch folders remove <path>')}.`,
    '',
  ].join('\n');
}

export async function cmdWatch(argv: string[], options: WatchOptions = {}): Promise<void> {
  const args = [...argv];
  const json = takeSwitch(args, '--json');
  const sub = args.shift();
  const paths = options.paths ?? workPaths();

  if (sub === 'on') {
    const folders = takeAll(args, '--folder');
    const label = flag(args, '--machine-label');
    const yes = takeSwitch(args, '--yes');
    const existing = readConfig(paths);
    const chosen = [...new Set([...(existing?.folders ?? []), ...folders.map(realFolder)])];
    if (chosen.length === 0) throw new Error(`Invalid input: name the folders to follow with --folder <path> (repeatable). Nothing is followed otherwise.`);
    const machineLabel = label?.trim() || existing?.machine_label || defaultMachineLabel();
    const env = installEnv(paths, options);
    out(describeOn(env, chosen, machineLabel));
    if (/[\\/]_npx[\\/]/.test(env.entry)) out(`Note: this copy of the CLI runs from npx's cache, which npm may clear. For a start-up entry that lasts, install it: npm install -g @getstackrun/cli, then run this again.\n`);
    const answer = await confirmYes('Type "yes" to turn it on: ', { ...options.confirm, yes: yes || options.confirm?.yes });
    if (answer.needsTerminal) throw new Error('Nothing was installed: turning the watcher on needs you to type "yes" at a terminal, or --yes.');
    if (!answer.ok) throw new Error('Nothing was installed.');

    const installed: InstalledEntry[] = [];
    const startup = installStartup(env);
    installed.push(startup.entry, ...addInstructionBlocks(paths.home));
    writeConfig(paths, { version: 1, folders: chosen, machine_label: machineLabel, installed, platform: env.platform });
    if (startup.manualStep) out(startup.manualStep);
    if (!startup.startedBySystem && !runningWatcher(paths, options.processes)) (options.spawnWatcher ?? spawnDetached)(env.nodePath, env.entry);
    out(`The watcher is on. See it with: ${invokeHint('watch status')}`);
    return;
  }

  if (sub === 'off') {
    const purge = takeSwitch(args, '--purge');
    const config = readConfig(paths);
    const stopped = await stopWatcher(paths, options.processes);
    const env = installEnv(paths, options);
    for (const entry of config?.installed ?? []) {
      if (entry.kind === 'startup') removeStartup(env, entry);
      else removeInstructionBlock(entry);
    }
    if (config) writeConfig(paths, { ...config, installed: [] });
    if (purge) rmSync(paths.workDir, { recursive: true, force: true });
    out(`${stopped ? 'Stopped the watcher. ' : 'No watcher was running. '}Removed the start-up entry and the instruction blocks.${purge ? ' Deleted what it remembered.' : ` What it remembers is kept; ${invokeHint('watch off --purge')} deletes it.`}`);
    return;
  }

  if (sub === 'folders') {
    const action = args.shift();
    const config = readConfig(paths);
    if (!action) {
      if (json) return printJson({ folders: config?.folders ?? [] });
      out(config?.folders.length ? config.folders.join('\n') : 'No folders are followed.');
      return;
    }
    if (!config) throw new Error(`Turn the watcher on first: ${invokeHint('watch on --folder <path>')}`);
    const path = args.shift();
    if (!path) throw new Error(`Invalid input: folders ${action} needs a path`);
    if (action === 'add') {
      const folder = realFolder(path);
      writeConfig(paths, { ...config, folders: [...new Set([...config.folders, folder])] });
      out(`Now following ${folder}.`);
      return;
    }
    if (action === 'remove') {
      const folder = existsSync(resolve(path)) ? realFolder(path) : resolve(path);
      const folders = config.folders.filter((candidate) => candidate !== folder && candidate !== resolve(path));
      if (folders.length === config.folders.length) throw new Error(`${path} is not a followed folder.`);
      writeConfig(paths, { ...config, folders });
      out(`No longer following ${folder}.`);
      return;
    }
    throw new Error('Invalid input: folders takes add <path> or remove <path>');
  }

  if (sub === 'status') {
    const config = readConfig(paths);
    const state = readWatcherState(paths);
    const pid = runningWatcher(paths, options.processes);
    const sessions = Object.values(state.sessions).map((session) => ({
      session: `${session.client}:${session.client_session_id.slice(0, 8)}`,
      state_writes: session.state_writes,
      last_state_at: session.last_state_at,
      transcript_parts_uploaded: session.uploaded.length,
      last_upload_at: session.last_upload_at,
    }));
    if (json) return printJson({ running: pid !== null, pid, folders: config?.folders ?? [], machine_label: config?.machine_label ?? null, sessions, last_error: state.last_error });
    out(pid !== null ? `The watcher is running (pid ${pid}).` : 'The watcher is not running.');
    out(config ? `Machine label: ${config.machine_label}\nFolders:\n${config.folders.map((folder) => `  ${folder}`).join('\n') || '  none'}` : `Not turned on: ${invokeHint('watch on --folder <path>')}`);
    out(`Last pass: ${when(state.last_run_at)}`);
    for (const session of sessions) out(`  ${session.session}: ${session.state_writes} state writes, last ${when(session.last_state_at)}; ${session.transcript_parts_uploaded} transcript parts, last upload ${when(session.last_upload_at)}`);
    out(state.last_error ? `Last error: ${state.last_error.code} at ${when(state.last_error.at)}${state.last_error.code === 'auth' || state.last_error.code === 'invalid_grant' || state.last_error.code === 'not_signed_in' ? `. Sign in again with ${invokeHint('auth login')}, then ${invokeHint('watch on')}.` : ''}` : 'Last error: none');
    return;
  }

  if (sub === 'run') {
    await runWatcher(paths, options);
    return;
  }

  throw new Error('Invalid input: watch takes on, off, status, folders or run');
}

/** The loop. One instance per machine; the sign-in is renewed through one in-memory token source. */
export async function runWatcher(paths: WorkPaths, options: WatchOptions = {}): Promise<void> {
  if (!readConfig(paths)) throw new Error(`The watcher is not turned on: ${invokeHint('watch on --folder <path>')}`);
  if (!claimPid(paths, options.processes)) {
    stderr.write('The watcher is already running.\n');
    return;
  }
  const tokens = new TokenSource({ stackDir: paths.stackDir, apiUrl: API_URL });
  const api = fetchApi(tokens, API_URL);
  const state = readWatcherState(paths);
  const watcher = new Watcher({ paths, api, uploader: sdkUploader(tokens, API_URL, api), state });
  const controller = new AbortController();
  const stop = (): void => controller.abort();
  process.once('SIGINT', stop);
  process.once('SIGTERM', stop);
  try {
    await watcher.run(controller.signal);
  } finally {
    writeWatcherState(paths, state);
    releasePid(paths);
    process.off('SIGINT', stop);
    process.off('SIGTERM', stop);
  }
  if (watcher.fatal) stderr.write(`The watcher stopped: ${watcher.fatal}. Sign in again with ${invokeHint('auth login')}.\n`);
}

export type { WatchConfig };
