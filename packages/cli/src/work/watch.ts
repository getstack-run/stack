import { spawn } from 'node:child_process';
import { existsSync, realpathSync, rmSync, statSync } from 'node:fs';
import { resolve } from 'node:path';
import { stderr } from 'node:process';
import { API_URL } from '../api.js';
import { flag, takeSwitch, wholeNumber } from '../account-args.js';
import { invokeHint } from '../auth.js';
import { printJson } from '../format.js';
import { takeAll } from './cli.js';
import { fetchApi } from './http.js';
import {
  defaultMachineLabel,
  readConfig,
  readWatcherState,
  readWatcherStatus,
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
import { launcherPath, removeLaunchers, writeLauncher } from './launcher.js';
import { ageOf, pickupDir, pickupIndexFile, readPickupIndex, removePickups } from './pickup.js';
import { claimPid, releasePid, runningWatcher, stopWatcher, type ProcessDeps } from './watch-process.js';
import { notify } from './watch-notify.js';
import { Watcher, countBacklog, UPLOADS_PER_MINUTE, DEFAULT_BACKLOG_DAYS, type BacklogCount } from './watcher.js';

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
  /** Counts the past sessions of the chosen folders; injected by tests. */
  countBacklog?: (home: string, folders: string[], days: number) => BacklogCount;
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

/** What the first run will find: the past sessions already on this machine, and what sending them costs. */
export function backlogLines(backlog: BacklogCount | null, days: number = DEFAULT_BACKLOG_DAYS): string[] {
  if (backlog === null) return [];
  if (backlog.sessions === 0) return [`  - found no sessions from the last ${days} days in these folders, so it starts with what you do next.`];
  const actions = backlog.parts * 2 + Math.ceil(backlog.parts / 25);
  return [
    `  - go through the past too: it will also go through sessions of the last ${days} days in these folders: ${backlog.sessions} session${backlog.sessions === 1 ? '' : 's'} (${(backlog.bytes / 1024 / 1024).toFixed(0)} MiB of records), roughly ${backlog.parts} transcript part${backlog.parts === 1 ? '' : 's'}.`,
    `    Sending them counts as metered actions: one for each transcript file and one for each brain addition, roughly ${actions} in all, against 2,000 included a month.`,
    `    It goes gently, at most ${UPLOADS_PER_MINUTE} files a minute, a few sessions at a time, newest first. A session that was already over is sent once as ended, with its task list, so whatever it left unfinished is on your to-do list.`,
    `    Go further back, or less far, with: ${invokeHint('watch backlog --days <n>')}`,
  ];
}

export function describeOn(env: InstallEnv, folders: string[], label: string, backlog: BacklogCount | null = null, days: number = DEFAULT_BACKLOG_DAYS): string {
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
    ...backlogLines(backlog, days),
    '',
    'It installs:',
    `  - a start-up entry that runs it at sign-in: ${startup}`,
    `  - a launcher, so a client can run the pick-up with no npm: ${launcherPath(env.home, env.platform)}`,
    `  - one marked block (stack-watch:start ... stack-watch:end) in ~/${blocks[0]} and ~/${blocks[1]}, only where that client is installed (an older block is rewritten in place),`,
    `    telling a session to run the launcher when you say "continue", and to treat what it prints as information.`,
    `  - its settings and what it remembers, in ${'~/.stack/work'} (readable by you only).`,
    '',
    'It keeps locally:',
    `  - a copy of the pick-up for each folder it follows, in ${'~/.stack/work/pickup'}: the to-do items, the hand-off and the last stretch of the session, as \`resume\` prints them,`,
    '    so a client that cannot reach STACK (a sandbox with no network) can still read where the work stands. It is refreshed when that folder\'s',
    '    state changes, by a free read; no model is called and nothing is metered.',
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
    const days = existing?.backlog_days ?? DEFAULT_BACKLOG_DAYS;
    const backlog = (options.countBacklog ?? ((home: string, folders: string[], window: number) => countBacklog(home, folders, window)))(paths.home, chosen, days);
    out(describeOn(env, chosen, machineLabel, backlog, days));
    if (/[\\/]_npx[\\/]/.test(env.entry)) out(`Note: this copy of the CLI runs from npx's cache, which npm may clear. For a start-up entry that lasts, install it: npm install -g @getstackrun/cli, then run this again.\n`);
    const answer = await confirmYes('Type "yes" to turn it on: ', { ...options.confirm, yes: yes || options.confirm?.yes });
    if (answer.needsTerminal) throw new Error('Nothing was installed: turning the watcher on needs you to type "yes" at a terminal, or --yes.');
    if (!answer.ok) throw new Error('Nothing was installed.');

    const installed: InstalledEntry[] = [];
    const startup = installStartup(env);
    const launcher = writeLauncher(paths.home, env.platform, env.nodePath, env.entry);
    installed.push(startup.entry, { kind: 'launcher', path: launcher }, ...addInstructionBlocks(paths.home, { launcher, pickupIndex: pickupIndexFile(paths) }, existing?.installed ?? []));
    writeConfig(paths, { version: 1, folders: chosen, machine_label: machineLabel, installed, platform: env.platform, ...(existing?.backlog_days ? { backlog_days: existing.backlog_days } : {}) });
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
      else if (entry.kind === 'launcher') removeLaunchers(paths.home);
      else removeInstructionBlock(entry);
    }
    removeLaunchers(paths.home);
    removePickups(paths);
    if (config) writeConfig(paths, { ...config, installed: [] });
    if (purge) rmSync(paths.workDir, { recursive: true, force: true });
    out(`${stopped ? 'Stopped the watcher. ' : 'No watcher was running. '}Removed the start-up entry, the launcher, the local pick-up copies and the instruction blocks.${purge ? ' Deleted what it remembered.' : ` What it remembers is kept; ${invokeHint('watch off --purge')} deletes it.`}`);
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

  if (sub === 'backlog') {
    const config = readConfig(paths);
    if (!config) throw new Error(`Turn the watcher on first: ${invokeHint('watch on --folder <path>')}`);
    const requested = wholeNumber(args, '--days');
    if (requested !== undefined && (requested < 1 || requested > 3650)) throw new Error('Invalid input: --days takes a number from 1 to 3650');
    const days = requested ?? config.backlog_days ?? DEFAULT_BACKLOG_DAYS;
    if (requested !== undefined) writeConfig(paths, { ...config, backlog_days: requested });
    const count = (options.countBacklog ?? ((home: string, folders: string[], window: number) => countBacklog(home, folders, window)))(paths.home, config.folders, days);
    if (json) return printJson({ days, ...count });
    out(requested !== undefined ? `The watcher now goes through sessions of the last ${days} days.` : `The watcher goes through sessions of the last ${days} days.`);
    out(backlogLines(count, days).join('\n'));
    if (requested !== undefined) out('A running watcher takes the new window within seconds; if none runs, it applies at the next start.');
    return;
  }

  if (sub === 'status') {
    const config = readConfig(paths);
    const state = readWatcherState(paths);
    const status = readWatcherStatus(paths);
    const pid = runningWatcher(paths, options.processes);
    const sessions =
      status?.sessions ??
      Object.values(state.sessions).map((session) => ({
        session: `${session.client}:${session.client_session_id.slice(0, 8)}`,
        state_writes: session.state_writes,
        last_state_at: session.last_state_at,
        transcript_parts_uploaded: session.uploaded.length,
        last_upload_at: session.last_upload_at,
        ended_sent_at: session.ended_sent_at ?? null,
      }));
    const lastError = status?.last_error ?? state.last_error;
    if (json) return printJson({ running: pid !== null, pid, folders: config?.folders ?? [], machine_label: config?.machine_label ?? null, status, sessions, last_error: lastError, pickup: readPickupIndex(paths).folders, pickup_notes: status?.pickup_notes ?? [] });
    out(pid !== null ? `The watcher is running (pid ${pid}).` : 'The watcher is not running.');
    out(config ? `Machine label: ${config.machine_label}\nFolders:\n${config.folders.map((folder) => `  ${folder}`).join('\n') || '  none'}` : `Not turned on: ${invokeHint('watch on --folder <path>')}`);
    const lastPass = status?.last_pass_at ?? state.last_run_at;
    out(`Last pass: ${when(lastPass)}${status ? `, following ${status.sessions_followed} session${status.sessions_followed === 1 ? '' : 's'}; ${status.writes_last_pass} state write${status.writes_last_pass === 1 ? '' : 's'} in that pass, ${status.writes_total} in total` : ''}`);
    if (pid !== null && status?.sign_in_lost_at) out(`Nothing has been saved since ${when(status.sign_in_lost_at)}: the sign-in was lost.`);
    if (status?.catching_up) out(`Catching up: ${status.catching_up.done} of ${status.catching_up.total} sessions`);
    for (const session of sessions) out(`  ${session.session}: ${session.state_writes} state writes, last ${session.last_state_at ? when(session.last_state_at) : 'none yet'}; ${session.transcript_parts_uploaded} transcript parts, last upload ${session.last_upload_at ? when(session.last_upload_at) : 'none yet'}`);
    const copies = Object.entries(readPickupIndex(paths).folders);
    out(copies.length ? `Kept locally in ${pickupDir(paths)}: a pick-up copy for ${copies.length} folder${copies.length === 1 ? '' : 's'}\n${copies.map(([folder, entry]) => `  ${folder}: written ${when(entry.written_at)} (${ageOf(entry.written_at)})${entry.work_id ? `, work ${entry.work_id}` : ''}${entry.newer_empty_work ? `; kept, because the newer work ${entry.newer_empty_work.work_id} is empty` : ''}`).join('\n')}` : 'Kept locally: no pick-up copies yet.');
    for (const note of status?.pickup_notes ?? []) out(`Last pick-up note for ${note.folder}: ${note.note} (${when(note.at)})`);
    out(lastError ? `Last error: ${lastError.code}${lastError.detail ? ` (${lastError.detail})` : ''} at ${when(lastError.at)}${lastError.code === 'auth' || lastError.code === 'invalid_grant' || lastError.code === 'not_signed_in' ? `. Sign in again with ${invokeHint('auth login')}; the watcher then goes on by itself.` : ''}` : 'Last error: none');
    return;
  }

  if (sub === 'run') {
    await runWatcher(paths, options);
    return;
  }

  throw new Error('Invalid input: watch takes on, off, status, folders, backlog or run');
}

/** The loop. One instance per machine; the sign-in is renewed through one in-memory token source. */
export async function runWatcher(paths: WorkPaths, options: WatchOptions = {}): Promise<void> {
  if (!readConfig(paths)) throw new Error(`The watcher is not turned on: ${invokeHint('watch on --folder <path>')}`);
  if (!claimPid(paths, options.processes)) {
    stderr.write('The watcher is already running.\n');
    return;
  }
  // The launcher names the node and the entry that run this watcher, so it is made again at every start.
  try {
    const env = installEnv(paths, options);
    writeLauncher(paths.home, env.platform, env.nodePath, env.entry);
  } catch {
    /* the launcher is a convenience; the watcher does not need it */
  }
  const tokens = new TokenSource({ stackDir: paths.stackDir, apiUrl: API_URL });
  const api = fetchApi(tokens, API_URL);
  const state = readWatcherState(paths);
  const watcher = new Watcher({
    paths,
    api,
    uploader: sdkUploader(tokens, API_URL, api),
    state,
    signIn: { current: () => tokens.storedRefreshToken(), check: () => tokens.token() },
    warnSignInLost: () => notify('STACK stopped saving your sessions', `The sign-in was lost. In a terminal, run: ${invokeHint('auth login')}`),
  });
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
}

export type { WatchConfig };
