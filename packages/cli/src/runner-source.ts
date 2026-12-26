// STACK's own code on the runner's machine and the builder's finished change back to STACK (the runner's own README, "STACK's
// code"). With `--ship-source` the runner keeps a bare mirror of main beside its run folders, refreshes it right before each run
// that has a unit, and the box's clone is made from it (run-boxed.sh, RUNNER_REPO). After a run that ended done, the commits the
// box left in work.bundle are read here and sent to STACK as files; STACK makes the commit itself.
//
// Security decisions (each fails closed):
//   - The GitHub token that reads the repository lives in this process's memory only, for the one fetch: it reaches git through
//     GIT_CONFIG_COUNT/KEY/VALUE in the fetch's own environment, as an Authorization header for https://github.com/ alone. It is
//     never in an argument, a file, a remote URL, git's configuration on disk, a log line or an error text (git's own words are
//     scrubbed of it before they are kept), and it never reaches the box: the box's environment is made elsewhere and the box
//     sees only its run folder.
//   - Every git process here gets an environment of its own: no system or user configuration (GIT_CONFIG_NOSYSTEM, an empty
//     GIT_CONFIG_GLOBAL), no prompt, no askpass, no credential helper, no proxy, no redirect, no hooks, and only the one protocol
//     it needs (https for the fetch, file for the bundle).
//   - work.bundle is hostile input. It is read without following a link, at most BUNDLE_BYTES_MAX, copied into a folder only the
//     runner can write, and fetched into a throwaway bare repository with every object checked (fsck), hooks off, no checkout and
//     a time limit. The base objects come from the mirror (alternates), which the throwaway repository never writes to.
//   - The base is what the runner cloned (the mirror's main when it was refreshed), never what the box says. Only the run's own
//     branch is read, and its head must descend from the base.
//   - Only plain files are sent: a link, a submodule, a path that is not plain, a path STACK refuses (the same list as STACK's
//     change builder) and anything over the limits are refused here, before anything is sent, so the refusal names what is wrong.

import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { closeSync, constants as fsConstants, fstatSync, mkdirSync, openSync, readdirSync, readSync, rmSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

/** The repository the runner builds, and where its main is fetched from. */
export const SHIP_SOURCE_REPOSITORY = 'getstack-run/stack-cloud';
export const SHIP_SOURCE_URL = `https://github.com/${SHIP_SOURCE_REPOSITORY}.git`;
export const SHIP_SOURCE_BRANCH = 'main';

/** STACK's limits on a change (its change builder checks them again). */
export const CHANGE_FILES_MAX = 200;
export const CHANGE_FILE_BYTES_MAX = 1024 * 1024;
export const CHANGE_BYTES_MAX = 5 * 1024 * 1024;
const PATH_CHARS_MAX = 400;
/** The largest work.bundle that is read at all. */
export const BUNDLE_BYTES_MAX = 100 * 1024 * 1024;

const FETCH_TIMEOUT_MS = 15 * 60_000;
const BUNDLE_TIMEOUT_MS = 2 * 60_000;
const GIT_TIMEOUT_MS = 60_000;
/** The most a git command's output may be before it is stopped. */
const GIT_OUTPUT_MAX = 8 * 1024 * 1024;

const SHA = /^[0-9a-f]{40}$/;
/** A GitHub installation token: letters, digits and a few marks, so it cannot break the header it goes in. As long as STACK's API takes one. */
const TOKEN = /^[A-Za-z0-9_.-]{20,4096}$/;
const PLAIN_PATH = /^[A-Za-z0-9 !#$&'()+,\-./=@[\]^_`{}~]+$/;
const REFUSED_NAMES: ReadonlySet<string> = new Set([
  '.git', '.github', '.githooks', '.gitmodules', '.gitattributes', '.mcp.json', '.gemini', '.codex', '.cursor', '.vscode', '.npmrc', 'claude.md', 'agents.md',
]);

export type ChangeFile = { path: string; mode: '100644' | '100755'; content: string } | { path: string; deleted: true };

export interface SourceToken {
  token: string;
  expires_at?: string;
  repository?: string;
}

/** The result of one git command. */
export interface GitResult {
  code: number | null;
  stdout: Buffer;
  stderr: string;
  /** Killed at its time limit or for too much output. */
  stopped: string | null;
}

export interface GitCall {
  args: string[];
  env: Record<string, string>;
  cwd: string;
  timeoutMs: number;
  maxOutput: number;
  input?: string;
}

/** Runs git; tests swap it to watch every call. */
export type GitRunner = (call: GitCall) => Promise<GitResult>;

export const runGit: GitRunner = (call) =>
  new Promise((done) => {
    const child = spawn('git', call.args, { cwd: call.cwd, env: call.env, stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true });
    const out: Buffer[] = [];
    let outBytes = 0;
    let err = '';
    let stopped: string | null = null;
    const stop = (why: string): void => {
      if (stopped === null) stopped = why;
      child.kill('SIGKILL');
    };
    const timer = setTimeout(() => stop(`did not finish in ${Math.round(call.timeoutMs / 1000)} seconds`), call.timeoutMs);
    child.stdout.on('data', (chunk: Buffer) => {
      outBytes += chunk.length;
      if (outBytes > call.maxOutput) stop('wrote more than it may');
      else out.push(chunk);
    });
    child.stderr.on('data', (chunk: Buffer) => {
      if (err.length < 16_384) err += chunk.toString('utf8');
    });
    child.stdin.on('error', () => undefined);
    child.stdin.end(call.input ?? '');
    child.once('error', (error) => {
      clearTimeout(timer);
      done({ code: null, stdout: Buffer.alloc(0), stderr: error.message, stopped });
    });
    child.once('close', (code) => {
      clearTimeout(timer);
      done({ code, stdout: Buffer.concat(out), stderr: err, stopped });
    });
  });

/** What can be told of git's own words: one line, clipped, with every secret given taken out. */
function gitWords(result: GitResult, secrets: readonly string[] = []): string {
  if (result.stopped) return result.stopped;
  let text = result.stderr;
  for (const secret of secrets) if (secret) text = text.split(secret).join('[redacted]');
  text = text.replace(/[\p{Cc}\s]+/gu, ' ').trim();
  return text.length > 300 ? `${text.slice(0, 299)}…` : text || `exit ${result.code}`;
}

/** The branch the box's entrypoint makes for a wake (its branchName). */
export function runBranchName(wakeId: string): string {
  const wake = (wakeId || 'run').replace(/[^A-Za-z0-9_-]/g, '-').slice(0, 80);
  return `runner/${wake}`;
}

/** Whether a path is one no agent's change may touch, whatever its letter case (STACK's change builder, refusedPath). Pure. */
export function refusedPath(path: string): boolean {
  const names = path.toLowerCase().split('/');
  if (names.some((name) => REFUSED_NAMES.has(name))) return true;
  return names.some((name, at) => name === '.claude' && (/^settings.*\.json$/.test(names[at + 1] ?? '') || names[at + 1] === 'hooks' || at === names.length - 1));
}

/** Whether a path names one file inside the repository, the same one on every system (STACK's change builder, plainPath). Pure. */
export function plainPath(path: string): boolean {
  if (path.length === 0 || path.length > PATH_CHARS_MAX || !PLAIN_PATH.test(path)) return false;
  return path.split('/').every((name) => name !== '' && name !== '.' && name !== '..' && !name.endsWith('.') && !name.endsWith(' ') && !name.startsWith(' '));
}

/** Where the runner keeps its mirror and its throwaway repositories, in its own work folder. */
export interface SourcePlaces {
  root: string;
  mirror: string;
  /** An empty folder: core.hooksPath of every git process here. */
  noHooks: string;
  /** An empty file: GIT_CONFIG_GLOBAL of every git process here. */
  emptyConfig: string;
}

export function sourcePlaces(workDir: string): SourcePlaces {
  const root = resolve(workDir, '.ship-source');
  return { root, mirror: join(root, 'stack-cloud.git'), noHooks: join(root, 'no-hooks'), emptyConfig: join(root, 'empty-gitconfig') };
}

function prepare(places: SourcePlaces): void {
  mkdirSync(places.root, { recursive: true, mode: 0o700 });
  mkdirSync(places.noHooks, { recursive: true, mode: 0o700 });
  writeFileSync(places.emptyConfig, '', { mode: 0o600 });
}

/** Throwaway repositories a runner that was killed while reading a change left behind (runs are one at a time). */
function removeLeftovers(places: SourcePlaces): void {
  for (const name of readdirSync(places.root)) {
    if (name.startsWith('hand-in-')) rmSync(join(places.root, name), { recursive: true, force: true });
  }
}

/** The environment of a git process here: nothing inherited but where programs are. */
function gitEnvironment(places: SourcePlaces, gitDir: string, protocol: 'https' | 'file', config: Array<[string, string]>, inherited: Record<string, string | undefined>): Record<string, string> {
  const all: Array<[string, string]> = [
    ['credential.helper', ''],
    ['core.askPass', ''],
    ['core.hooksPath', places.noHooks],
    ['core.fsmonitor', 'false'],
    ['http.followRedirects', 'false'],
    ['http.sslVerify', 'true'],
    ['http.proxy', ''],
    ['protocol.allow', 'never'],
    [`protocol.${protocol}.allow`, 'always'],
    ['transfer.fsckObjects', 'true'],
    ['fetch.fsckObjects', 'true'],
    ['gc.auto', '0'],
    ['maintenance.auto', 'false'],
    ...config,
  ];
  const env: Record<string, string> = {
    PATH: inherited['PATH'] ?? inherited['Path'] ?? '/usr/bin:/bin',
    HOME: places.root,
    XDG_CONFIG_HOME: places.root,
    GIT_DIR: gitDir,
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_CONFIG_GLOBAL: places.emptyConfig,
    GIT_TERMINAL_PROMPT: '0',
    GIT_ASKPASS: '',
    SSH_ASKPASS: '',
    GCM_INTERACTIVE: 'never',
    GIT_ALLOW_PROTOCOL: protocol,
    GIT_PROTOCOL_FROM_USER: '0',
    GIT_NO_REPLACE_OBJECTS: '1',
    GIT_OPTIONAL_LOCKS: '0',
    LC_ALL: 'C',
    GIT_CONFIG_COUNT: String(all.length),
  };
  for (const name of ['SystemRoot', 'windir']) {
    const value = inherited[name];
    if (value) env[name] = value;
  }
  all.forEach(([key, value], index) => {
    env[`GIT_CONFIG_KEY_${index}`] = key;
    env[`GIT_CONFIG_VALUE_${index}`] = value;
  });
  return env;
}

export interface SourceOptions {
  workDir: string;
  /** The environment the runner was started with: only PATH (and Windows' system folder) is taken from it. */
  env: Record<string, string | undefined>;
  git?: GitRunner;
  /** Tests only: a local repository in place of GitHub, fetched over file://. */
  remote?: { url: string; protocol: 'file' };
}

export type RefreshResult = { ok: true; base: string; mirror: string } | { ok: false; reason: string };

/**
 * Brings the mirror's main up to GitHub's with the token, and answers the commit it now holds: the base of the next run. The
 * token is used for this one fetch and dropped.
 */
export async function refreshMirror(options: SourceOptions, grant: SourceToken): Promise<RefreshResult> {
  const git = options.git ?? runGit;
  const places = sourcePlaces(options.workDir);
  if (grant.repository !== undefined && grant.repository !== SHIP_SOURCE_REPOSITORY) return { ok: false, reason: 'STACK named another repository than the one the runner builds' };
  if (typeof grant.token !== 'string' || !TOKEN.test(grant.token)) return { ok: false, reason: 'STACK answered no usable token' };
  if (grant.expires_at !== undefined && !(Date.parse(grant.expires_at) > Date.now())) return { ok: false, reason: 'the token STACK answered has expired' };
  try {
    prepare(places);
    removeLeftovers(places);
  } catch (error) {
    return { ok: false, reason: `the mirror's folder cannot be made (${error instanceof Error ? error.message : String(error)})` };
  }
  const protocol = options.remote?.protocol ?? 'https';
  const url = options.remote?.url ?? SHIP_SOURCE_URL;
  const plain = gitEnvironment(places, places.mirror, protocol, [], options.env);
  const head = await git({ args: ['rev-parse', '--is-bare-repository'], env: plain, cwd: places.root, timeoutMs: GIT_TIMEOUT_MS, maxOutput: 1024 });
  if (head.code !== 0 || head.stdout.toString('utf8').trim() !== 'true') {
    rmSync(places.mirror, { recursive: true, force: true });
    const made = await git({ args: ['init', '--quiet', '--bare', '--initial-branch', SHIP_SOURCE_BRANCH, places.mirror], env: plain, cwd: places.root, timeoutMs: GIT_TIMEOUT_MS, maxOutput: 1024 });
    if (made.code !== 0) return { ok: false, reason: `the mirror cannot be made: ${gitWords(made)}` };
  }
  const basic = Buffer.from(`x-access-token:${grant.token}`, 'utf8').toString('base64');
  const withToken = gitEnvironment(places, places.mirror, protocol, [['http.https://github.com/.extraHeader', `Authorization: Basic ${basic}`]], options.env);
  const fetched = await git({
    args: ['fetch', '--quiet', '--no-tags', '--no-write-fetch-head', '--no-recurse-submodules', '--', url, `+refs/heads/${SHIP_SOURCE_BRANCH}:refs/heads/${SHIP_SOURCE_BRANCH}`],
    env: withToken,
    cwd: places.root,
    timeoutMs: FETCH_TIMEOUT_MS,
    maxOutput: 64 * 1024,
  });
  if (fetched.code !== 0) return { ok: false, reason: `main could not be fetched: ${gitWords(fetched, [grant.token, basic])}` };
  const base = await git({ args: ['rev-parse', '--verify', '--quiet', '--end-of-options', `refs/heads/${SHIP_SOURCE_BRANCH}^{commit}`], env: plain, cwd: places.root, timeoutMs: GIT_TIMEOUT_MS, maxOutput: 1024 });
  const sha = base.code === 0 ? base.stdout.toString('utf8').trim() : '';
  if (!SHA.test(sha)) return { ok: false, reason: 'the mirror holds no commit of main after the fetch' };
  return { ok: true, base: sha, mirror: places.mirror };
}

export type ReadChangeResult =
  | { ok: true; head: string; files: ChangeFile[]; otherBranches: number }
  /** `refused`: the change cannot be taken as it is (the builder's to fix); `broken`: the runner could not read it (try later). */
  | { ok: false; kind: 'refused' | 'broken'; reason: string };

interface DiffEntry {
  oldMode: string;
  newMode: string;
  newSha: string;
  status: string;
  path: string;
}

/** Reads `git diff-tree -r -z --raw` output: `:old new oldsha newsha status\0path\0` per file. */
function parseRaw(raw: Buffer): DiffEntry[] | null {
  const parts = raw.toString('latin1').split('\0');
  if (parts[parts.length - 1] === '') parts.pop();
  if (parts.length % 2 !== 0) return null;
  const entries: DiffEntry[] = [];
  for (let at = 0; at < parts.length; at += 2) {
    const head = /^:([0-7]{6}) ([0-7]{6}) ([0-9a-f]{40}) ([0-9a-f]{40}) ([A-Z])[0-9]*$/.exec(parts[at]!);
    if (!head) return null;
    // The path as bytes, read as UTF-8; anything that is not plain is refused by its check below.
    const path = Buffer.from(parts[at + 1]!, 'latin1').toString('utf8');
    entries.push({ oldMode: head[1]!, newMode: head[2]!, newSha: head[4]!, status: head[5]!, path });
  }
  return entries;
}

/** Copies the run's work.bundle into `into` without following a link; null with a reason when it is not one regular file of a size that is read. */
function copyBundle(from: string, into: string): { problem: string } | null {
  let fd: number;
  try {
    // No link is followed, and a pipe left in its place does not hold the runner up.
    fd = openSync(from, fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0) | (fsConstants.O_NONBLOCK ?? 0));
  } catch {
    return { problem: 'work.bundle cannot be opened as a file' };
  }
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile()) return { problem: 'work.bundle is not a regular file' };
    if (stat.size > BUNDLE_BYTES_MAX) return { problem: `work.bundle is larger than ${BUNDLE_BYTES_MAX / 1024 / 1024} MiB` };
    const out = openSync(into, 'wx', 0o600);
    try {
      const chunk = Buffer.alloc(1024 * 1024);
      let total = 0;
      for (;;) {
        const read = readSync(fd, chunk, 0, chunk.length, null);
        if (read === 0) break;
        total += read;
        if (total > BUNDLE_BYTES_MAX) return { problem: `work.bundle is larger than ${BUNDLE_BYTES_MAX / 1024 / 1024} MiB` };
        writeFileSync(out, chunk.subarray(0, read));
      }
    } finally {
      closeSync(out);
    }
    return null;
  } finally {
    closeSync(fd);
  }
}

/**
 * The change a run left: the files that differ between `base` (what the runner cloned) and the head of the run's own branch in
 * `bundlePath`, read in a throwaway repository that borrows the mirror's objects. The throwaway folder is deleted before this returns.
 */
export async function readBundledChange(options: SourceOptions & { bundlePath: string; base: string; branch: string }): Promise<ReadChangeResult> {
  const git = options.git ?? runGit;
  const places = sourcePlaces(options.workDir);
  if (!SHA.test(options.base)) return { ok: false, kind: 'broken', reason: 'the runner holds no base commit for the run' };
  if (!/^runner\/[A-Za-z0-9_-]{1,80}$/.test(options.branch)) return { ok: false, kind: 'broken', reason: 'the run has no branch name the runner can read' };
  const scratch = join(places.root, `hand-in-${randomBytes(8).toString('hex')}`);
  try {
    prepare(places);
    mkdirSync(scratch, { mode: 0o700 });
  } catch (error) {
    return { ok: false, kind: 'broken', reason: `no folder to read the change in (${error instanceof Error ? error.message : String(error)})` };
  }
  try {
    const bundle = join(scratch, 'work.bundle');
    const copied = copyBundle(options.bundlePath, bundle);
    if (copied) return { ok: false, kind: 'refused', reason: copied.problem };
    const repo = join(scratch, 'repo.git');
    const env = gitEnvironment(places, repo, 'file', [], options.env);
    const run = (args: string[], extra: Partial<GitCall> = {}): Promise<GitResult> => git({ args, env, cwd: scratch, timeoutMs: GIT_TIMEOUT_MS, maxOutput: GIT_OUTPUT_MAX, ...extra });

    const made = await run(['init', '--quiet', '--bare', repo]);
    if (made.code !== 0) return { ok: false, kind: 'broken', reason: `no throwaway repository: ${gitWords(made)}` };
    // The base's objects are read from the mirror; nothing is written there.
    mkdirSync(join(repo, 'objects', 'info'), { recursive: true });
    writeFileSync(join(repo, 'objects', 'info', 'alternates'), `${join(places.mirror, 'objects')}\n`, { mode: 0o600 });
    const hasBase = await run(['cat-file', '-e', `${options.base}^{commit}`]);
    if (hasBase.code !== 0) return { ok: false, kind: 'broken', reason: 'the mirror no longer holds the commit the run started from' };

    const fetched = await run(['fetch', '--quiet', '--no-tags', '--no-write-fetch-head', '--no-recurse-submodules', '--', bundle, '+refs/heads/*:refs/bundle/*'], { timeoutMs: BUNDLE_TIMEOUT_MS, maxOutput: 64 * 1024 });
    if (fetched.stopped) return { ok: false, kind: 'broken', reason: `work.bundle could not be read: ${gitWords(fetched)}` };
    if (fetched.code !== 0) return { ok: false, kind: 'refused', reason: `work.bundle could not be read as a clean git bundle: ${gitWords(fetched)}` };

    const refs = await run(['for-each-ref', '--format=%(refname)', 'refs/bundle/']);
    if (refs.code !== 0) return { ok: false, kind: 'broken', reason: `the bundle's branches cannot be listed: ${gitWords(refs)}` };
    const names = refs.stdout.toString('utf8').split('\n').filter(Boolean);
    // The box bundles its branches (refs/heads/...), fetched here under refs/bundle/.
    const found = `refs/bundle/${options.branch}`;
    if (!names.includes(found)) return { ok: false, kind: 'refused', reason: `work.bundle holds no branch ${options.branch}: only the run's own branch is handed in, so commit the work there` };
    const otherBranches = names.length - 1;

    const head = await run(['rev-parse', '--verify', '--quiet', '--end-of-options', `${found}^{commit}`]);
    const headSha = head.code === 0 ? head.stdout.toString('utf8').trim() : '';
    if (!SHA.test(headSha)) return { ok: false, kind: 'refused', reason: `the branch ${options.branch} in work.bundle is not a commit` };
    if (headSha === options.base) return { ok: false, kind: 'refused', reason: `the branch ${options.branch} has no commit on top of main: nothing was committed there` };
    const ancestor = await run(['merge-base', '--is-ancestor', options.base, headSha]);
    if (ancestor.code === 1) return { ok: false, kind: 'refused', reason: `the branch ${options.branch} does not start from the commit of main the run was given: start from main, never from an earlier commit` };
    if (ancestor.code !== 0) return { ok: false, kind: 'broken', reason: `the branch's history cannot be read: ${gitWords(ancestor)}` };

    const diff = await run(['diff-tree', '-r', '-z', '--raw', '--no-abbrev', '--no-renames', '--no-ext-diff', '--no-textconv', '--ignore-submodules=none', options.base, headSha]);
    if (diff.stopped) return { ok: false, kind: 'refused', reason: `the change touches more than ${CHANGE_FILES_MAX} files; split the unit` };
    if (diff.code !== 0) return { ok: false, kind: 'broken', reason: `the change cannot be read: ${gitWords(diff)}` };
    const entries = parseRaw(diff.stdout);
    if (entries === null) return { ok: false, kind: 'refused', reason: 'the change cannot be read as a list of files' };
    if (entries.length === 0) return { ok: false, kind: 'refused', reason: 'the change changes nothing on main' };
    if (entries.length > CHANGE_FILES_MAX) return { ok: false, kind: 'refused', reason: `the change touches ${entries.length} files; at most ${CHANGE_FILES_MAX} are taken. Split the unit.` };

    const seen = new Set<string>();
    const wanted: DiffEntry[] = [];
    for (const entry of entries) {
      const shown = JSON.stringify(entry.path.slice(0, 120));
      if (!plainPath(entry.path)) return { ok: false, kind: 'refused', reason: `${shown} is not a plain path inside the repository` };
      if (refusedPath(entry.path)) return { ok: false, kind: 'refused', reason: `${entry.path} may not be changed by an agent; a person changes it` };
      const folded = entry.path.toLowerCase();
      if (seen.has(folded)) return { ok: false, kind: 'refused', reason: `${entry.path} is in the change twice, or once more in another letter case` };
      seen.add(folded);
      for (const mode of [entry.oldMode, entry.newMode]) {
        if (mode === '120000') return { ok: false, kind: 'refused', reason: `${entry.path} is a symbolic link; only plain files are taken` };
        if (mode === '160000') return { ok: false, kind: 'refused', reason: `${entry.path} is a submodule; only plain files are taken` };
      }
      if (!['A', 'M', 'D', 'T'].includes(entry.status)) return { ok: false, kind: 'refused', reason: `${entry.path} changed in a way that is not taken (${entry.status})` };
      if (entry.status === 'D') {
        if (entry.newMode !== '000000') return { ok: false, kind: 'refused', reason: `${entry.path} cannot be read as deleted` };
        continue;
      }
      if (entry.newMode !== '100644' && entry.newMode !== '100755') return { ok: false, kind: 'refused', reason: `${entry.path} has the mode ${entry.newMode}; only plain files (100644, 100755) are taken` };
      wanted.push(entry);
    }

    // Sizes first, from one call, so an oversized file is refused before anything is read.
    const sizes = new Map<string, number>();
    if (wanted.length > 0) {
      const checked = await run(['cat-file', '--batch-check=%(objectname) %(objecttype) %(objectsize)'], { input: `${wanted.map((entry) => entry.newSha).join('\n')}\n` });
      if (checked.code !== 0) return { ok: false, kind: 'broken', reason: `the files' sizes cannot be read: ${gitWords(checked)}` };
      for (const line of checked.stdout.toString('utf8').split('\n')) {
        const parts = /^([0-9a-f]{40}) blob (\d+)$/.exec(line);
        if (parts) sizes.set(parts[1]!, Number.parseInt(parts[2]!, 10));
      }
    }
    let total = 0;
    for (const entry of wanted) {
      const size = sizes.get(entry.newSha);
      if (size === undefined) return { ok: false, kind: 'refused', reason: `${entry.path} is not a file the bundle holds` };
      if (size > CHANGE_FILE_BYTES_MAX) return { ok: false, kind: 'refused', reason: `${entry.path} is larger than ${CHANGE_FILE_BYTES_MAX / 1024 / 1024} MiB` };
      total += size;
      if (total > CHANGE_BYTES_MAX) return { ok: false, kind: 'refused', reason: `the change is larger than ${CHANGE_BYTES_MAX / 1024 / 1024} MiB; split the unit` };
    }

    const files: ChangeFile[] = [];
    for (const entry of entries) {
      if (entry.status === 'D') {
        files.push({ path: entry.path, deleted: true });
        continue;
      }
      const size = sizes.get(entry.newSha)!;
      const blob = await run(['cat-file', 'blob', entry.newSha], { maxOutput: size + 1 });
      if (blob.code !== 0 || blob.stdout.length !== size) return { ok: false, kind: 'broken', reason: `${entry.path} cannot be read from the bundle: ${gitWords(blob)}` };
      files.push({ path: entry.path, mode: entry.newMode as '100644' | '100755', content: blob.stdout.toString('base64') });
    }
    return { ok: true, head: headSha, files, otherBranches };
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}
