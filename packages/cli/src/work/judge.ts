import { spawn, execFileSync, type ChildProcess } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { api } from '../api.js';
import { runGit, type GitRunner } from './git.js';
import { approveCheckHash, approvedCheckHashes, type WorkPaths } from './local.js';
import { confirmYes, type ConfirmOptions } from './prompt.js';
import { SECRET_NAME, redact } from './redact.js';
import { checkHash } from './repository.js';
import { out, safe } from './render.js';

/**
 * The judge: `units hand-in` for a unit that has a check. It runs the check on this machine, in a clean worktree at the
 * commit, only if the command is the one a person signed (its hash equals the unit's) and, the first time on this
 * machine, only after the person has seen it and typed "yes". Nothing here asks a model anything.
 */

export interface UnitForJudge {
  id: string;
  key: string;
  check: string | null;
  check_sha256: string | null;
  signed: boolean;
}

export interface JudgeOptions {
  paths: WorkPaths;
  cwd: string;
  sessionId: string;
  commit?: string;
  confirm?: ConfirmOptions;
  git?: GitRunner;
  /** The longest a check may run (default 30 minutes). */
  timeoutMs?: number;
  env?: Record<string, string | undefined>;
  tempRoot?: string;
}

export const CHECK_TIMEOUT_MS = 30 * 60 * 1000;
export const OUTPUT_TAIL_BYTES = 4096;

export class JudgeRefusal extends Error {}

/** The environment a check runs in: the parent's, without any variable whose name says it holds a secret. */
export function checkEnvironment(env: Record<string, string | undefined>): Record<string, string> {
  const clean: Record<string, string> = {};
  for (const [name, value] of Object.entries(env)) {
    if (value !== undefined && !SECRET_NAME.test(name)) clean[name] = value;
  }
  return clean;
}

/** The last 4 KiB of an output, redacted, and never over 4 KiB after the redaction either. */
export function redactedTail(tail: Buffer): string {
  let text = redact(tail.toString('utf8').replace(/^�+/, ''));
  while (Buffer.byteLength(text, 'utf8') > OUTPUT_TAIL_BYTES) text = text.slice(Math.max(1, text.length - Math.floor(text.length * 0.9)));
  return text;
}

function killTree(child: ChildProcess): void {
  if (child.pid === undefined) return;
  try {
    if (process.platform === 'win32') execFileSync('taskkill', ['/PID', String(child.pid), '/T', '/F'], { stdio: 'ignore', windowsHide: true });
    else process.kill(-child.pid, 'SIGKILL');
  } catch {
    try {
      child.kill('SIGKILL');
    } catch {
      /* already gone */
    }
  }
}

export interface CheckRun {
  exitCode: number;
  outputSha256: string;
  tail: Buffer;
  timedOut: boolean;
  aborted: boolean;
}

/** Runs one command line with the shell in `cwd`, hashing all of its combined output and keeping the last 4 KiB. */
export function runCheck(command: string, cwd: string, env: Record<string, string>, timeoutMs: number): Promise<CheckRun> {
  return new Promise((resolveRun) => {
    const hash = createHash('sha256');
    let tail = Buffer.alloc(0);
    let timedOut = false;
    let aborted = false;
    const child = spawn(command, { shell: true, cwd, env, windowsHide: true, detached: process.platform !== 'win32', stdio: ['ignore', 'pipe', 'pipe'] });
    const take = (chunk: Buffer): void => {
      hash.update(chunk);
      tail = Buffer.concat([tail, chunk]);
      if (tail.length > OUTPUT_TAIL_BYTES * 2) tail = tail.subarray(tail.length - OUTPUT_TAIL_BYTES);
    };
    child.stdout?.on('data', take);
    child.stderr?.on('data', take);
    const timer = setTimeout(() => {
      timedOut = true;
      killTree(child);
    }, timeoutMs);
    const interrupt = (): void => {
      aborted = true;
      killTree(child);
    };
    process.once('SIGINT', interrupt);
    process.once('SIGTERM', interrupt);
    const finish = (code: number | null): void => {
      clearTimeout(timer);
      process.off('SIGINT', interrupt);
      process.off('SIGTERM', interrupt);
      const exitCode = code === null || timedOut || aborted ? -1 : Math.min(code, 255);
      resolveRun({ exitCode, outputSha256: hash.digest('hex'), tail: tail.subarray(Math.max(0, tail.length - OUTPUT_TAIL_BYTES)), timedOut, aborted });
    };
    child.on('error', () => finish(null));
    child.on('close', (code) => finish(code));
  });
}

export function describeCheck(unit: Pick<UnitForJudge, 'key' | 'check'>): string {
  return `Unit ${safe(unit.key)} will run this command on this machine, in a clean checkout of the commit:\n\n  ${safe(unit.check ?? '')}\n\nsha256 ${unit.check ? checkHash(unit.check) : ''}\n`;
}

/**
 * Hands a unit in. Returns the exit code: 0 when the check passed and the API accepted it, 1 when it ran and failed,
 * and throws `JudgeRefusal` for everything that stops before the check runs.
 */
export async function handInUnit(unit: UnitForJudge, options: JudgeOptions): Promise<number> {
  const git = options.git ?? runGit;

  if (unit.check === null) {
    await api('POST', `/v1/work/units/${encodeURIComponent(unit.id)}/hand-in`, { body: { session_id: options.sessionId, ...(options.commit ? { commit: options.commit } : {}) } });
    out(`Unit ${safe(unit.key)} has no check, so it now waits for a person to accept it or send it back.`);
    return 0;
  }

  const computed = checkHash(unit.check);
  if (unit.check_sha256 !== computed) {
    throw new JudgeRefusal(`Refused: the check text received hashes to ${computed}, not to the unit's ${unit.check_sha256 ?? 'none'}. Nothing was run.`);
  }
  if (!unit.signed) throw new JudgeRefusal('Refused: the unit is not signed, so its check is not one a person approved. Nothing was run.');

  if (!approvedCheckHashes(options.paths).has(computed)) {
    out(describeCheck(unit));
    const answer = await confirmYes('This check has not run on this machine before. Type "yes" to run it: ', options.confirm);
    if (answer.needsTerminal) throw new JudgeRefusal('Refused: this check has not run on this machine before, and a person has to see it and type "yes" at a terminal first. Nothing was run.');
    if (!answer.ok) throw new JudgeRefusal('Not run: the check was not approved.');
    approveCheckHash(options.paths, computed);
  }

  const top = git(options.cwd, ['rev-parse', '--show-toplevel'])?.trim();
  if (!top) throw new JudgeRefusal('Refused: this folder is not a git repository, so there is no commit to check.');
  let commit: string | undefined;
  if (options.commit) {
    commit = git(top, ['rev-parse', '--verify', '--quiet', `${options.commit}^{commit}`])?.trim();
    if (!commit) throw new JudgeRefusal(`Refused: ${safe(options.commit)} is not a commit in this repository.`);
  } else {
    const dirty = git(top, ['status', '--porcelain', '--untracked-files=no'])?.trim();
    if (dirty) throw new JudgeRefusal('Refused: tracked files have uncommitted changes, so HEAD is not what you wrote. Commit them, or name a commit with --commit.');
    commit = git(top, ['rev-parse', 'HEAD'])?.trim();
    if (!commit) throw new JudgeRefusal('Refused: the repository has no commit yet.');
  }

  const temp = mkdtempSync(join(options.tempRoot ?? tmpdir(), 'stack-check-'));
  const tree = join(temp, 'tree');
  let run: CheckRun;
  try {
    if (git(top, ['worktree', 'add', '--detach', tree, commit]) === null) throw new JudgeRefusal('Refused: a clean checkout of the commit could not be made.');
    out(`Running the check at ${commit.slice(0, 12)} ...`);
    run = await runCheck(unit.check, tree, checkEnvironment(options.env ?? process.env), options.timeoutMs ?? CHECK_TIMEOUT_MS);
  } finally {
    git(top, ['worktree', 'remove', '--force', tree]);
    rmSync(temp, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
    git(top, ['worktree', 'prune']);
  }
  if (run.aborted) throw new JudgeRefusal('Interrupted: the check was stopped and nothing was sent.');

  const tail = redactedTail(run.tail);
  const result = await api<{ unit: { state: string }; attempt: { outcome: string | null } | null }>('POST', `/v1/work/units/${encodeURIComponent(unit.id)}/hand-in`, {
    body: {
      session_id: options.sessionId,
      commit,
      check_result: { check_sha256: computed, exit_code: run.exitCode, output_sha256: run.outputSha256, output_tail: tail },
    },
  });
  const accepted = result.attempt?.outcome === 'accepted' || result.unit.state === 'completed';
  out(accepted ? `Accepted: the check passed at ${commit.slice(0, 12)}.` : `Rejected: the check ${run.timedOut ? 'ran out of time' : `exited with ${run.exitCode}`}; the unit stays with you.`);
  if (tail.trim()) out(`\nLast of the output:\n${tail}`);
  return accepted ? 0 : 1;
}
