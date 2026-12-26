import { spawn, spawnSync, type ChildProcess } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { chmodSync, closeSync, constants as fsConstants, fstatSync, linkSync, lstatSync, mkdirSync, openSync, readFileSync, readSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { hostname } from 'node:os';
import { join, resolve } from 'node:path';
import { stdout } from 'node:process';
import { flag, takeSwitch, wholeNumber } from './account-args.js';
import { invokeHint } from './auth.js';
import {
  agentApi,
  HeldPassport,
  loadAgentKey,
  passportPlanFor,
  refuseOtherCredentials,
  RunnerApiError,
  RunnerHaltError,
  type PassportPlan,
  type PassportPurpose,
  type RunnerApi,
  type RunnerCallOptions,
  type RunnerMethod,
} from './runner-auth.js';
import {
  chooseRun,
  DEFAULT_FALLBACK_MODEL,
  MODEL_NAME,
  claudeOnlyRoleIn,
  runScopes,
  runProvider,
  runProviders,
  modelUnavailable,
  parseRoleBudgets,
  parseRoleEfforts,
  parseRoleMap,
  readGatewayRefusals,
  roleValue,
  sameModelOnBedrock,
  ROLE_NAME,
  type GatewayRefusalFact,
  type RoleMap,
  type RunChoice,
  type RunnerAgent,
} from './runner-roles.js';
import { readBundledChange, refreshMirror, runBranchName, type ChangeFile, type GitRunner, type SourceToken } from './runner-source.js';
import { repoContext } from './work/git.js';
import { redact } from './work/redact.js';

// `runner`: turns an agent's wake-ups into runs of a command, on an always-on machine, with nobody starting them.
//
// It signs in with the agent's own key only (runner-auth.ts), and one runner serves one agent from one --work-dir (a lock
// file there says which process on which machine has it). It runs on Linux or macOS, in a container where the key file
// must stay out of the command's reach; it refuses to start on Windows. It waits by reading the agent's queue of open
// wakes at start and every --sweep-seconds, page by page; reading and acknowledging are free. For each wake, oldest first
// and one at a time, the free steps come first: the next unit of --unit-set with no check (a unit with a check is never
// taken: only a person's sign-in hands one in), then a look that the wake is still open. Only then does it open the run's
// own Passport (opening a Mission is a billed action) and acknowledge the wake exclusively (another caller that already
// has it makes this one give the unit back and move on), write brief.json into a fresh run folder and run --exec there.
// A wake that fails before it is acknowledged is tried again by the next sweeps; after its third failure it is
// acknowledged and a to-do item is opened for a person, so a stuck wake never costs an action every minute. The runner's
// own next wake-up that finds no unit to take is acknowledged without a run. While the command runs, a session state
// write every 5 minutes keeps the unit's 20-minute lease. At the end it reads result.json: a unit is handed in when the
// run is done, released as returned when the runner stopped it, and released as failed otherwise (STACK then rests it
// and, after five, shows it to a person). Only a run that ended done has its `next_wake` become a one-time wake-up of
// the agent (one that waits for a person's approval is kept in a file and sent again once STACK says it was approved);
// a failed or stopped run's next_wake is left out, so a failing command cannot keep waking itself.
//
// A Passport STACK calls revoked stops the runner for good: it writes .runner-<agent>.stopped.json, exits non-zero and
// refuses to start again until a person has looked and deleted that file.
//
// What the command gets: STACK_RUN_DIR, STACK_WAKE_ID, STACK_UNIT_ID, STACK_AGENT_ID, STACK_API_URL, STACK_PASSPORT and
// STACK_PASSPORT_FILE (kept current as the Passport is renewed). Every other STACK_ variable of the runner's own
// environment is left out, and the key file's path is never given. The command runs as the same user as the runner,
// so it is boxed (a container) where the key file must stay out of its reach.

const DEFAULT_SWEEP_SECONDS = 60;
const MIN_SWEEP_SECONDS = 15;
const DEFAULT_MAX_MINUTES = 60;
const MAX_MAX_MINUTES = 24 * 60;
const QUEUE_PAGE = 25;
const RESULT_MAX_BYTES = 64 * 1024;
/** A next wake-up sooner than this is not set: a runner that wakes itself every minute is a loop, not a schedule. */
const NEXT_WAKE_MIN_LEAD_MS = 10 * 60_000;
/** How many times a wake may fail before it is acknowledged and put in front of a person. */
export const WAKE_FAILURES_BEFORE_PERSON = 3;
/**
 * How many times a wake's run may be opened (a Mission of its own is a billed action) without the wake being taken, whatever went
 * wrong after: then it is put in front of a person. Bounds the bill of a wake whose acknowledgement keeps failing.
 */
export const WAKE_BILLED_ATTEMPTS_MAX = 3;
/** An empty or unreadable lock this old is left over from a runner that died while taking it; a younger one is being taken now. */
const LOCK_SETTLE_MS = 60_000;
/** The most wakes whose failures are remembered, and the most of the runner's own next wake-ups. */
const REMEMBERED_MAX = 200;
/** How late STACK still sets a one-time wake-up a person approved after its time. */
const NEXT_WAKE_LATE_GRACE_MS = 5 * 60_000;
/** How long a last release may take when the runner exits on a second signal. */
const LAST_RELEASE_MS = 3_000;
const TODO_TEXT_MAX = 2_000;
const RELEASE_REASON_MAX = 2_000;
const HAND_IN_NOTES_MAX = 4_000;
/** How many times a change is sent to STACK when it answers 503 or not at all. */
const HAND_IN_TRIES = 3;
const WAKE_TASK_MAX = 2_000;
/** The runner's own Mission, while it waits (a new one opens before it expires). */
const WAITING_MISSION_SECONDS = 24 * 3600;
const SESSION_CLIENT = 'other';
export const NEXT_WAKE_NAME = 'runner next wake';

export interface RunnerConfig {
  agentId: string;
  exec: string;
  unitSetId: string | null;
  sweepSeconds: number;
  maxMinutes: number;
  workDir: string;
  once: boolean;
  /** Who holds the lock: --instance-id, or this machine's name. Stable across restarts and unique per runner. */
  instanceId: string;
  /** --role: the role of the runner's unit set, when a run names none of its own (runner-roles.ts). */
  role?: string | null;
  /**
   * --ship-source: each run with a unit works on STACK's own main, from a mirror the runner refreshes right before the run, and
   * a done run's commits are sent to STACK as a change (runner-source.ts). Needs --unit-set.
   */
  shipSource?: boolean;
}

export interface RunnerTimings {
  /** How often the unit's lease is renewed while the command runs. */
  renewEveryMs: number;
  /** How soon a renewal that failed is tried again, once. */
  renewRetryMs: number;
  /** How often the run's Passport file is checked and rewritten when the Passport was renewed. */
  passportEveryMs: number;
  /** How long a stopped command has after SIGTERM before its whole process group gets SIGKILL. */
  killGraceMs: number;
  /** The run's time limit; --max-minutes when left out. */
  runLimitMs?: number;
  /** How long a change STACK answered 503 for (or did not answer) waits before it is looked at and sent again. */
  handInRetryMs: number;
}

const DEFAULT_TIMINGS: RunnerTimings = { renewEveryMs: 5 * 60_000, renewRetryMs: 30_000, passportEveryMs: 60_000, killGraceMs: 30_000, handInRetryMs: 30_000 };

/** Which repository the run's session is filed under on the work board. */
export interface RunnerRepository {
  key: string;
  label: string;
  branch: string | null;
  onDefaultBranch: boolean;
  linkedWorktree: boolean;
}

export interface RunnerDeps {
  api: RunnerApi;
  baseUrl: string;
  repository: RunnerRepository;
  log?: (line: string) => void;
  /** The environment the command's own is made from. */
  env?: Record<string, string | undefined>;
  timings?: Partial<RunnerTimings>;
  now?: () => number;
  /** Tests only: git, watched (runner-source.ts). */
  git?: GitRunner;
  /** Tests only: a local repository in place of GitHub for --ship-source. */
  shipSourceRemote?: { url: string; protocol: 'file' };
}

interface FlaggedText {
  text: string | null;
  flag: unknown;
}

export interface RunnerWake {
  id: string;
  source: string;
  schedule_id?: string | null;
  task: string;
  event: Record<string, unknown>;
  occurred_at?: string;
  sender_tags?: string[];
}

export interface RunnerUnit {
  id: string;
  set_id: string;
  key: string;
  task: FlaggedText;
  paths?: string[];
  check: string | null;
  check_sha256?: string | null;
}

interface NextUnitAnswer {
  status: string;
  unit?: RunnerUnit;
  earlier_attempts?: Array<{ outcome: string | null; reason: FlaggedText | null; started_at: string }>;
}

interface Session {
  name: string;
  sessionId: string;
  workId: string;
}

export interface RunResult {
  status: 'done' | 'failed';
  summary: string;
  next_wake?: { at: string; task: string };
  /** The model calls refused during the run, as the box's entrypoint wrote them (runner-roles.ts). */
  gateway_refusals?: GatewayRefusalFact[];
  /** The commits the run left in work.bundle, as the box's entrypoint counted them; absent when not known. */
  work_commits?: number;
  /** Claude Code stopped at its dollar cap (--max-budget-usd), as the box's entrypoint read it from Claude Code's own result. */
  budget_exceeded?: boolean;
  /** What Claude Code estimated the run cost, in dollars, as the box's entrypoint read it. */
  cost_usd?: number;
}

type Outcome = 'done' | 'failed' | 'timed_out' | 'stopped' | 'no_result' | 'bad_result' | 'not_started' | 'model_unavailable' | 'over_budget';

/** The words a release of a unit too big for its budget starts with; the brief's digest follows. */
const OVER_BUDGET_MARK = 'Too big for its budget';

/**
 * The digest of what a run of a unit was: its brief, its model and its dollar cap. A unit released as too big for its
 * budget is not run again until one of them changed: split or retagged (a new brief), or given another model or cap.
 */
export function budgetDigest(brief: string, model: string | null, budgetUsd: number | null): string {
  return createHash('sha256').update(JSON.stringify([brief, model, budgetUsd])).digest('hex').slice(0, 16);
}

/** The words that mark a release as too big for its budget, for this brief: what the next take looks for. */
export function overBudgetTag(digest: string): string {
  return `${OVER_BUDGET_MARK} [budget:${digest}]`;
}

/** How one run ended; `note` is said when its unit is given back. */
interface RunOutcome {
  kind: Outcome;
  result: RunResult | null;
  exitText: string;
  note?: string;
}

/**
 * What a run left in its folder that another run from scratch would lose or do twice, in words, or null when it left
 * nothing. Commits: the box keeps them as work.bundle and counts them in result.json (`work_commits`, written by the box,
 * never the agent). A run whose result.json does not say (not the box, or the count failed) may have left work: it is
 * read as having left it. The box cannot push (its firewall lets it reach only the model gateway), so commits are what a
 * run leaves.
 */
export function workLeft(runDir: string, result: RunResult | null): string | null {
  let bundle: boolean;
  try {
    bundle = lstatSync(join(runDir, 'work.bundle')).isFile();
  } catch {
    bundle = false;
  }
  const commits = result?.work_commits;
  if (commits !== undefined && commits > 0) return `left ${commits} commit${commits === 1 ? '' : 's'}`;
  if (bundle) return 'left a work.bundle';
  if (commits === undefined) return 'did not say whether it left commits';
  return null;
}

const OUTCOME_WORDS: Record<Outcome, string> = {
  done: 'done',
  failed: 'failed',
  timed_out: 'timed out',
  stopped: 'stopped by the runner shutting down',
  no_result: 'ended without a result.json',
  bad_result: 'ended with a result.json the runner could not read',
  not_started: 'could not start',
  model_unavailable: 'ended because its model was not available (busy, out of budget or rate limited); the unit waits for it',
  over_budget: 'stopped at its dollar cap: the unit is too big for its budget and goes back to be split or retagged; it is not run again unchanged',
};

// ─── Command line ───────────────────────────────────────────────────

const USAGE_LINE = invokeHint('runner --agent <agent-id> --exec "<command>" [--unit-set <id> | --ship-source] [--role <role>] [--sweep-seconds 60] [--max-minutes 60] [--work-dir <dir>] [--instance-id <name>] [--once]');

export function parseRunnerArgs(argv: readonly string[], cwd: string = process.cwd()): RunnerConfig {
  const args = [...argv];
  const agentId = flag(args, '--agent');
  const exec = flag(args, '--exec');
  const unitSetId = flag(args, '--unit-set') ?? null;
  const sweepSeconds = wholeNumber(args, '--sweep-seconds') ?? DEFAULT_SWEEP_SECONDS;
  const maxMinutes = wholeNumber(args, '--max-minutes') ?? DEFAULT_MAX_MINUTES;
  const workDir = flag(args, '--work-dir');
  const instanceId = flag(args, '--instance-id') ?? hostname();
  const role = flag(args, '--role') ?? null;
  const once = takeSwitch(args, '--once');
  const shipSource = takeSwitch(args, '--ship-source');
  if (args.length > 0) throw new Error(`Invalid input: unexpected argument ${args[0]}. Run it as ${USAGE_LINE}`);
  if (!agentId || !exec?.trim()) throw new Error(`Invalid input: --agent and --exec are required. Run it as ${USAGE_LINE}`);
  if (unitSetId !== null && !/^wst_[\w-]{8,64}$/.test(unitSetId)) throw new Error('Invalid input: --unit-set takes a unit set id (wst_...)');
  if (shipSource && unitSetId !== null) throw new Error('Invalid input: --ship-source takes no --unit-set: STACK chooses the unit of every run on its own code');
  if (sweepSeconds < MIN_SWEEP_SECONDS) throw new Error(`Invalid input: --sweep-seconds is at least ${MIN_SWEEP_SECONDS}`);
  if (maxMinutes < 1 || maxMinutes > MAX_MAX_MINUTES) throw new Error(`Invalid input: --max-minutes is 1 to ${MAX_MAX_MINUTES}`);
  if (!/^[\w.-]{1,128}$/.test(instanceId)) throw new Error('Invalid input: --instance-id is 1 to 128 letters, digits, ".", "_" or "-"');
  if (role !== null && !ROLE_NAME.test(role)) throw new Error('Invalid input: --role is 1 to 40 lowercase letters, digits or "-", starting with a letter');
  return { agentId, exec, unitSetId, sweepSeconds, maxMinutes, workDir: resolve(cwd, workDir ?? 'stack-runs'), once, instanceId, role, shipSource };
}

// ─── What the command gets ──────────────────────────────────────────

/**
 * The command's environment: the runner's own without any STACK_ variable (an operator key or another agent's setting
 * never reaches it), plus the run's own variables. The key file's path is never one of them.
 */
export function childEnvironment(parent: Record<string, string | undefined>, run: Record<string, string>): Record<string, string> {
  const env: Record<string, string> = {};
  for (const [name, value] of Object.entries(parent)) {
    if (value === undefined || /^STACK_/i.test(name)) continue;
    env[name] = value;
  }
  return { ...env, ...run };
}

const ISO_WITH_OFFSET = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d{1,9})?)?(?:Z|[+-]\d{2}:\d{2})$/;

/**
 * Reads at most `max` bytes of a regular file, never following a link: the command may leave a link, a pipe or a device
 * where result.json should be. Null with the reason when it is not a plain file or is too large.
 */
function readSmallFile(path: string, max: number): { text: string } | { problem: string } {
  let info;
  try {
    info = lstatSync(path);
  } catch {
    return { problem: 'missing' };
  }
  if (!info.isFile()) return { problem: 'not a plain file' };
  if (info.size > max) return { problem: `over ${max} bytes` };
  let fd: number;
  try {
    // Outside Windows: never through a link, and never waiting on a pipe swapped in after the look above.
    const flags = process.platform === 'win32' ? 'r' : fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0) | (fsConstants.O_NONBLOCK ?? 0);
    fd = openSync(path, flags);
  } catch {
    return { problem: 'not readable' };
  }
  try {
    // Checked again on the open file: it may have been swapped between the two looks.
    const opened = fstatSync(fd);
    if (!opened.isFile() || (info.ino !== 0 && opened.ino !== 0 && opened.ino !== info.ino)) return { problem: 'not a plain file' };
    const buffer = Buffer.alloc(max + 1);
    let length = 0;
    while (length <= max) {
      const read = readSync(fd, buffer, length, max + 1 - length, null);
      if (read === 0) break;
      length += read;
    }
    if (length > max) return { problem: `over ${max} bytes` };
    return { text: buffer.subarray(0, length).toString('utf8') };
  } finally {
    closeSync(fd);
  }
}

/** result.json of a run, checked. `notes` says what in it was not used. */
export function readRunResult(runDir: string, now: number = Date.now()): { result: RunResult | null; problem: string | null; notes: string[] } {
  const file = readSmallFile(join(runDir, 'result.json'), RESULT_MAX_BYTES);
  if ('problem' in file) return { result: null, problem: file.problem === 'missing' ? 'no result.json' : `result.json is ${file.problem}`, notes: [] };
  let value: unknown;
  try {
    value = JSON.parse(file.text);
  } catch {
    return { result: null, problem: 'result.json is not JSON', notes: [] };
  }
  if (!value || typeof value !== 'object' || Array.isArray(value)) return { result: null, problem: 'result.json is not one JSON object', notes: [] };
  const raw = value as { status?: unknown; summary?: unknown; next_wake?: unknown; gateway_refusals?: unknown; work_commits?: unknown; budget_exceeded?: unknown; cost_usd?: unknown };
  if (raw.status !== 'done' && raw.status !== 'failed') return { result: null, problem: 'result.json has no status of "done" or "failed"', notes: [] };
  const result: RunResult = { status: raw.status, summary: typeof raw.summary === 'string' ? raw.summary.trim() : '' };
  const refusals = readGatewayRefusals(raw.gateway_refusals);
  if (refusals.length > 0) result.gateway_refusals = refusals;
  if (typeof raw.work_commits === 'number' && Number.isInteger(raw.work_commits) && raw.work_commits >= 0) result.work_commits = raw.work_commits;
  if (raw.budget_exceeded === true) result.budget_exceeded = true;
  if (typeof raw.cost_usd === 'number' && Number.isFinite(raw.cost_usd) && raw.cost_usd >= 0) result.cost_usd = raw.cost_usd;
  const notes: string[] = [];
  if (raw.next_wake !== undefined && raw.next_wake !== null) {
    const next = raw.next_wake as { at?: unknown; task?: unknown };
    const at = typeof next.at === 'string' ? next.at.trim() : '';
    const task = typeof next.task === 'string' ? next.task.trim() : '';
    if (!ISO_WITH_OFFSET.test(at) || !Number.isFinite(Date.parse(at))) notes.push('next_wake.at is not a date and time with its offset, such as 2026-12-21T09:30:00+01:00');
    else if (Date.parse(at) - now < NEXT_WAKE_MIN_LEAD_MS) notes.push(`next_wake.at must be at least ${NEXT_WAKE_MIN_LEAD_MS / 60_000} minutes ahead`);
    else if (!task || task.length > WAKE_TASK_MAX) notes.push(`next_wake.task must be 1 to ${WAKE_TASK_MAX} characters`);
    else result.next_wake = { at, task };
  }
  return { result, problem: null, notes };
}

// ─── Roles ──────────────────────────────────────────────────────────

/** Claude through Amazon Bedrock, for the Claude-only roles' fallback: the models it pins and the region its client names. */
export interface BedrockSettings {
  /** The Bedrock ids the machine lists (RUNNER_BEDROCK_MODEL, comma-separated): a run falls back to the same model's id only. */
  models: string[];
  /** Claude Code's small model (RUNNER_BEDROCK_SMALL_MODEL), or null for the run's own model. */
  smallModel: string | null;
  /** AWS_REGION in the box (RUNNER_BEDROCK_REGION, eu-north-1): the client's only; STACK sends the call to the connection's region. */
  region: string;
}

/** A Claude model or inference profile id as Bedrock takes it; held equal to `BEDROCK_MODEL_ID_PATTERN` in @stack/shared by a test. */
export const BEDROCK_MODEL_ID = /^(?:(?:global|eu|us|apac|jp|au|ca|in)\.)?anthropic\.claude-[a-z0-9-]{1,80}(?::\d{1,3})?$/;

export type RoleSettings = {
  map: RoleMap;
  envAgent: RunnerAgent;
  envModel: string | null;
  fallbackModel: string;
  bedrock: BedrockSettings | null;
  /** RUNNER_ROLE_EFFORT: Claude Code's --effort by role. */
  efforts: ReadonlyMap<string, string>;
  /** RUNNER_ROLE_BUDGET_USD: Claude Code's --max-budget-usd by role. */
  budgets: ReadonlyMap<string, number>;
  /** RUNNER_AUTO_COMPACT_WINDOW: the tokens a Claude session compacts at (CLAUDE_CODE_AUTO_COMPACT_WINDOW), 100,000 by default. */
  autoCompactWindow: number;
};

/** The fewest tokens Claude Code compacts a session at (its documented minimum), and the runner's default. */
export const AUTO_COMPACT_WINDOW_MIN = 100_000;

/** The role settings of the runner's environment, checked: anything malformed stops the runner before it starts. */
export function readRoleSettings(env: Record<string, string | undefined>): RoleSettings {
  const map = parseRoleMap(env['RUNNER_ROLES']);
  const agent = env['RUNNER_AGENT'] || 'claude';
  if (agent !== 'claude' && agent !== 'gemini') throw new Error('Invalid input: RUNNER_AGENT is claude or gemini');
  const model = env['RUNNER_MODEL'] || null;
  if (model !== null && !MODEL_NAME.test(model)) throw new Error('Invalid input: RUNNER_MODEL is not a model name');
  const fallbackModel = env['RUNNER_FALLBACK_MODEL'] || DEFAULT_FALLBACK_MODEL;
  if (!MODEL_NAME.test(fallbackModel)) throw new Error('Invalid input: RUNNER_FALLBACK_MODEL is not a model name');
  let bedrock: BedrockSettings | null = null;
  const bedrockModels = (env['RUNNER_BEDROCK_MODEL'] ?? '').split(/[,;\s]+/).filter((id) => id !== '');
  if (bedrockModels.length > 0) {
    for (const id of bedrockModels) {
      if (!BEDROCK_MODEL_ID.test(id)) throw new Error('Invalid input: RUNNER_BEDROCK_MODEL is not a list of Bedrock Claude model ids, such as global.anthropic.claude-sonnet-5-6');
    }
    const smallModel = env['RUNNER_BEDROCK_SMALL_MODEL'] || null;
    if (smallModel !== null && !BEDROCK_MODEL_ID.test(smallModel)) throw new Error('Invalid input: RUNNER_BEDROCK_SMALL_MODEL is not a Bedrock Claude model id');
    const region = env['RUNNER_BEDROCK_REGION'] || 'eu-north-1';
    if (!/^[a-z]{2}(?:-[a-z]+)+-\d$/.test(region)) throw new Error('Invalid input: RUNNER_BEDROCK_REGION is not an AWS region, such as eu-north-1');
    bedrock = { models: [...new Set(bedrockModels)], smallModel, region };
  } else if (env['RUNNER_BEDROCK_SMALL_MODEL'] || env['RUNNER_BEDROCK_REGION']) {
    throw new Error('Invalid input: RUNNER_BEDROCK_SMALL_MODEL and RUNNER_BEDROCK_REGION go with RUNNER_BEDROCK_MODEL');
  }
  const efforts = parseRoleEfforts(env['RUNNER_ROLE_EFFORT']);
  const budgets = parseRoleBudgets(env['RUNNER_ROLE_BUDGET_USD']);
  const windowText = env['RUNNER_AUTO_COMPACT_WINDOW'] || String(AUTO_COMPACT_WINDOW_MIN);
  if (!/^\d{6,8}$/.test(windowText) || Number(windowText) < AUTO_COMPACT_WINDOW_MIN) {
    throw new Error(`Invalid input: RUNNER_AUTO_COMPACT_WINDOW is a number of tokens from ${AUTO_COMPACT_WINDOW_MIN} (Claude Code's minimum) up`);
  }
  return { map, envAgent: agent, envModel: model, fallbackModel, bedrock, efforts, budgets, autoCompactWindow: Number(windowText) };
}

// ─── Helpers ────────────────────────────────────────────────────────

// eslint-disable-next-line no-control-regex -- a log line never carries a control character from a server's answer
const oneLine = (text: string): string => text.replace(/[\u0000-\u001f\u007f]+/g, ' ').replace(/\s+/g, ' ').trim();
const clip = (text: string, max: number): string => (text.length > max ? `${text.slice(0, max - 1).trimEnd()}…` : text);

/** What went wrong with a call, in one line: STACK's own status, code and words, never a Passport or a sender's text. */
function describe(error: unknown): string {
  if (error instanceof RunnerApiError) return clip(oneLine(`${error.status}${error.code ? ` ${error.code}` : ''}: ${error.message}`), 300);
  return clip(oneLine(error instanceof Error ? error.message : String(error)), 300);
}

function writePrivateFile(path: string, text: string): void {
  const temporary = `${path}.${process.pid}.tmp`;
  writeFileSync(temporary, text, { mode: 0o600 });
  chmodSync(temporary, 0o600);
  renameSync(temporary, path);
}

/**
 * Sends a signal to the command and everything it started: its process group (even after the command itself has exited,
 * since what it started may still run). The Windows branch, a kill of the process tree while the command lives, is only for
 * the tests on a Windows machine: cmdRunner refuses to start on Windows. `wait` makes that kill finish before it returns.
 */
function signalProcessTree(child: ChildProcess, signal: 'SIGTERM' | 'SIGKILL', wait = false): void {
  if (child.pid === undefined) return;
  if (process.platform === 'win32') {
    if (child.exitCode !== null || child.signalCode !== null) return;
    if (wait) {
      spawnSync('taskkill', ['/pid', String(child.pid), '/T', '/F'], { stdio: 'ignore', windowsHide: true });
      return;
    }
    const killer = spawn('taskkill', ['/pid', String(child.pid), '/T', '/F'], { stdio: 'ignore', windowsHide: true });
    killer.on('error', () => child.kill(signal));
    return;
  }
  try {
    process.kill(-child.pid, signal);
  } catch {
    if (child.exitCode === null && child.signalCode === null) child.kill(signal);
  }
}

/** Whether anything of the command's process group still runs (outside Windows; on Windows the tree kill is final). */
function processGroupAlive(child: ChildProcess): boolean {
  if (child.pid === undefined || process.platform === 'win32') return false;
  try {
    process.kill(-child.pid, 0);
    return true;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === 'EPERM';
  }
}

function processAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === 'EPERM';
  }
}

/** When a process started, as Linux counts it (clock ticks since boot, /proc/<pid>/stat field 22); null where that cannot be read. */
export function processStartTime(pid: number): string | null {
  try {
    const stat = readFileSync(`/proc/${pid}/stat`, 'utf8');
    // The name in brackets may hold spaces: the fields are counted from after its closing bracket (field 3 onward).
    const fields = stat.slice(stat.lastIndexOf(')') + 2).split(' ');
    return fields[19] ?? null;
  } catch {
    return null;
  }
}

export interface RunnerLockHolder {
  host: string;
  pid: number;
  started: string | null;
}

/**
 * Takes the lock of one agent in a work folder: a file with the runner's instance id (--instance-id, or the machine's name), this
 * process's id and its start time, made only if none exists. A lock of the same instance is left behind, and taken over, when its
 * process is gone, when a process of that id started at another time (the id was used again), or when its id is this process's own
 * (a container started again runs as the same id, often 1). A lock of another instance is never taken over: this runner cannot see
 * whether that one still runs. So each runner needs an instance id of its own that stays the same across restarts (a container
 * gets a new name each time it is made again, and two replicas both run as process 1). Answers the function that gives it back.
 */
export function takeRunnerLock(workDir: string, agentId: string, me: RunnerLockHolder = { host: hostname(), pid: process.pid, started: processStartTime(process.pid) }): () => void {
  const path = join(workDir, `.runner-${agentId}.lock`);
  const mine = `${JSON.stringify(me)}\n`;
  for (let attempt = 0; attempt < 2; attempt += 1) {
    // Written whole to a file of its own, then linked into place: the lock never exists empty or half written, and the link fails
    // when a lock is already there.
    const draft = `${path}.${process.pid}.${randomBytes(6).toString('hex')}.tmp`;
    writeFileSync(draft, mine, { flag: 'wx', mode: 0o600 });
    try {
      linkSync(draft, path);
      return () => {
        try {
          if (readFileSync(path, 'utf8') === mine) rmSync(path, { force: true });
        } catch {
          // Already gone.
        }
      };
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
      let text: string;
      let ageMs: number;
      try {
        text = readFileSync(path, 'utf8');
        ageMs = Date.now() - statSync(path).mtimeMs;
      } catch (readError) {
        if ((readError as NodeJS.ErrnoException).code === 'ENOENT') continue;
        throw readError;
      }
      const holder = readLockHolder(text);
      if (!holder) {
        // Empty or unreadable: another runner may be writing it this moment (a runner older than this one). Only an old one is
        // left over.
        if (ageMs < LOCK_SETTLE_MS) {
          throw new Error(`The runner lock ${path} is being taken by another runner just now, or cannot be read. Try again in a minute.`, { cause: error });
        }
      } else if (holder.host !== me.host) {
        throw new Error(
          `Another runner (instance ${holder.host}, process ${holder.pid}) holds ${agentId} in ${workDir}, and this one (instance ${me.host}) cannot see whether it still runs. ` +
            `If it does, stop it or give this runner another --work-dir. If it is gone for good (a container made again gets a new name), delete ${path}, ` +
            'and give the runner a fixed --instance-id so a restart finds its own lock.',
          { cause: error },
        );
      } else if (holder.pid !== me.pid && processAlive(holder.pid)) {
        const startedNow = processStartTime(holder.pid);
        const sameProcess = holder.started === null || startedNow === null || startedNow === holder.started;
        if (sameProcess) {
          throw new Error(`Another runner (process ${holder.pid}) already serves ${agentId} from ${workDir}. Stop it first, or give this one another --work-dir.`, { cause: error });
        }
      }
      // Left by a runner that is gone, or by this very process id before a restart: removed only if it is still the lock judged.
      try {
        if (readFileSync(path, 'utf8') === text) rmSync(path, { force: true });
      } catch {
        // Gone meanwhile.
      }
    } finally {
      rmSync(draft, { force: true });
    }
  }
  throw new Error(`Could not take the runner lock in ${workDir}.`);
}

function readLockHolder(text: string): RunnerLockHolder | null {
  try {
    const value = JSON.parse(text) as Partial<RunnerLockHolder>;
    if (typeof value.host === 'string' && Number.isInteger(value.pid) && (value.pid as number) > 0) {
      return { host: value.host, pid: value.pid as number, started: typeof value.started === 'string' ? value.started : null };
    }
  } catch {
    // Not JSON: a lock of an earlier runner, its process id alone.
  }
  const pid = Number.parseInt(text.trim(), 10);
  return Number.isInteger(pid) && pid > 0 ? { host: hostname(), pid, started: null } : null;
}

/** What the runner keeps between sweeps and restarts: how often each wake failed, and the ids of its own next wake-ups. */
interface RunnerState {
  failures: Record<string, number>;
  own_schedules: string[];
  /** The to-do item opened for a wake given up, until the wake is acknowledged: never opened twice. */
  todos: Record<string, string>;
  /** How many times a run was opened for a wake that was not taken (WAKE_BILLED_ATTEMPTS_MAX). */
  billed: Record<string, number>;
}

/**
 * A refusal that will not change by trying again: a 4xx other than 408, 409, 425 and 429. Only these count toward giving a wake
 * up; a network error, a 5xx or a rate limit is tried again by the next sweep, uncounted.
 */
function isLasting(error: unknown): boolean {
  return error instanceof RunnerApiError && error.status >= 400 && error.status < 500 && ![408, 409, 425, 429].includes(error.status);
}

/** As the server's route takes it. */
const APPROVAL_ID = /^gvr_[A-Za-z0-9_-]{1,64}$/;
const SCHEDULE_ID = /^wsc_[A-Za-z0-9_-]{1,64}$/;

/** A next wake-up that waits for a person's approval: the exact request, sent again with the approval once given. */
interface PendingNextWake {
  approval_id: string;
  body: { name: string; at: string; task: string };
}

// ─── The runner ─────────────────────────────────────────────────────

/**
 * What a unit's release says to STACK: `failed` counts and rests the unit, `returned` gives it back uncounted. A run that was paid for and
 * left nothing STACK could take is `failed`, whatever the reason, so the same run is not bought again and again.
 */
type ReleaseKind = 'returned' | 'failed';

export class Runner {
  private stopping = false;
  private halted: RunnerHaltError | null = null;
  private wakeUp: (() => void) | null = null;
  private stopChild: (() => void) | null = null;
  private killChildNow: (() => void) | null = null;
  /** What a second signal must clean up at once: the run's Passport file, and the unit held with its session. */
  private runPassportFile: string | null = null;
  private heldUnit: { unit: RunnerUnit; session: Session } | null = null;
  /** With --ship-source: the mirror and the commit of main this wake's run starts from, set right before the run and only for it. */
  private source: { base: string; mirror: string } | null = null;
  private hold: HeldPassport | null = null;
  private plan: PassportPlan | null = null;
  private readonly api: RunnerApi;
  private readonly timings: RunnerTimings;
  private readonly log: (line: string) => void;
  private readonly now: () => number;
  /** RUNNER_ROLES, RUNNER_AGENT, RUNNER_MODEL, RUNNER_FALLBACK_MODEL and the RUNNER_BEDROCK_* settings, read and checked when the runner is made. */
  private readonly roles: RoleSettings;

  constructor(
    private readonly config: RunnerConfig,
    private readonly deps: RunnerDeps,
  ) {
    this.timings = { ...DEFAULT_TIMINGS, ...deps.timings };
    this.roles = readRoleSettings(deps.env ?? process.env);
    const claudeOnlyRole = claudeOnlyRoleIn(this.roles.map);
    if (claudeOnlyRole !== null && config.role === null) {
      throw new Error(`Invalid input: RUNNER_ROLES names the Claude-only role ${claudeOnlyRole}, so the runner needs --role (the role of its unit set's work, for a unit that names none). Start it with --role ${claudeOnlyRole}, or --role default for work any agent of the map may do.`);
    }
    this.log = deps.log ?? ((line) => stdout.write(`${new Date().toISOString()} ${line}\n`));
    this.now = deps.now ?? Date.now;
    // Any call STACK answers PASSPORT_REVOKED stops the runner for good.
    const inner = deps.api;
    this.api = {
      call: async <T>(method: RunnerMethod, path: string, options?: RunnerCallOptions): Promise<T> => {
        try {
          return await inner.call<T>(method, path, options);
        } catch (error) {
          // A call made with the runner's own Passport: replaced when its Mission was completed, a halt otherwise (HeldPassport). The
          // Passports' own calls (refresh, verify) carry no Passport header and are judged by HeldPassport itself.
          if (error instanceof RunnerApiError && error.code === 'PASSPORT_REVOKED' && options?.passport) {
            if (this.hold && options.passport === this.hold.currentToken) await this.hold.afterRevoked(options.passport).catch(() => undefined);
            else this.haltWith(new RunnerHaltError('revoked', 'STACK says a Passport of the runner was revoked.'));
          }
          throw error;
        }
      },
      ...(inner.callSync ? { callSync: inner.callSync.bind(inner) } : {}),
    };
  }

  get isStopping(): boolean {
    return this.stopping;
  }

  private get agentPath(): string {
    return `/v1/agents/${encodeURIComponent(this.config.agentId)}`;
  }

  private get pendingWakePath(): string {
    return join(this.config.workDir, `.next-wake-${this.config.agentId}.json`);
  }

  private get statePath(): string {
    return join(this.config.workDir, `.runner-${this.config.agentId}.state.json`);
  }

  /** Written once a Passport was revoked (or could not be checked); the runner does not start while it exists. */
  get stoppedPath(): string {
    return join(this.config.workDir, `.runner-${this.config.agentId}.stopped.json`);
  }

  private async passport(): Promise<string> {
    if (!this.hold) throw new Error('The runner has not started.');
    return this.hold.token();
  }

  private openPassport(summary: string, missionSeconds: number, scopes: PassportPurpose['scopes'] = undefined): Promise<HeldPassport> {
    return HeldPassport.open(this.api, this.config.agentId, this.plan as PassportPlan, { summary, missionSeconds, ...(scopes ? { scopes } : {}) }, this.now, (error) => this.haltWith(error));
  }

  /** Stops the runner for good: written down first, so a restart refuses too until a person has looked. */
  private haltWith(error: RunnerHaltError): void {
    if (this.halted) return;
    this.halted = error;
    try {
      writePrivateFile(this.stoppedPath, `${JSON.stringify({ reason: error.reason, message: error.message, at: new Date(this.now()).toISOString() })}\n`);
    } catch (writeError) {
      this.log(`could not write ${this.stoppedPath} (${describe(writeError)})`);
    }
    this.log(`stopping for good: ${error.message} No new Passport is issued.`);
    this.stop();
  }

  /** Refuses to start after a Passport was revoked, until a person deleted the file that says so. */
  private refuseIfStopped(): void {
    const file = readSmallFile(this.stoppedPath, 8 * 1024);
    if ('problem' in file && file.problem === 'missing') return;
    let said = 'a Passport of the runner was revoked';
    let at = '';
    if ('text' in file) {
      try {
        const value = JSON.parse(file.text) as { message?: unknown; at?: unknown };
        if (typeof value.message === 'string') said = clip(oneLine(value.message), 300);
        if (typeof value.at === 'string') at = ` on ${clip(oneLine(value.at), 40)}`;
      } catch {
        // The words stay the plain ones.
      }
    }
    throw new RunnerHaltError(
      'revoked',
      `The runner for ${this.config.agentId} stopped${at}: ${said} It issues no new Passport until a person has looked at the agent's Passports and Missions in the console and then deleted ${this.stoppedPath}.`,
    );
  }

  /** Runs until stopped, or with --once until the queue is empty. A Passport that was revoked ends it with a RunnerHaltError. */
  async run(): Promise<void> {
    mkdirSync(this.config.workDir, { recursive: true, mode: 0o700 });
    const unlock = takeRunnerLock(this.config.workDir, this.config.agentId, { host: this.config.instanceId, pid: process.pid, started: processStartTime(process.pid) });
    try {
      this.refuseIfStopped();
      this.plan = await passportPlanFor(this.api, this.config.agentId);
      this.hold = await this.openPassport('runner: reads the wake-up queue and starts a run for each wake', WAITING_MISSION_SECONDS);
    } catch (error) {
      unlock();
      throw this.halted ?? error;
    }
    this.log(
      `runner started for ${this.config.agentId} (${this.plan.kind === 'account_mission' ? "Passports on its account's Mission" : 'Passports on a Mission of its own'}); ` +
        `${this.config.once ? 'working through the queue once' : `reading the queue every ${this.config.sweepSeconds} s`}${this.config.shipSource ? ', units STACK chooses' : this.config.unitSetId ? `, units from ${this.config.unitSetId}` : ''}`,
    );
    try {
      for (;;) {
        try {
          await this.retryNextWake();
          await this.sweep();
        } catch (error) {
          // A sweep that fails never ends the runner: the next one starts over.
          if (!this.halted) this.log(`the sweep failed (${describe(error)}); trying again at the next one`);
        }
        if (this.config.once || this.stopping) break;
        await this.sleep(this.config.sweepSeconds * 1000);
        if (this.stopping) break;
      }
    } finally {
      try {
        await this.hold.close();
      } catch (error) {
        this.log(`could not give back the runner's Passport (${describe(error)}); it expires on its own`);
      }
      unlock();
      this.log('runner stopped');
    }
    if (this.halted) throw this.halted;
  }

  /** Stops waiting, stops a running command and releases its unit. Safe to call more than once. */
  stop(): void {
    this.stopping = true;
    this.wakeUp?.();
    this.stopChild?.();
  }

  /**
   * For a second signal, right before the process exits: the running command's whole process group gets SIGKILL, the run's
   * Passport file is deleted, and the held unit is released in a call that waits at most three seconds (best effort: a unit
   * not released waits for its 20-minute lease to lapse). Everything here blocks, since nothing runs after it.
   */
  killNow(): void {
    this.stopping = true;
    this.killChildNow?.();
    if (this.runPassportFile) rmSync(this.runPassportFile, { force: true });
    this.runPassportFile = null;
    const held = this.heldUnit;
    const token = this.hold?.currentToken ?? null;
    if (held && token && this.api.callSync) {
      const released = this.api.callSync(
        'POST',
        `/v1/work/units/${encodeURIComponent(held.unit.id)}/release`,
        { body: { session_id: held.session.sessionId, reason: 'The runner was stopped at once (a second signal) while the unit ran.', kind: 'returned' }, passport: token },
        LAST_RELEASE_MS,
      );
      this.log(released ? `unit ${held.unit.id} released on the way out` : `unit ${held.unit.id} could not be released on the way out; its lease lapses in 20 minutes`);
    }
    this.heldUnit = null;
  }

  private sleep(ms: number): Promise<void> {
    return new Promise((done) => {
      const timer = setTimeout(() => {
        this.wakeUp = null;
        done();
      }, ms);
      this.wakeUp = () => {
        clearTimeout(timer);
        this.wakeUp = null;
        done();
      };
    });
  }

  // ─── What the runner keeps ────────────────────────────────────────

  private readState(): RunnerState {
    const file = readSmallFile(this.statePath, 256 * 1024);
    const empty: RunnerState = { failures: {}, own_schedules: [], todos: {}, billed: {} };
    if ('problem' in file) {
      if (file.problem !== 'missing') this.log(`${this.statePath} is ${file.problem}; starting it again`);
      return empty;
    }
    try {
      const value = JSON.parse(file.text) as Partial<RunnerState>;
      const failures: Record<string, number> = {};
      for (const [id, count] of Object.entries(value.failures ?? {})) if (Number.isInteger(count) && count > 0) failures[id] = count;
      const own = Array.isArray(value.own_schedules) ? value.own_schedules.filter((id): id is string => typeof id === 'string') : [];
      const todos: Record<string, string> = {};
      for (const [id, todo] of Object.entries(value.todos ?? {})) if (typeof todo === 'string') todos[id] = todo;
      const billed: Record<string, number> = {};
      for (const [id, count] of Object.entries(value.billed ?? {})) if (Number.isInteger(count) && count > 0) billed[id] = count;
      return { failures, own_schedules: own, todos, billed };
    } catch {
      this.log(`${this.statePath} could not be read; starting it again`);
      return empty;
    }
  }

  /** Changes the state file; answers whether it was written. */
  private writeRunnerState(change: (state: RunnerState) => void): boolean {
    const state = this.readState();
    change(state);
    const ids = Object.keys(state.failures);
    for (const id of ids.slice(0, Math.max(0, ids.length - REMEMBERED_MAX))) delete state.failures[id];
    const todoIds = Object.keys(state.todos);
    for (const id of todoIds.slice(0, Math.max(0, todoIds.length - REMEMBERED_MAX))) delete state.todos[id];
    const billedIds = Object.keys(state.billed);
    for (const id of billedIds.slice(0, Math.max(0, billedIds.length - REMEMBERED_MAX))) delete state.billed[id];
    state.own_schedules = state.own_schedules.slice(-REMEMBERED_MAX);
    try {
      writePrivateFile(this.statePath, `${JSON.stringify(state)}\n`);
      return true;
    } catch (error) {
      this.log(`could not write ${this.statePath} (${describe(error)})`);
      return false;
    }
  }

  private forgetFailures(wakeId: string): void {
    const state = this.readState();
    if (state.failures[wakeId] === undefined && state.todos[wakeId] === undefined && state.billed[wakeId] === undefined) return;
    this.writeRunnerState((next) => {
      delete next.failures[wakeId];
      delete next.todos[wakeId];
      delete next.billed[wakeId];
    });
  }

  private rememberOwnSchedule(scheduleId: string | undefined): void {
    if (!scheduleId) return;
    this.writeRunnerState((state) => {
      if (!state.own_schedules.includes(scheduleId)) state.own_schedules.push(scheduleId);
    });
  }

  /** A wake of a one-time wake-up the runner set for itself from a run's next_wake. */
  private isOwnNextWake(wake: RunnerWake): boolean {
    return wake.source === 'schedule' && typeof wake.schedule_id === 'string' && this.readState().own_schedules.includes(wake.schedule_id);
  }

  // ─── The queue ────────────────────────────────────────────────────

  /**
   * Works through the open wakes, oldest first, page by page (a page of wakes that keep failing never hides the wakes behind
   * it), then reads the queue again from the start until a whole pass finds nothing new.
   */
  async sweep(): Promise<void> {
    const seen = new Set<string>();
    while (!this.stopping) {
      let fresh = 0;
      let cursor: string | undefined;
      do {
        let answer: { wakes?: RunnerWake[]; next_cursor?: string | null };
        try {
          answer = await this.api.call('GET', `${this.agentPath}/wakes`, {
            query: { status: 'open', limit: QUEUE_PAGE, cursor },
            passport: await this.passport(),
          });
        } catch (error) {
          if (!this.halted) this.log(`could not read the wake queue (${describe(error)})`);
          return;
        }
        for (const wake of answer.wakes ?? []) {
          if (this.stopping) return;
          if (seen.has(wake.id)) continue;
          seen.add(wake.id);
          fresh += 1;
          try {
            await this.handleWake(wake);
          } catch (error) {
            if (!this.halted) this.log(`wake ${wake.id}: the runner failed while handling it (${describe(error)}); going on with the next`);
          }
        }
        cursor = typeof answer.next_cursor === 'string' && answer.next_cursor !== '' ? answer.next_cursor : undefined;
      } while (cursor !== undefined && !this.stopping);
      if (fresh === 0) return;
    }
  }

  /**
   * One wake. The free steps first: the unit (none with a check), and a look that the wake is still open. Then the run's
   * Passport (opening a Mission is billed), the exclusive acknowledgement and the run. A failure before the acknowledgement
   * leaves the wake for the next sweep and gives back what was taken; the third puts the wake in front of a person.
   */
  private async handleWake(wake: RunnerWake): Promise<void> {
    this.source = null;
    const before = this.readState();
    const failedBefore = before.failures[wake.id] ?? 0;
    if (failedBefore >= WAKE_FAILURES_BEFORE_PERSON) {
      await this.giveUp(wake, `after ${failedBefore} refusals`);
      return;
    }
    const billedBefore = before.billed[wake.id] ?? 0;
    if (billedBefore >= WAKE_BILLED_ATTEMPTS_MAX) {
      await this.giveUp(wake, `after its run was opened ${billedBefore} times (each a billed action) without the wake being taken`);
      return;
    }
    const fail = async (what: string, error: unknown): Promise<void> => {
      if (this.halted) return;
      const why = `${what} (${describe(error)})`;
      if (!isLasting(error)) {
        this.log(`wake ${wake.id} left for the next sweep, not counted (STACK may answer later): ${why}`);
        return;
      }
      const failures = failedBefore + 1;
      this.writeRunnerState((state) => {
        state.failures[wake.id] = failures;
      });
      if (failures >= WAKE_FAILURES_BEFORE_PERSON) {
        await this.giveUp(wake, `after ${failures} refusals: ${why}`);
        return;
      }
      this.log(`wake ${wake.id} left for the next sweep (refusal ${failures} of ${WAKE_FAILURES_BEFORE_PERSON}): ${why}`);
    };

    let session: Session | null = null;
    let unit: RunnerUnit | null = null;
    let runPassport: HeldPassport | null = null;
    let settled = false;
    let taken = false;
    try {
      let earlier: NonNullable<NextUnitAnswer['earlier_attempts']> = [];
      const setId = this.config.unitSetId;
      const shipSource = this.config.shipSource === true;
      // On STACK's own code, STACK chooses the unit; otherwise it is the next one of the set this runner was given.
      const from = shipSource ? 'STACK' : setId;
      let none = '';
      if (from) {
        try {
          session = await this.openSession(wake.id);
          const next = shipSource
            ? await this.api.call<NextUnitAnswer>('POST', '/v1/ship/work/next', { body: { session_id: session.sessionId }, passport: await this.passport() })
            : await this.api.call<NextUnitAnswer>('POST', `/v1/work/unit-sets/${encodeURIComponent(setId!)}/next`, {
                body: { session_id: session.sessionId, without_check: true },
                passport: await this.passport(),
              });
          if (next.status === 'unit' && next.unit && next.unit.check === null && !next.unit.check_sha256) {
            unit = next.unit;
            this.heldUnit = { unit, session };
            earlier = next.earlier_attempts ?? [];
            this.log(`unit ${unit.id} taken from ${from}`);
          } else if (next.status === 'unit' && next.unit) {
            // A STACK that hands out a checked unit all the same: given back untried. Only a person's sign-in hands one in.
            await this.releaseUnit(next.unit, session, 'The runner does not run a unit that has a check: a person runs the check and hands the unit in.', 'it has a check, so it is not run', 'returned');
            none = 'only a unit with a check';
          } else {
            none = oneLine(next.status);
          }
        } catch (error) {
          await fail(`no unit could be taken from ${from}`, error);
          return;
        }
        if (unit === null && (shipSource || this.isOwnNextWake(wake))) {
          // The runner's own next wake-up was for the set's work, and every wake of a runner on STACK's code is for a unit. There is none to
          // take now: no run, no model bill.
          if (await this.acknowledge(wake, true, fail)) {
            this.log(`wake ${wake.id} acknowledged without a run: ${shipSource ? '' : "it is the runner's own next wake-up and "}${from} has no unit to take (${none})`);
          }
          return;
        }
        if (unit === null) this.log(`no unit to take from ${from} (${none}); running with the wake alone`);
      }

      try {
        const current = await this.api.call<{ status?: string }>('GET', `${this.agentPath}/wakes/${encodeURIComponent(wake.id)}`, { passport: await this.passport() });
        if (current.status !== 'delivered') {
          this.log(`wake ${wake.id} skipped: it is no longer open (${oneLine(String(current.status ?? 'unknown'))})`);
          this.forgetFailures(wake.id);
          return;
        }
      } catch (error) {
        await fail('it could not be read', error);
        return;
      }

      if (this.config.shipSource && unit && session) {
        // Right before the run, and before anything is billed: a run never works on old code. When main cannot be brought up to
        // date the unit goes back untried and the wake waits for the next sweep.
        const fresh = await this.refreshSource();
        if (!fresh.ok) {
          await this.releaseUnit(unit, session, `The runner did not run the unit on wake ${wake.id}: STACK's code could not be brought up to date (${fresh.reason}), and it does not run on old code.`, 'its code could not be brought up to date', 'returned');
          unit = null;
          if (fresh.error !== undefined) await fail('its code could not be brought up to date', fresh.error);
          else this.log(`wake ${wake.id} left for the next sweep: STACK's code could not be brought up to date (${fresh.reason})`);
          return;
        }
        this.source = { base: fresh.base, mirror: fresh.mirror };
        this.log(`run for wake ${wake.id} starts from main at ${fresh.base}`);
      }

      // Every opening of a run is counted before it is billed, whatever goes wrong after it: a state file that cannot be written,
      // or an acknowledgement that keeps failing, would otherwise open a Mission every sweep.
      if (!this.writeRunnerState((state) => {
        state.billed[wake.id] = billedBefore + 1;
      })) {
        this.log(`wake ${wake.id} left for the next sweep: the state file cannot be written, so no Passport is opened for it`);
        return;
      }
      const choice = this.chooseRun(wake, unit);
      try {
        // A run that may be tried again (on Gemini, or on Claude through Bedrock) may take twice its time under the one Passport.
        const runs = choice.fallback || choice.bedrockFallback ? 2 : 1;
        // Only the model providers the run and its fallback use, when the Passport's grants can be narrowed so (runScopes).
        const scopes = runScopes(this.hold?.currentToken ?? null, choice) ?? undefined;
        if (scopes) this.log(`run for wake ${wake.id}: its Passport holds only ${runProviders(choice).join(' and ')} of the model providers`);
        runPassport = await this.openPassport(
          clip(`runner: run for wake ${wake.id}`, 500),
          Math.ceil((runs * (this.timings.runLimitMs ?? this.config.maxMinutes * 60_000)) / 1000) + 600,
          scopes,
        );
      } catch (error) {
        await fail('no Passport for its run', error);
        return;
      }

      if (!(await this.acknowledge(wake, true, fail))) return;
      taken = true;
      this.log(`wake ${wake.id} taken (source ${wake.source})`);

      await this.runOnce(wake, unit, earlier, session, runPassport, choice);
      settled = true;
    } finally {
      if (unit && session && !settled) {
        // Once the wake is taken, a run that broke before or during its start is a failed run: the unit rests.
        if (taken) await this.releaseUnit(unit, session, `The runner could not run the unit on wake ${wake.id}.`, 'the run could not be started', 'failed');
        else await this.releaseUnit(unit, session, `The runner gave the unit back without running it on wake ${wake.id}.`, 'not run', 'returned');
      }
      this.heldUnit = null;
      this.source = null;
      if (runPassport) {
        try {
          await runPassport.close();
        } catch (error) {
          this.log(`could not give back the run's Passport (${describe(error)}); it expires on its own`);
        }
      }
      if (session && !settled) {
        await this.writeState(session.name, { inFlight: null, reported: [], ended: true }).catch(() => undefined);
      }
    }
  }

  /**
   * Acknowledges a wake: exclusively when the runner is about to act on it (409: another caller has it, and this one moves
   * on). Answers whether the wake is the runner's now; a failure is counted against the wake.
   */
  private async acknowledge(wake: RunnerWake, exclusive: boolean, fail: (what: string, error: unknown) => Promise<void>): Promise<boolean> {
    try {
      await this.api.call('POST', `${this.agentPath}/wakes/${encodeURIComponent(wake.id)}/acknowledge`, {
        body: exclusive ? { exclusive: true } : {},
        passport: await this.passport(),
      });
      this.forgetFailures(wake.id);
      return true;
    } catch (error) {
      if (error instanceof RunnerApiError && error.status === 409) {
        this.log(`wake ${wake.id} skipped: another caller already acknowledged it`);
        this.forgetFailures(wake.id);
        return false;
      }
      await fail('it could not be acknowledged', error);
      return false;
    }
  }

  /**
   * A wake given up (refused WAKE_FAILURES_BEFORE_PERSON times, or opened WAKE_BILLED_ATTEMPTS_MAX times and never taken): a to-do
   * item for a person first (the list a person reads for work that waits on them), and only once it exists is the wake acknowledged
   * plainly, so it leaves the queue. A to-do item that cannot be opened leaves the wake in the queue for the next sweep. One opened is
   * kept in the state file, and before opening one the runner looks for an open item that names the wake (a runner that stopped
   * between opening it and keeping it), so it is never opened twice.
   */
  private async giveUp(wake: RunnerWake, reason: string): Promise<void> {
    let todo = this.readState().todos[wake.id];
    if (!todo) {
      const repository = this.deps.repository;
      try {
        todo = (await this.findGiveUpTodo(wake)) ?? undefined;
        if (!todo) {
          const opened = await this.api.call<{ id?: string }>('POST', '/v1/work/todos', {
            body: {
              text: clip(
                `${this.giveUpMark(wake)} (source ${oneLine(wake.source)}) ${reason}. ` +
                  'The wake is acknowledged and was not run. Look at what went wrong, and wake the agent again if the work is still needed.',
                TODO_TEXT_MAX,
              ),
              owner_kind: 'person',
              repository_key: repository.key,
              folder_label: clip(redact(repository.label), 200) || 'folder',
            },
            passport: await this.passport(),
          });
          todo = typeof opened?.id === 'string' ? opened.id : 'opened';
        }
      } catch (error) {
        this.log(`wake ${wake.id}: the to-do item for a person could not be opened (${describe(error)}); the wake stays in the queue for the next sweep`);
        return;
      }
      const kept = todo;
      this.writeRunnerState((next) => {
        next.todos[wake.id] = kept;
      });
    }
    try {
      await this.api.call('POST', `${this.agentPath}/wakes/${encodeURIComponent(wake.id)}/acknowledge`, { body: {}, passport: await this.passport() });
    } catch (error) {
      if (!(error instanceof RunnerApiError && error.status === 409)) {
        this.log(`wake ${wake.id} could not be acknowledged (${describe(error)}); its to-do item is open, and the next sweep acknowledges it`);
        return;
      }
    }
    this.forgetFailures(wake.id);
    this.log(`wake ${wake.id} given up ${reason}; a to-do item is open for a person and the wake is acknowledged`);
  }

  /** The words every give-up item starts with: how an open one is found again. */
  private giveUpMark(wake: RunnerWake): string {
    return `The runner for ${this.config.agentId} gave up on wake ${wake.id}`;
  }

  /** An open to-do item for a person that already gives this wake up, or null. A failed read throws: nothing is opened blind. */
  private async findGiveUpTodo(wake: RunnerWake): Promise<string | null> {
    const query = new URLSearchParams({ state: 'open', owner_kind: 'person', repository_key: this.deps.repository.key, limit: '500' });
    const answer = await this.api.call<{ todos?: Array<{ id?: unknown; text?: { text?: unknown } | null }> }>('GET', `/v1/work/todos?${query.toString()}`, {
      passport: await this.passport(),
    });
    const mark = this.giveUpMark(wake);
    const found = (answer.todos ?? []).find((item) => typeof item.text?.text === 'string' && item.text.text.startsWith(mark));
    return found && typeof found.id === 'string' ? found.id : null;
  }

  /** The run's session on the work board: created by its first state write, which also renews a unit's lease. */
  private async writeState(name: string, input: { inFlight: string | null; reported: string[]; ended: boolean }): Promise<{ session_id: string; work_id: string; lost_units?: Array<{ unit_id: string }> }> {
    const repository = this.deps.repository;
    return this.api.call('PUT', `/v1/work/sessions/${SESSION_CLIENT}/${encodeURIComponent(name)}/state`, {
      body: {
        state: {
          client: SESSION_CLIENT,
          title: clip(`Runner: wake ${name.slice('runner-'.length)}`, 200),
          at: new Date(this.now()).toISOString(),
          asked: [],
          reported: input.reported,
          tasks: [],
          in_flight: input.inFlight,
          turn_finished: input.ended,
        },
        repository_key: repository.key,
        repository_label: clip(redact(repository.label), 200) || 'folder',
        branch: repository.branch,
        on_default_branch: repository.onDefaultBranch,
        linked_worktree: repository.linkedWorktree,
        ended: input.ended,
      },
      passport: await this.passport(),
    });
  }

  private async openSession(wakeId: string): Promise<Session> {
    const name = `runner-${wakeId}`;
    const answer = await this.writeState(name, { inFlight: 'taking a unit', reported: [], ended: false });
    return { name, sessionId: answer.session_id, workId: answer.work_id };
  }

  private async runOnce(
    wake: RunnerWake,
    unit: RunnerUnit | null,
    earlier: NonNullable<NextUnitAnswer['earlier_attempts']>,
    session: Session | null,
    runPassport: HeldPassport,
    choice: RunChoice = this.chooseRun(wake, unit),
  ): Promise<void> {
    const stamp = new Date(this.now()).toISOString().replace(/[:.]/g, '-');
    const runName = `${stamp}-${wake.id}`;
    this.log(`run for wake ${wake.id}: role ${choice.role}, ${choice.agent}${choice.model ? ` (${choice.model})` : ''}${choice.claudeOnly ? ', Claude only' : ''}${choice.effort ? `, effort ${choice.effort}` : ''}${choice.budgetUsd != null ? `, cap $${choice.budgetUsd}` : ''}`);
    // A unit given back as too big for its budget is not run again as it was: only once it was split or retagged, or its
    // model or cap changed, is its digest new.
    const digest = unit && choice.budgetUsd != null ? budgetDigest(unit.task.text ?? '', choice.model, choice.budgetUsd) : null;
    if (unit && session && digest !== null && earlier.some((attempt) => attempt.reason?.text?.includes(overBudgetTag(digest)))) {
      this.log(`unit ${unit.id} was too big for its budget before and has not changed; not running it again`);
      await this.settleUnit(unit, session, 'over_budget', null, wake.id, `${overBudgetTag(digest)}: not run again; split it or retag it, or give it another model or cap.`);
      await this.writeState(session.name, { inFlight: null, reported: [], ended: true }).catch(() => undefined);
      return;
    }
    let outcome: RunOutcome = await this.runIn(wake, unit, earlier, session, runPassport, runName, choice);
    // The run folder of the outcome that counts: its work.bundle is the change that is handed in.
    let finalRun = runName;
    // A run that hit its dollar cap ended as its own outcome: never "the model was not there", so never a fallback.
    let overBudget = outcome.kind !== 'stopped' && outcome.result?.budget_exceeded === true;
    let refusal = overBudget ? null : this.refusalOf(outcome, runProvider(choice));
    const bedrock = this.roles.bedrock;
    const bedrockModel = bedrock !== null ? sameModelOnBedrock(choice.model, bedrock.models) : null;
    if (refusal !== null && choice.bedrockFallback && bedrock !== null && bedrockModel === null) {
      this.log(`run for wake ${wake.id}: no Bedrock model the machine lists is the run's own (${choice.model ?? 'the agent default'}), so it is not run on Bedrock`);
    }
    const toBedrock = refusal !== null && choice.bedrockFallback && choice.agent === 'claude' && bedrockModel !== null;
    // A Claude run that left work (commits) is not run again from scratch on another model: the unit goes back with a
    // note, so the work is picked up where Claude left it rather than done twice or lost.
    const left = refusal && (choice.fallback || toBedrock) && choice.agent === 'claude' && !this.stopping ? workLeft(join(this.config.workDir, runName), outcome.result) : null;
    if (left !== null) {
      const other = toBedrock ? 'Claude through Bedrock' : 'Gemini';
      this.log(`run for wake ${wake.id} ended on a refused model call (${refusal!.status} ${refusal!.code}) after it ${left}; not running it on ${other}, the unit goes back to wait for Claude`);
      outcome = { ...outcome, note: `Not run on ${other}: the Claude run ${left} (in its run folder ${runName}), so the unit waits for Claude to carry on.` };
    } else if (toBedrock && !this.stopping) {
      // Claude's only: once more on Claude, through Amazon Bedrock on its own key and spend cap, never on Gemini.
      const onBedrock: RunChoice = { ...choice, model: bedrockModel, bedrock: true, bedrockFallback: false, fallback: false };
      this.log(`run for wake ${wake.id} ended on a refused model call (${refusal!.status} ${refusal!.code}); role ${choice.role} is Claude's only, running it once on Claude through Bedrock (${onBedrock.model})`);
      outcome = await this.runIn(wake, unit, earlier, session, runPassport, `${runName}-bedrock`, onBedrock);
      finalRun = `${runName}-bedrock`;
      overBudget = outcome.kind !== 'stopped' && outcome.result?.budget_exceeded === true;
      refusal = overBudget ? null : this.refusalOf(outcome, 'bedrock');
      if (refusal) this.log(`run for wake ${wake.id} on Bedrock ended on a refused model call (${refusal.status} ${refusal.code}); it waits for Claude`);
    } else if (refusal && choice.fallback && choice.agent === 'claude' && !this.stopping) {
      // Once, under the same Passport, and not counted as another billed opening: Claude was not there, Gemini is asked.
      const fallback: RunChoice = { ...choice, agent: 'gemini', model: this.roles.fallbackModel, fallback: false };
      this.log(`run for wake ${wake.id} ended on a refused model call (${refusal.status} ${refusal.code}); running it once on Gemini (${fallback.model})`);
      outcome = await this.runIn(wake, unit, earlier, session, runPassport, `${runName}-fallback`, fallback);
      finalRun = `${runName}-fallback`;
      refusal = this.refusalOf(outcome, 'google');
    } else if (refusal && choice.claudeOnly) {
      this.log(`run for wake ${wake.id} ended on a refused model call (${refusal.status} ${refusal.code}); role ${choice.role} is Claude's only, so it waits for Claude`);
    }
    // A run its model was not there for is not the unit's failure: the unit is given back and waits.
    if (refusal) outcome = { ...outcome, kind: 'model_unavailable', exitText: `${outcome.exitText}; ${refusal.status} ${refusal.code}` };
    if (overBudget) {
      const spent = outcome.result?.cost_usd !== undefined ? ` (Claude Code's estimate: $${outcome.result.cost_usd.toFixed(2)})` : '';
      outcome = {
        ...outcome,
        kind: 'over_budget',
        exitText: `${outcome.exitText}; its cap of $${choice.budgetUsd ?? '?'} was reached${spent}`,
        note: `${digest !== null ? overBudgetTag(digest) : OVER_BUDGET_MARK}: the run stopped at its cap of $${choice.budgetUsd ?? '?'}${spent}. Split the unit or retag it (or give it another model or cap); it is not run again unchanged.${outcome.note ? ` ${outcome.note}` : ''}`,
      };
    }
    const { kind, result, exitText, note } = outcome;
    this.log(`run for wake ${wake.id} ended: ${OUTCOME_WORDS[kind]}${exitText ? ` (${exitText})` : ''}`);

    if (unit && session) await this.settleUnit(unit, session, kind, result, wake.id, note, finalRun);
    if (result?.next_wake) {
      if (kind === 'done') await this.setNextWake(result.next_wake);
      else this.log(`the run's next_wake is not set: only a run that ended done sets one (this one ${OUTCOME_WORDS[kind]})`);
    }
    if (session) {
      await this.writeState(session.name, { inFlight: null, reported: result?.summary ? [clip(redact(result.summary), 3_900)] : [], ended: true }).catch((error: unknown) => {
        this.log(`could not close the run's session (${describe(error)})`);
      });
    }
  }

  /** The agent and model of a run of this wake, by its role. */
  private chooseRun(wake: RunnerWake, unit: RunnerUnit | null): RunChoice {
    const choice = chooseRun({
      map: this.roles.map,
      configRole: this.config.role ?? null,
      wakeTask: wake.task,
      unitTask: unit?.task.text ?? null,
      envAgent: this.roles.envAgent,
      envModel: this.roles.envModel,
      bedrock: this.roles.bedrock !== null,
    });
    // Effort and the dollar cap are Claude Code's; a Gemini run has neither (STACK's own budget bounds it).
    if (choice.agent !== 'claude') return { ...choice, effort: null, budgetUsd: null };
    return { ...choice, effort: roleValue(this.roles.efforts, choice), budgetUsd: roleValue(this.roles.budgets, choice) };
  }

  /** One run in a fresh folder of its own. */
  private async runIn(
    wake: RunnerWake,
    unit: RunnerUnit | null,
    earlier: NonNullable<NextUnitAnswer['earlier_attempts']>,
    session: Session | null,
    runPassport: HeldPassport,
    runName: string,
    choice: RunChoice,
  ): Promise<{ kind: Outcome; result: RunResult | null; exitText: string }> {
    const runDir = join(this.config.workDir, runName);
    mkdirSync(runDir, { recursive: true, mode: 0o700 });
    writeFileSync(join(runDir, 'brief.json'), `${JSON.stringify(this.brief(wake, unit, earlier), null, 2)}\n`);
    return this.execute(wake, unit, session, runDir, runName, runPassport, choice);
  }

  /** The refusal that says the run's model was not there, when the run did not end done. */
  private refusalOf(outcome: { kind: Outcome; result: RunResult | null }, provider: string): GatewayRefusalFact | null {
    if (outcome.kind !== 'failed') return null;
    return modelUnavailable(outcome.result?.gateway_refusals ?? [], provider);
  }

  private brief(wake: RunnerWake, unit: RunnerUnit | null, earlier: NonNullable<NextUnitAnswer['earlier_attempts']>): Record<string, unknown> {
    return {
      agent_id: this.config.agentId,
      wake_id: wake.id,
      source: wake.source,
      task: wake.task,
      event: wake.event ?? {},
      ...(wake.occurred_at ? { occurred_at: wake.occurred_at } : {}),
      ...(wake.sender_tags ? { sender_tags: wake.sender_tags } : {}),
      unit: unit
        ? {
            id: unit.id,
            set_id: unit.set_id,
            title: unit.key,
            brief: unit.task.text,
            brief_flag: unit.task.flag ?? null,
            paths: unit.paths ?? [],
            has_check: unit.check !== null,
            earlier_attempts: earlier.map((attempt) => ({ outcome: attempt.outcome, reason: attempt.reason?.text ?? null, started_at: attempt.started_at })),
          }
        : null,
      result: {
        file: 'result.json',
        shape: { status: 'done | failed', summary: 'what was done, in a few sentences', next_wake: { at: 'optional: 2026-12-21T09:30:00+01:00', task: 'what to do then' } },
      },
    };
  }

  /** Runs the command in the run folder and waits for it and for everything it started. */
  private async execute(
    wake: RunnerWake,
    unit: RunnerUnit | null,
    session: Session | null,
    runDir: string,
    runName: string,
    runPassport: HeldPassport,
    choice: RunChoice,
  ): Promise<{ kind: Outcome; result: RunResult | null; exitText: string }> {
    if (this.stopping) return { kind: 'stopped', result: null, exitText: 'the command was not started' };

    const secrets = join(this.config.workDir, '.passports');
    mkdirSync(secrets, { recursive: true, mode: 0o700 });
    const passportFile = join(secrets, `${runName}.passport`);
    let written: string;
    try {
      written = await runPassport.token();
    } catch (error) {
      return { kind: 'not_started', result: null, exitText: `no Passport for the run: ${describe(error)}` };
    }
    writePrivateFile(passportFile, written);
    this.runPassportFile = passportFile;

    const env = childEnvironment(this.deps.env ?? process.env, {
      STACK_API_URL: this.deps.baseUrl,
      STACK_RUN_DIR: runDir,
      STACK_WAKE_ID: wake.id,
      STACK_UNIT_ID: unit?.id ?? '',
      STACK_AGENT_ID: this.config.agentId,
      STACK_PASSPORT: written,
      STACK_PASSPORT_FILE: passportFile,
      // The agent and model of this run, for the box (run-boxed.sh); empty: the agent's own default model.
      RUNNER_AGENT: choice.agent,
      RUNNER_MODEL: choice.model ?? '',
      // Claude through Amazon Bedrock: the box's proxy serves Bedrock's paths and Claude Code runs in Bedrock mode with
      // these pins. Empty for every other run.
      RUNNER_PROVIDER: choice.bedrock ? 'bedrock' : '',
      RUNNER_SMALL_MODEL: choice.bedrock ? this.roles.bedrock?.smallModel ?? '' : '',
      RUNNER_AWS_REGION: choice.bedrock ? this.roles.bedrock?.region ?? '' : '',
      // Claude Code's own limits on this run: its effort, its dollar cap, and the size its session compacts at.
      RUNNER_EFFORT: choice.agent === 'claude' ? choice.effort ?? '' : '',
      RUNNER_MAX_BUDGET_USD: choice.agent === 'claude' && choice.budgetUsd != null ? String(choice.budgetUsd) : '',
      RUNNER_AUTO_COMPACT_WINDOW: choice.agent === 'claude' ? String(this.roles.autoCompactWindow) : '',
      // With --ship-source: the box's clone is made from the mirror, and must be at the commit the runner recorded. A run with no
      // unit gets no code. Never the token: it was used for the fetch alone.
      ...(this.config.shipSource
        ? { RUNNER_REPO: unit && this.source ? this.source.mirror : '', RUNNER_REPO_REF: unit && this.source ? 'main' : '', RUNNER_REPO_COMMIT: unit && this.source ? this.source.base : '' }
        : {}),
    });

    const output = openSync(join(runDir, 'output.log'), 'a', 0o600);
    let child: ChildProcess;
    try {
      child = spawn(this.config.exec, { cwd: runDir, env, shell: true, stdio: ['ignore', output, output], detached: process.platform !== 'win32', windowsHide: true });
    } finally {
      closeSync(output);
    }
    const exited = new Promise<{ code: number | null; signal: string | null; error?: string }>((done) => {
      child.once('error', (error) => done({ code: null, signal: null, error: error.message }));
      child.once('exit', (code, signal) => done({ code, signal }));
    });
    this.log(`run for wake ${wake.id} started${unit ? ` on unit ${unit.id}` : ''} in ${runDir}`);

    let timedOut = false;
    let stopped = false;
    let halted = false;
    let killed = false;
    let killTimer: NodeJS.Timeout | null = null;
    const kill = (): void => {
      killed = true;
      signalProcessTree(child, 'SIGKILL');
    };
    const halt = (): void => {
      halted = true;
      signalProcessTree(child, 'SIGTERM');
      // The whole group gets SIGKILL after the grace, whether or not the command itself has exited by then.
      killTimer ??= setTimeout(kill, this.timings.killGraceMs);
    };
    this.stopChild = () => {
      stopped = true;
      halt();
    };
    this.killChildNow = () => {
      killed = true;
      signalProcessTree(child, 'SIGKILL', true);
    };
    const limitMs = this.timings.runLimitMs ?? this.config.maxMinutes * 60_000;
    const limitTimer = setTimeout(() => {
      timedOut = true;
      this.log(`run for wake ${wake.id} passed its ${this.config.maxMinutes}-minute limit; stopping it`);
      halt();
    }, limitMs);

    // The lease: renewed every renewEveryMs, and a renewal that fails is tried again once, soon.
    let renewing = false;
    let retryTimer: NodeJS.Timeout | null = null;
    const renew = (retry: boolean): void => {
      if (!unit || !session || renewing) return;
      renewing = true;
      void this.writeState(session.name, { inFlight: `working on unit ${unit.key}`, reported: [], ended: false })
        .then((answer) => {
          if (answer.lost_units?.some((lost) => lost.unit_id === unit.id)) this.log(`lease of unit ${unit.id} had lapsed before it was renewed`);
          else this.log(`lease renewed for unit ${unit.id}`);
        })
        .catch((error: unknown) => {
          this.log(`lease renewal for unit ${unit.id} failed (${describe(error)})${retry ? '' : `; trying again in ${Math.round(this.timings.renewRetryMs / 1000)} s`}`);
          if (!retry) retryTimer ??= setTimeout(() => {
            retryTimer = null;
            renew(true);
          }, this.timings.renewRetryMs);
        })
        .finally(() => {
          renewing = false;
        });
    };
    const renewTimer = unit && session ? setInterval(() => renew(false), this.timings.renewEveryMs) : null;

    let refreshing = false;
    const passportTimer = setInterval(() => {
      if (refreshing) return;
      refreshing = true;
      void runPassport
        .token()
        .then((token) => {
          if (token === written) return;
          writePrivateFile(passportFile, token);
          written = token;
          this.log(`Passport for the run of wake ${wake.id} renewed`);
        })
        .catch((error: unknown) => this.log(`could not renew the run's Passport (${describe(error)})`))
        .finally(() => {
          refreshing = false;
        });
    }, this.timings.passportEveryMs);

    const end = await exited;
    clearTimeout(limitTimer);
    if (renewTimer) clearInterval(renewTimer);
    if (retryTimer) clearTimeout(retryTimer);
    clearInterval(passportTimer);
    if (halted) {
      // What the command started may outlive it: wait until the group is gone, or until the kill timer has sent SIGKILL.
      while (!killed && processGroupAlive(child)) await new Promise((done) => setTimeout(done, 100));
      if (killTimer) clearTimeout(killTimer);
      if (!killed) kill();
    }
    this.stopChild = null;
    this.killChildNow = null;
    rmSync(passportFile, { force: true });
    this.runPassportFile = null;

    const exitText = end.error ? `the command could not start: ${clip(oneLine(end.error), 200)}` : end.signal ? `signal ${end.signal}` : `exit ${end.code}`;
    if (end.error) return { kind: 'not_started', result: null, exitText };
    if (timedOut) return { kind: 'timed_out', result: null, exitText };
    if (stopped) return { kind: 'stopped', result: null, exitText };
    const read = readRunResult(runDir, this.now());
    for (const note of read.notes) this.log(`result.json of wake ${wake.id}: ${note}; not used`);
    if (!read.result) return { kind: read.problem === 'no result.json' ? 'no_result' : 'bad_result', result: null, exitText };
    // Done counts only from a command that also exits 0.
    if (read.result.status === 'done' && end.code !== 0) return { kind: 'failed', result: read.result, exitText: `${exitText}, though result.json says done` };
    return { kind: read.result.status, result: read.result, exitText };
  }

  /**
   * Gives a unit back with a reason: `failed` when the command ran on it and failed or timed out (STACK rests the unit and puts
   * it in front of a person after five), `returned` for anything else. A release STACK refuses leaves the lease to lapse in 20
   * minutes.
   */
  private async releaseUnit(unit: RunnerUnit, session: Session, reason: string, what: string, kind: ReleaseKind): Promise<void> {
    try {
      const answer = await this.api.call<{ unit?: { state?: string } }>('POST', `/v1/work/units/${encodeURIComponent(unit.id)}/release`, {
        body: { session_id: session.sessionId, reason: clip(reason, RELEASE_REASON_MAX), kind },
        passport: await this.passport(),
      });
      const now = answer?.unit?.state === 'input_required' ? '; it now waits for a person' : '';
      this.log(`unit ${unit.id} released (${what})${now}`);
    } catch (error) {
      this.log(`unit ${unit.id} could not be released (${describe(error)}); its lease lapses in 20 minutes`);
    }
  }

  /** Hands in a done unit (the runner only ever runs units with no check); releases it with a note otherwise. */
  private async settleUnit(unit: RunnerUnit, session: Session, kind: Outcome, result: RunResult | null, wakeId: string, note?: string, runName?: string): Promise<void> {
    const summary = result?.summary ? redact(result.summary) : '';
    if (kind === 'done' && this.config.shipSource) {
      await this.handInChange(unit, session, result, wakeId, summary, runName ?? null);
      return;
    }
    if (kind === 'done') {
      try {
        const answer = await this.api.call<{ unit?: { state?: string } }>('POST', `/v1/work/units/${encodeURIComponent(unit.id)}/hand-in`, {
          body: { session_id: session.sessionId, notes: clip(summary || `Done by the runner on wake ${wakeId}.`, HAND_IN_NOTES_MAX) },
          passport: await this.passport(),
        });
        this.log(`unit ${unit.id} handed in${answer?.unit?.state ? ` (now ${oneLine(answer.unit.state)})` : ''}`);
      } catch (error) {
        this.log(`unit ${unit.id} could not be handed in (${describe(error)}); releasing it`);
        await this.releaseUnit(unit, session, `The runner's run on wake ${wakeId} was done, but the hand-in was refused.${summary ? ` Summary: ${summary}` : ''}`, 'hand-in refused', 'failed');
      }
      return;
    }
    // Ran and did not succeed, whatever the reason: the unit rests, so a command that never writes a result.json does not cost a run per wake.
    // Stopped with the runner, or ended because the model was not there: given back, to run again when it is.
    const failed = kind !== 'stopped' && kind !== 'model_unavailable';
    await this.releaseUnit(unit, session, `The runner's run on wake ${wakeId} ${OUTCOME_WORDS[kind]}.${note ? ` ${note}` : ''}${summary ? ` Summary: ${summary}` : ''}`, OUTCOME_WORDS[kind], failed ? 'failed' : 'returned');
  }

  /**
   * With --ship-source: brings the mirror's main up to GitHub's under a read token STACK hands out for it. The token is never
   * kept: refreshMirror uses it for the one fetch. `error` is STACK's refusal, when that is why.
   */
  private async refreshSource(): Promise<{ ok: true; base: string; mirror: string } | { ok: false; reason: string; error?: unknown }> {
    let grant: SourceToken;
    try {
      grant = await this.api.call<SourceToken>('POST', '/v1/ship/work/source-token', { body: {}, passport: await this.passport() });
    } catch (error) {
      return { ok: false, reason: `no read token from STACK: ${describe(error)}`, error };
    }
    try {
      const fresh = await refreshMirror(
        { workDir: this.config.workDir, env: this.deps.env ?? process.env, ...(this.deps.git ? { git: this.deps.git } : {}), ...(this.deps.shipSourceRemote ? { remote: this.deps.shipSourceRemote } : {}) },
        grant,
      );
      return fresh.ok ? fresh : { ok: false, reason: fresh.reason };
    } catch (error) {
      // Never the error's own text: it could hold what git was given.
      return { ok: false, reason: `the mirror could not be refreshed (${error instanceof Error ? error.name : 'error'})` };
    }
  }

  /**
   * With --ship-source, a run that ended done: its commits are read from work.bundle against the commit the runner cloned and
   * sent to STACK as files; STACK makes the commit and hands the unit in with it. A run with no commits is handed in as before.
   * Anything that cannot be sent leaves the bundle in the run folder.
   */
  private async handInChange(unit: RunnerUnit, session: Session, result: RunResult | null, wakeId: string, summary: string, runName: string | null): Promise<void> {
    const runDir = runName ? join(this.config.workDir, runName) : null;
    const keep = runName ? ` The run folder ${runName} keeps what it left.` : '';
    const giveBack = (why: string, kind: ReleaseKind, what: string): Promise<void> =>
      this.releaseUnit(unit, session, `The runner's run on wake ${wakeId} was done, but ${why}${keep}${summary ? ` Summary: ${summary}` : ''}`, what, kind);
    const source = this.source;
    if (!source || !runDir) {
      await giveBack('the runner holds no record of the commit it started from, so nothing is handed in.', 'failed', 'no base for the change');
      return;
    }
    const bundlePath = join(runDir, 'work.bundle');
    let bundle: boolean;
    try {
      lstatSync(bundlePath);
      bundle = true;
    } catch {
      bundle = false;
    }
    const commits = result?.work_commits;
    if (!bundle) {
      if (commits === 0) {
        await this.handInPlain(unit, session, wakeId, summary);
        return;
      }
      if (commits === undefined) {
        await giveBack('it did not say whether it left commits, so it is not handed in as if it left none.', 'failed', 'commits not known');
        return;
      }
      await giveBack(`it counted ${commits} commit${commits === 1 ? '' : 's'} and left no work.bundle, so its work cannot be handed in.`, 'failed', 'no work.bundle');
      return;
    }
    const change = await readBundledChange({
      workDir: this.config.workDir,
      env: this.deps.env ?? process.env,
      ...(this.deps.git ? { git: this.deps.git } : {}),
      bundlePath,
      base: source.base,
      branch: runBranchName(wakeId),
    });
    if (!change.ok) {
      this.log(`unit ${unit.id}: the run's change is not sent (${change.reason})`);
      if (change.kind === 'refused') await giveBack(`its change cannot be taken: ${change.reason}.`, 'failed', 'change refused by the runner');
      else await giveBack(`its change could not be read: ${change.reason}.`, 'failed', 'change not read');
      return;
    }
    if (change.otherBranches > 0) this.log(`unit ${unit.id}: work.bundle holds ${change.otherBranches} other branch${change.otherBranches === 1 ? '' : 'es'}; only ${runBranchName(wakeId)} is handed in`);
    await this.sendChange(unit, session, wakeId, summary, source.base, change.files, giveBack);
  }

  /**
   * Sends the change. A 422 is STACK's refusal of it (failed, with STACK's words); a 409 the unit no longer held. A 503 or no
   * answer is unclear: the change may have been taken, so before it is sent again the unit is read, and a unit this session
   * already handed in is never handed in twice. What is still unclear at the end is left to its lease; a unit still held is given back.
   */
  private async sendChange(
    unit: RunnerUnit,
    session: Session,
    wakeId: string,
    summary: string,
    base: string,
    files: ChangeFile[],
    giveBack: (why: string, kind: ReleaseKind, what: string) => Promise<void>,
  ): Promise<void> {
    const path = `/v1/ship/work/units/${encodeURIComponent(unit.id)}/hand-in`;
    const body = { session_id: session.sessionId, base, summary: clip(summary || `Done by the runner on wake ${wakeId}.`, HAND_IN_NOTES_MAX), files };
    let unclear = false;
    for (let attempt = 1; attempt <= HAND_IN_TRIES; attempt += 1) {
      if (unclear) {
        const state = await this.handInState(unit, session);
        if (state === 'handed_in') {
          this.log(`unit ${unit.id} handed in with its change (the earlier answer was lost; STACK holds it)`);
          return;
        }
        if (state === 'lost') {
          this.log(`unit ${unit.id} is no longer held by this run and was not handed in with its change; work.bundle stays in the run folder`);
          return;
        }
        if (state === 'unknown') {
          if (attempt < HAND_IN_TRIES) await this.sleep(this.timings.handInRetryMs);
          continue;
        }
      }
      try {
        const answer = await this.api.call<{ unit?: { state?: string }; commit?: string; branch?: string }>('POST', path, { body, passport: await this.passport() });
        const commit = typeof answer?.commit === 'string' ? ` as commit ${oneLine(answer.commit).slice(0, 40)}` : '';
        const branch = typeof answer?.branch === 'string' ? ` on ${oneLine(answer.branch).slice(0, 120)}` : '';
        this.log(`unit ${unit.id} handed in with its change of ${files.length} file${files.length === 1 ? '' : 's'}${commit}${branch}`);
        return;
      } catch (error) {
        if (error instanceof RunnerApiError && error.status === 422) {
          this.log(`unit ${unit.id}: STACK refused the change (${describe(error)})`);
          await giveBack(`STACK refused its change: ${clip(oneLine(error.message), 1_000)}.`, 'failed', 'change refused by STACK');
          return;
        }
        if (error instanceof RunnerApiError && error.status === 409 && !unclear) {
          this.log(`unit ${unit.id} is no longer held (${describe(error)}); its change was not handed in and work.bundle stays in the run folder`);
          return;
        }
        if (error instanceof RunnerApiError && error.status !== 409 && isLasting(error)) {
          this.log(`unit ${unit.id}: STACK refused the hand-in (${describe(error)})`);
          await giveBack(`STACK refused the hand-in (${describe(error)}).`, 'failed', 'hand-in refused');
          return;
        }
        unclear = true;
        this.log(`unit ${unit.id}: the change got no clear answer (${describe(error)})${attempt < HAND_IN_TRIES ? '; looking at the unit before it is sent again' : ''}`);
      }
      if (attempt < HAND_IN_TRIES) await this.sleep(this.timings.handInRetryMs);
    }
    const state = await this.handInState(unit, session);
    if (state === 'handed_in') this.log(`unit ${unit.id} handed in with its change (the answer was lost; STACK holds it)`);
    else if (state === 'held') await giveBack(`STACK did not take its change after ${HAND_IN_TRIES} tries; it is tried again on another run.`, 'failed', 'change not taken');
    else if (state === 'lost') this.log(`unit ${unit.id} is no longer held by this run; its change was not handed in and work.bundle stays in the run folder`);
    else this.log(`unit ${unit.id}: whether STACK took the change cannot be read now; the unit is left to its lease (20 minutes) and work.bundle stays in the run folder`);
  }

  /** Whether this session handed the unit in (a commit on its attempt, or the unit out of work under its hold), still holds it, or lost it. */
  private async handInState(unit: RunnerUnit, session: Session): Promise<'handed_in' | 'held' | 'lost' | 'unknown'> {
    try {
      const detail = await this.api.call<{
        unit?: { state?: string };
        holder?: { session_id?: string } | null;
        attempts?: Array<{ session_id?: string; commit?: string | null }>;
      }>('GET', `/v1/work/units/${encodeURIComponent(unit.id)}`, { passport: await this.passport() });
      if ((detail?.attempts ?? []).some((attempt) => attempt.session_id === session.sessionId && typeof attempt.commit === 'string' && attempt.commit.length > 0)) return 'handed_in';
      const ours = detail?.holder?.session_id === session.sessionId;
      if (ours && detail?.unit?.state === 'working') return 'held';
      // Held by this session and no longer working: STACK took a hand-in (it waits for a person). Never sent again.
      if (ours) return 'handed_in';
      return 'lost';
    } catch {
      return 'unknown';
    }
  }

  /** A done run that left no commits, as before --ship-source: handed in with its summary. */
  private async handInPlain(unit: RunnerUnit, session: Session, wakeId: string, summary: string): Promise<void> {
    try {
      const answer = await this.api.call<{ unit?: { state?: string } }>('POST', `/v1/work/units/${encodeURIComponent(unit.id)}/hand-in`, {
        body: { session_id: session.sessionId, notes: clip(summary || `Done by the runner on wake ${wakeId}.`, HAND_IN_NOTES_MAX) },
        passport: await this.passport(),
      });
      this.log(`unit ${unit.id} handed in with no commits${answer?.unit?.state ? ` (now ${oneLine(answer.unit.state)})` : ''}`);
    } catch (error) {
      this.log(`unit ${unit.id} could not be handed in (${describe(error)}); releasing it`);
      await this.releaseUnit(unit, session, `The runner's run on wake ${wakeId} was done, but the hand-in was refused.${summary ? ` Summary: ${summary}` : ''}`, 'hand-in refused', 'failed');
    }
  }

  /**
   * The agent's own next wake-up: one time, at the instant result.json named. One that waits for a person's approval is
   * kept (its approval id and the exact request) and sent again once STACK says a person approved it.
   */
  private async setNextWake(next: { at: string; task: string }): Promise<void> {
    const body = { name: NEXT_WAKE_NAME, at: next.at, task: next.task };
    try {
      const schedule = await this.api.call<{ id?: string }>('POST', `${this.agentPath}/wake/schedules`, { body, passport: await this.passport() });
      this.rememberOwnSchedule(schedule?.id);
      this.log(`next wake set for ${next.at}${schedule?.id ? ` (schedule ${schedule.id})` : ''}`);
    } catch (error) {
      if (error instanceof RunnerApiError && error.status === 400 && error.details['reason'] === 'own_wake_waiting') {
        // An agent with no account has one wake-up of its own waiting at a time: one set before (its answer lost, or set by the
        // agent itself during a run) holds the place. The newest next_wake wins, so that one is moved to it.
        await this.moveOwnWake(body);
        return;
      }
      const approval = error instanceof RunnerApiError && error.code === 'GOVERNANCE_APPROVAL_REQUIRED' ? error.details['approval_id'] : undefined;
      if (typeof approval === 'string' && APPROVAL_ID.test(approval)) {
        const earlier = this.readPendingWake();
        if (earlier && earlier.approval_id !== approval) {
          // An agent cannot withdraw what it asked a person: the earlier request stays open for them until it expires, unused.
          this.log(`the earlier next wake that waited for approval (request ${earlier.approval_id}) is replaced by this one; that request stays open for a person until it expires, and the runner will not use it`);
        }
        writePrivateFile(this.pendingWakePath, `${JSON.stringify({ approval_id: approval, body } satisfies PendingNextWake)}\n`);
        this.log(`next wake for ${next.at} waits for a person to approve request ${approval}; the runner sends it again once approved`);
        return;
      }
      this.log(`next wake for ${next.at} not set (${describe(error)})`);
    }
  }

  /**
   * The one-time wake-up this agent set for itself already waits: read its own schedules (an agent with no account may), and
   * move the one marked set_by_agent to the new time and task. Never one its owner set; with none of its own found, nothing is
   * changed and the next wake is not set.
   */
  private async moveOwnWake(body: { name: string; at: string; task: string }): Promise<void> {
    try {
      const listed = await this.api.call<{ schedules?: Array<{ id?: unknown; once?: unknown; set_by_agent?: unknown }> }>(
        'GET', `${this.agentPath}/wake/schedules`, { passport: await this.passport() },
      );
      const own = (listed?.schedules ?? []).find((s) => s.set_by_agent === true && s.once === true && typeof s.id === 'string' && SCHEDULE_ID.test(s.id));
      if (!own) {
        this.log(`next wake for ${body.at} not set: one of the agent's own is said to wait, but none was found`);
        return;
      }
      const id = own.id as string;
      const schedule = await this.api.call<{ id?: string }>('PUT', `${this.agentPath}/wake/schedules/${encodeURIComponent(id)}`, { body, passport: await this.passport() });
      this.rememberOwnSchedule(schedule?.id ?? id);
      this.log(`next wake moved to ${body.at} (schedule ${id}, the one the agent had waiting)`);
    } catch (error) {
      this.log(`next wake for ${body.at} not set: the wake-up the agent had waiting could not be moved (${describe(error)})`);
    }
  }

  private readPendingWake(): PendingNextWake | null {
    const file = readSmallFile(this.pendingWakePath, 8 * 1024);
    if ('problem' in file) {
      if (file.problem !== 'missing') {
        this.log(`the waiting next wake could not be read (${file.problem}); dropped`);
        rmSync(this.pendingWakePath, { force: true });
      }
      return null;
    }
    try {
      const pending = JSON.parse(file.text) as PendingNextWake;
      if (typeof pending.approval_id !== 'string' || !APPROVAL_ID.test(pending.approval_id) || typeof pending.body?.at !== 'string' || typeof pending.body.task !== 'string') throw new Error('shape');
      return pending;
    } catch {
      this.log('the waiting next wake could not be read; dropped');
      rmSync(this.pendingWakePath, { force: true });
      return null;
    }
  }

  private dropPendingWake(at: string, why: string): void {
    rmSync(this.pendingWakePath, { force: true });
    this.log(`next wake for ${at} given up: ${why}`);
  }

  /**
   * A next wake-up that waited for approval: its approval's status is read first (free), and the request is sent again with
   * the approval only once a person approved it and its time is not past, so a refusal, a lapse or a time gone never spends the
   * approval. STACK checks the time and the free place again before it uses the approval.
   */
  private async retryNextWake(): Promise<void> {
    const pending = this.readPendingWake();
    if (!pending) return;
    const at = pending.body.at;
    let status: string;
    try {
      const answer = await this.api.call<{ status?: string }>('GET', `${this.agentPath}/approvals/${encodeURIComponent(pending.approval_id)}`, { passport: await this.passport() });
      status = String(answer?.status ?? '');
    } catch (error) {
      if (error instanceof RunnerApiError && error.status === 404) {
        this.dropPendingWake(at, `STACK no longer knows request ${pending.approval_id}`);
        return;
      }
      this.log(`next wake for ${at} still waits: its approval could not be read (${describe(error)})`);
      return;
    }
    if (status === 'pending') return;
    if (status !== 'approved') {
      const why = status === 'rejected' ? 'a person refused it' : status === 'expired' ? 'its approval ran out of time' : status === 'consumed' ? 'its approval was already used' : `its approval is ${oneLine(status) || 'unknown'}`;
      this.dropPendingWake(at, why);
      return;
    }
    if (Date.parse(at) + NEXT_WAKE_LATE_GRACE_MS < this.now()) {
      this.dropPendingWake(at, 'its time passed before it was approved');
      return;
    }
    const body = { name: NEXT_WAKE_NAME, at, task: pending.body.task };
    try {
      const schedule = await this.api.call<{ id?: string }>('POST', `${this.agentPath}/wake/schedules`, {
        body,
        passport: await this.passport(),
        approval: pending.approval_id,
      });
      rmSync(this.pendingWakePath, { force: true });
      this.rememberOwnSchedule(schedule?.id);
      this.log(`next wake for ${at} approved and set${schedule?.id ? ` (schedule ${schedule.id})` : ''}`);
    } catch (error) {
      if (error instanceof RunnerApiError && error.status < 500 && error.status !== 429) {
        const why =
          error.code === 'GOVERNANCE_APPROVAL_REJECTED' ? 'a person refused it' : error.code === 'GOVERNANCE_APPROVAL_EXPIRED' ? 'its approval ran out of time' : describe(error);
        this.dropPendingWake(at, why);
        return;
      }
      this.log(`next wake for ${at} still waits (${describe(error)})`);
    }
  }
}

// ─── Entry ──────────────────────────────────────────────────────────

/**
 * Security decision: the runner refuses to start on Windows. It stops a run by signalling the command's whole process group, and
 * Windows has none: what a command started in the background could outlive its stopped run, holding the run's Passport. Run it
 * on Linux (a container, or WSL) or macOS.
 */
export async function cmdRunner(argv: string[], platform: NodeJS.Platform = process.platform): Promise<void> {
  refuseOtherCredentials(process.env, argv);
  if (platform === 'win32') {
    throw new Error('The runner does not run on Windows: Windows has no process group to stop a run with everything it started. Run it on Linux (a container or WSL) or macOS.');
  }
  const config = parseRunnerArgs(argv);
  const key = loadAgentKey(config.agentId);
  const baseUrl = process.env['STACK_API_URL'] ?? 'https://api.getstack.run';
  mkdirSync(config.workDir, { recursive: true, mode: 0o700 });
  const context = repoContext(config.workDir);
  const runner = new Runner(config, {
    api: agentApi(key, baseUrl),
    baseUrl,
    repository: { key: context.key.key, label: context.key.label, branch: context.branch, onDefaultBranch: context.onDefaultBranch, linkedWorktree: context.linkedWorktree },
  });
  let signals = 0;
  const onSignal = (signal: NodeJS.Signals): void => {
    signals += 1;
    if (signals > 1) {
      stdout.write(`${new Date().toISOString()} ${signal} again: killing the running command and exiting now\n`);
      // Synchronous to the end: the command's group is killed, the run's Passport file deleted and the unit released first.
      runner.killNow();
      process.exit(1);
    }
    stdout.write(`${new Date().toISOString()} ${signal}: stopping\n`);
    runner.stop();
  };
  process.on('SIGINT', onSignal);
  process.on('SIGTERM', onSignal);
  try {
    await runner.run();
  } finally {
    process.off('SIGINT', onSignal);
    process.off('SIGTERM', onSignal);
  }
}
