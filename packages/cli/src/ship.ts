import { stderr, stdout } from 'node:process';
import { ApiRequestError, requestApi, takeFlag } from './api.js';
import { invokeHint } from './auth.js';
import { exit, isCliExit } from './exit.js';
import { printJson } from './format.js';
import { checkedOutBranch, commitTitle, hasUncommittedChanges, tipOfBranch } from './work/git.js';
import { safe } from './work/render.js';

// The ship freeze: whether STACK's own releases to production are held. STACK staff only (platform staff, signed in
// as a person: an agent's Passport is refused). The OAuth sign-in needs the `admin` scope, which the default sign-in
// does not ask for. `ship status` exits 0 when production may be shipped to, 3 while it is frozen and 1 when it
// cannot tell, which a release must read as frozen. A thaw is never made from here: only staff signed in to the
// console in their own browser thaw (a key or token on a laptop where agents run would let an agent thaw), so
// `ship thaw` prints the console's address and exits 1. `ship record-override` is what `pnpm release --ignore-freeze <code>`
// calls to put the override on STACK's record before it goes on: it carries the one-time code staff minted in the console
// for this commit and the release run's id, read from STACK_SHIP_OVERRIDE_CODE and STACK_SHIP_RELEASE_RUN (never the command
// line, which other processes can read), and STACK refuses it without a valid code.

export const SHIP_STATUS_PATH = '/v1/admin/monitoring/ship-freeze';
export const SHIP_FREEZE_PATH = '/v1/admin/ship-freeze/freeze';
export const SHIP_OVERRIDES_PATH = '/v1/admin/ship-freeze/overrides';
/** A route behind the same staff check that an API from before the freeze has too: it proves the sign-in when there is no freeze to read. */
export const SHIP_SIGN_IN_PROBE_PATH = '/v1/admin/monitoring/triage';
/** The queue of STACK's own releases, for the people of its team: `ship queue` and `ship changes`. */
export const SHIP_CHANGES_PATH = '/v1/ship-changes';
/** Where staff thaw: the Systems page of the staff console, signed in in their own browser. */
export const SHIP_THAW_CONSOLE_URL = 'https://getstack.run/app/admin?tab=systems';
/** The most characters a reason may have (the API's own limit). */
export const SHIP_REASON_MAX_CHARS = 500;
/** `ship status` exit codes. */
export const SHIP_EXIT = { mayShip: 0, unknown: 1, frozen: 3 } as const;

const USAGE = 'ship takes queue, changes, status, freeze --reason "...", thaw or record-override --step <step> --commit <sha> --said "..." --frozen true|false (with STACK_SHIP_OVERRIDE_CODE and STACK_SHIP_RELEASE_RUN set)';

export interface ShipFreezeView {
  frozen?: boolean;
  may_ship?: boolean;
  record?: string;
  reason?: string | null;
  set_by?: string | null;
  set_at?: string | null;
  changed?: boolean;
}

/** One line a person reads. Pure. */
export function shipLine(view: ShipFreezeView): string {
  const who = view.set_by ? ` by ${view.set_by}` : '';
  const when = view.set_at ? ` since ${view.set_at}` : '';
  if (view.may_ship === true && view.frozen === false) return `Not frozen${view.set_at ? ` (thawed ${view.set_at}${who})` : ''}. Production may be shipped to.`;
  return `FROZEN${when}${who}: ${view.reason ?? 'no reason given'}`;
}

/** Whether an answer lets production be shipped to: only a 200 that says so. Pure. */
export function mayShip(view: ShipFreezeView | undefined): boolean {
  return view?.may_ship === true && view.frozen === false;
}

function scopeHint(error: unknown): void {
  if (error instanceof ApiRequestError && error.status === 403) {
    stderr.write(
      'hint: the ship freeze is for STACK staff signed in as a person, with the admin scope. Sign in once with it:\n' +
        `      STACK_OAUTH_SCOPE="<your scopes> admin" ${invokeHint('auth login')}\n`,
    );
  }
}

async function status(json: boolean): Promise<void> {
  let view: ShipFreezeView | undefined;
  try {
    view = await requestApi<ShipFreezeView>('GET', SHIP_STATUS_PATH);
  } catch (error) {
    if (isCliExit(error)) throw error;
    // A 503 carries the view (frozen, unreadable); anything else is "cannot tell", which is frozen.
    if (error instanceof ApiRequestError && error.status === 503 && error.response && typeof error.response === 'object') {
      view = error.response as ShipFreezeView;
      if (json) printJson(view);
      else stdout.write(`${shipLine(view)}\n`);
      exit(SHIP_EXIT.unknown);
    }
    if (error instanceof ApiRequestError && error.status === 404) return noFreezeRoute(json);
    const message = error instanceof Error ? error.message : String(error);
    if (json) printJson({ frozen: true, may_ship: false, record: 'unreachable', reason: message });
    stderr.write(`error: the freeze could not be read (${message}). Treat production as frozen.\n`);
    scopeHint(error);
    exit(SHIP_EXIT.unknown);
  }
  if (json) printJson(view);
  else stdout.write(`${shipLine(view ?? {})}\n`);
  exit(mayShip(view) ? SHIP_EXIT.mayShip : SHIP_EXIT.frozen);
}

/**
 * The API has no ship freeze (one from before it). Still "cannot tell", which is frozen; the answer also says whether this sign-in is
 * staff's, which the release that brings the freeze needs before it starts, since it reads the real freeze halfway through.
 */
async function noFreezeRoute(json: boolean): Promise<void> {
  let staff = false;
  try {
    await requestApi<unknown>('GET', SHIP_SIGN_IN_PROBE_PATH);
    staff = true;
  } catch (error) {
    if (isCliExit(error)) throw error;
    scopeHint(error);
  }
  const reason = `this API has no ship freeze${staff ? '' : ', and this sign-in could not be shown to be staff with the admin scope'}`;
  if (json) printJson({ frozen: true, may_ship: false, record: 'missing', staff, reason });
  stderr.write(`error: the freeze could not be read (${reason}). Treat production as frozen.\n`);
  exit(SHIP_EXIT.unknown);
}

async function send<T>(path: string, body: Record<string, unknown>): Promise<T> {
  try {
    return await requestApi<T>('POST', path, { body });
  } catch (error) {
    if (isCliExit(error) || !(error instanceof ApiRequestError)) throw error;
    // Sent once: a refusal is reported here, never by sending the change again.
    stderr.write(`error: API ${error.status} POST ${path}: ${error.message}\n`);
    scopeHint(error);
    return exit(1);
  }
}

async function change(path: string, body: Record<string, unknown>, json: boolean): Promise<void> {
  const view = await send<ShipFreezeView>(path, body);
  if (json) return printJson(view);
  const same = view.changed === false ? ' (it already was)' : '';
  stdout.write(`${shipLine(view)}${same}\n`);
}

const STATES: Record<string, string> = {
  in_review: 'being reviewed', rejected: 'rejected', waits_for_owner: 'waits for the owner\'s yes', approved: 'approved, goes out with a release',
  live: 'live', sent_back: 'sent back', replaced: 'replaced by a newer commit',
};

interface ShipChange {
  commit: string; person: string; state: string; reason: string | null; detail: string; queued_at: string; yours: boolean;
  rejections: Array<{ role: string | null; reasons: string | null }>;
}

/** Puts the last commit of a pushed branch in the queue: the branch checked out here, or the one named. */
async function queue(branchNamed: string | undefined, json: boolean): Promise<void> {
  const cwd = process.cwd();
  const branch = branchNamed ?? checkedOutBranch(cwd);
  if (!branch) throw new Error('Invalid input: no branch is checked out here. Name one: ship queue <branch>');
  const commit = tipOfBranch(cwd, branch);
  if (!commit) throw new Error(`Invalid input: there is no branch ${branch} here`);
  // What is not committed does not go along, and saying nothing would let someone think it does.
  if (!branchNamed && hasUncommittedChanges(cwd)) stderr.write('note: changes you have not committed are not part of this.\n');
  const answer = await send<{ added: boolean }>(SHIP_CHANGES_PATH, { branch, commit });
  if (json) return printJson(answer);
  stdout.write(answer.added
    ? `${commit.slice(0, 10)} (${branch}) is in the queue. Two reviewers read it, then it is tested and goes out. See how far it is: ${invokeHint('ship changes')}\n`
    : `${commit.slice(0, 10)} (${branch}) was in the queue already.\n`);
}

async function changes(json: boolean): Promise<void> {
  const { changes: found } = await requestApi<{ changes: ShipChange[] }>('GET', SHIP_CHANGES_PATH);
  if (json) return printJson({ changes: found });
  if (found.length === 0) stdout.write('Nobody has put a change in the queue yet.\n');
  for (const change of found) {
    const title = commitTitle(process.cwd(), change.commit);
    stdout.write(`${change.commit.slice(0, 10)}  ${STATES[change.state] ?? safe(change.state)}  ${change.yours ? 'you' : safe(change.person)}${title ? `  ${safe(title)}` : ''}\n`);
    if (change.detail) stdout.write(`    ${safe(change.detail)}\n`);
    for (const each of change.rejections) stdout.write(`    The ${each.role === 'security_reviewer' ? 'security' : 'code'} reviewer (an agent) wrote: ${safe(each.reasons ?? 'no reasons were kept')}\n`);
  }
}

export async function cmdShip(argv: string[]): Promise<void> {
  const args = [...argv];
  const json = takeFlag(args, '--json') === true;
  const sub = args.shift();
  if (sub === 'status') {
    if (args.length > 0) throw new Error(`Invalid input: ${USAGE}`);
    return status(json);
  }
  if (sub === 'queue') {
    const branch = args.shift();
    if (args.length > 0 || branch?.startsWith('-')) throw new Error(`Invalid input: ${USAGE}`);
    return queue(branch, json);
  }
  if (sub === 'changes') {
    if (args.length > 0) throw new Error(`Invalid input: ${USAGE}`);
    return changes(json);
  }
  if (sub === 'freeze') {
    const reason = takeFlag(args, '--reason');
    if (typeof reason !== 'string' || reason.trim() === '') throw new Error('Invalid input: freeze needs --reason "<why shipping is held>"');
    if (reason.trim().length > SHIP_REASON_MAX_CHARS) throw new Error(`Invalid input: --reason is at most ${SHIP_REASON_MAX_CHARS} characters`);
    if (args.length > 0) throw new Error(`Invalid input: ${USAGE}`);
    return change(SHIP_FREEZE_PATH, { reason: reason.trim() }, json);
  }
  if (sub === 'thaw') {
    if (args.length > 0) throw new Error(`Invalid input: ${USAGE}`);
    stdout.write(`Nothing was thawed. A thaw is made by STACK staff signed in to the console in their own browser: ${SHIP_THAW_CONSOLE_URL}\n`);
    return exit(1);
  }
  if (sub === 'record-override') {
    const step = takeFlag(args, '--step');
    const commit = takeFlag(args, '--commit');
    const said = takeFlag(args, '--said');
    const frozen = takeFlag(args, '--frozen');
    const code = process.env['STACK_SHIP_OVERRIDE_CODE'];
    const run = process.env['STACK_SHIP_RELEASE_RUN'];
    if (typeof step !== 'string' || step.trim() === '') throw new Error('Invalid input: record-override needs --step <step>');
    if (typeof commit !== 'string' || !/^[0-9a-f]{40}$/.test(commit)) throw new Error('Invalid input: record-override needs --commit <full 40-character commit id>');
    if (typeof said !== 'string') throw new Error('Invalid input: record-override needs --said "<what the freeze said>"');
    if (frozen !== 'true' && frozen !== 'false') throw new Error('Invalid input: record-override needs --frozen true|false');
    if (typeof code !== 'string' || code === '') throw new Error('Invalid input: record-override needs STACK_SHIP_OVERRIDE_CODE (the override code minted in the console)');
    if (typeof run !== 'string' || run === '') throw new Error('Invalid input: record-override needs STACK_SHIP_RELEASE_RUN (the release run id)');
    if (args.length > 0) throw new Error(`Invalid input: ${USAGE}`);
    const recorded = await send<{ id: string; recorded_at: string }>(SHIP_OVERRIDES_PATH, {
      step: step.trim(), commit, said: said.trim().slice(0, SHIP_REASON_MAX_CHARS), frozen: frozen === 'true', code, run,
    });
    if (json) return printJson(recorded);
    stdout.write(`Recorded ${recorded.id} at ${recorded.recorded_at}.\n`);
    return;
  }
  throw new Error(`Invalid input: ${USAGE}`);
}
