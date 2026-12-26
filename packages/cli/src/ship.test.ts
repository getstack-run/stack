import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiRequestError, requestApi } from './api.js';
import { exit } from './exit.js';
import { checkedOutBranch, commitTitle, hasUncommittedChanges, tipOfBranch } from './work/git.js';
import { SHIP_CHANGES_PATH, SHIP_EXIT, SHIP_FREEZE_PATH, SHIP_OVERRIDES_PATH, SHIP_SIGN_IN_PROBE_PATH, SHIP_STATUS_PATH, SHIP_THAW_CONSOLE_URL, cmdShip, mayShip, shipLine } from './ship.js';

vi.mock('./api.js', async (importOriginal) => ({ ...await importOriginal<object>(), requestApi: vi.fn(async () => ({})) }));
vi.mock('./work/git.js', async (importOriginal) => ({ ...await importOriginal<object>(), checkedOutBranch: vi.fn(), tipOfBranch: vi.fn(), hasUncommittedChanges: vi.fn(), commitTitle: vi.fn() }));
vi.mock('./exit.js', async (importOriginal) => ({
  ...await importOriginal<object>(),
  exit: vi.fn((code: number) => { throw new Error(`exit ${code}`); }),
}));

const out: string[] = [];
const err: string[] = [];
beforeEach(() => {
  vi.clearAllMocks();
  out.length = 0;
  err.length = 0;
  vi.spyOn(process.stdout, 'write').mockImplementation((chunk) => { out.push(String(chunk)); return true; });
  vi.spyOn(process.stderr, 'write').mockImplementation((chunk) => { err.push(String(chunk)); return true; });
});

const thawed = { frozen: false, may_ship: true, record: 'present', reason: null, set_by: 'op_staff', set_at: '2026-12-20T10:00:00.000Z' };
const frozen = { frozen: true, may_ship: false, record: 'present', reason: 'HOLD until the launch agent is done', set_by: 'op_staff', set_at: '2026-12-20T11:00:00.000Z' };

describe('ship queue and ship changes', () => {
  const commit = 'c'.repeat(40);
  const git = (here: { branch?: string; tip?: string; dirty?: boolean; title?: string }) => {
    vi.mocked(checkedOutBranch).mockReturnValue(here.branch ?? null);
    vi.mocked(tipOfBranch).mockReturnValue(here.tip ?? null);
    vi.mocked(hasUncommittedChanges).mockReturnValue(here.dirty ?? false);
    vi.mocked(commitTitle).mockReturnValue(here.title ?? null);
  };

  it('sends the branch checked out here and its last commit, and says what is not part of it', async () => {
    git({ branch: 'fix/one', tip: commit, dirty: true });
    vi.mocked(requestApi).mockResolvedValueOnce({ added: true });
    await cmdShip(['queue']);
    expect(requestApi).toHaveBeenCalledTimes(1);
    expect(vi.mocked(requestApi).mock.calls[0]!.slice(0, 3)).toEqual(['POST', SHIP_CHANGES_PATH, { body: { branch: 'fix/one', commit } }]);
    expect(out.join('')).toContain('is in the queue');
    expect(err.join('')).toContain('not committed');
  });

  it('asks nothing of STACK without a branch, for one that is not here, or with a stray word', async () => {
    git({});
    for (const args of [['queue'], ['queue', 'fix/none'], ['queue', 'a', 'b'], ['queue', '--all'], ['changes', 'x']]) await expect(cmdShip(args), args.join(' ')).rejects.toThrow(/Invalid input/);
    expect(requestApi).not.toHaveBeenCalled();
  });

  it('lists how far each change is, with a reviewer\'s reasons marked as an agent\'s', async () => {
    git({ title: 'Fix the total' });
    vi.mocked(requestApi).mockResolvedValueOnce({ changes: [
      { commit, person: 'op_a:owner', state: 'rejected', reason: null, detail: '', queued_at: 'x', yours: true, rejections: [{ role: 'security_reviewer', reasons: 'It opens \u001b[31mthe door.' }] },
      { commit, person: 'op_a:mem_b', state: 'waits_for_owner', reason: null, detail: '', queued_at: 'x', yours: false, rejections: [] },
    ] });
    await cmdShip(['changes']);
    const text = out.join('');
    expect(text).toContain('cccccccccc  rejected  you  Fix the total');
    expect(text).toContain('The security reviewer (an agent) wrote: It opens ');
    expect(text).not.toContain('\u001b');
    expect(text).toContain('waits for the owner\'s yes  op_a:mem_b');
  });
});

describe('ship status', () => {
  it('says production may be shipped to and exits 0 only for a thawed answer', async () => {
    vi.mocked(requestApi).mockResolvedValueOnce(thawed);
    await expect(cmdShip(['status'])).rejects.toThrow(`exit ${SHIP_EXIT.mayShip}`);
    expect(requestApi).toHaveBeenCalledWith('GET', SHIP_STATUS_PATH);
    expect(out.join('')).toMatch(/^Not frozen \(thawed 2026-12-20T10:00:00.000Z by op_staff\)\. Production may be shipped to\.\n$/);
  });

  it('prints the reason and exits 3 while frozen', async () => {
    vi.mocked(requestApi).mockResolvedValueOnce(frozen);
    await expect(cmdShip(['status'])).rejects.toThrow(`exit ${SHIP_EXIT.frozen}`);
    expect(out.join('')).toBe('FROZEN since 2026-12-20T11:00:00.000Z by op_staff: HOLD until the launch agent is done\n');
  });

  it('exits 1, frozen, when the API cannot read the record (503) or cannot be reached', async () => {
    vi.mocked(requestApi).mockRejectedValueOnce(new ApiRequestError(503, 'GET', SHIP_STATUS_PATH, { frozen: true, may_ship: false, record: 'unreadable', reason: 'could not be read' }));
    await expect(cmdShip(['status'])).rejects.toThrow(`exit ${SHIP_EXIT.unknown}`);
    expect(out.join('')).toMatch(/^FROZEN: could not be read/);

    vi.mocked(requestApi).mockRejectedValueOnce(new TypeError('fetch failed'));
    await expect(cmdShip(['status'])).rejects.toThrow(`exit ${SHIP_EXIT.unknown}`);
    expect(err.join('')).toMatch(/Treat production as frozen/);
  });

  it('an API with no freeze route is still frozen (exit 1), and the answer says whether the sign-in is staff\'s', async () => {
    const notFound = () => new ApiRequestError(404, 'GET', SHIP_STATUS_PATH, { error: 'Not Found' });
    vi.mocked(requestApi).mockRejectedValueOnce(notFound()).mockResolvedValueOnce({ items: [] });
    await expect(cmdShip(['status', '--json'])).rejects.toThrow(`exit ${SHIP_EXIT.unknown}`);
    expect(requestApi).toHaveBeenLastCalledWith('GET', SHIP_SIGN_IN_PROBE_PATH);
    expect(JSON.parse(out.join(''))).toMatchObject({ frozen: true, may_ship: false, record: 'missing', staff: true });

    for (const refused of [new ApiRequestError(403, 'GET', SHIP_SIGN_IN_PROBE_PATH, { error: 'insufficient_scope' }), new TypeError('fetch failed')]) {
      out.length = 0;
      vi.mocked(requestApi).mockRejectedValueOnce(notFound()).mockRejectedValueOnce(refused);
      await expect(cmdShip(['status', '--json'])).rejects.toThrow(`exit ${SHIP_EXIT.unknown}`);
      expect(JSON.parse(out.join(''))).toMatchObject({ frozen: true, may_ship: false, record: 'missing', staff: false });
    }
    expect(err.join('')).toMatch(/STACK_OAUTH_SCOPE="<your scopes> admin"/);
  });

  it('names the admin scope when the sign-in is refused', async () => {
    vi.mocked(requestApi).mockRejectedValueOnce(new ApiRequestError(403, 'GET', SHIP_STATUS_PATH, { error: 'insufficient_scope' }));
    await expect(cmdShip(['status'])).rejects.toThrow(`exit ${SHIP_EXIT.unknown}`);
    expect(err.join('')).toMatch(/STACK_OAUTH_SCOPE="<your scopes> admin" npx @getstackrun\/cli auth login/);
  });

  it('reads an answer as "may ship" only when it says so plainly', () => {
    expect(mayShip(thawed)).toBe(true);
    expect(mayShip(frozen)).toBe(false);
    expect(mayShip(undefined)).toBe(false);
    expect(mayShip({ may_ship: true })).toBe(false);
    expect(mayShip({ frozen: false })).toBe(false);
    expect(shipLine({})).toBe('FROZEN: no reason given');
  });
});

describe('ship freeze and thaw', () => {
  it('freezes with the trimmed reason, sent once', async () => {
    vi.mocked(requestApi).mockResolvedValueOnce({ ...frozen, changed: true });
    await cmdShip(['freeze', '--reason', '  HOLD until the launch agent is done ']);
    expect(requestApi).toHaveBeenLastCalledWith('POST', SHIP_FREEZE_PATH, { body: { reason: 'HOLD until the launch agent is done' } });
    expect(out.join('')).toMatch(/^FROZEN since .* by op_staff: HOLD until the launch agent is done\n$/);
    expect(requestApi).toHaveBeenCalledTimes(1);
  });

  it('never thaws: it prints the console address, sends nothing and exits 1', async () => {
    await expect(cmdShip(['thaw'])).rejects.toThrow('exit 1');
    expect(requestApi).not.toHaveBeenCalled();
    expect(out.join('')).toBe(`Nothing was thawed. A thaw is made by STACK staff signed in to the console in their own browser: ${SHIP_THAW_CONSOLE_URL}\n`);
  });

  it('reports a refusal without sending the change again', async () => {
    vi.mocked(requestApi).mockRejectedValueOnce(new ApiRequestError(403, 'POST', SHIP_FREEZE_PATH, { error: { message: 'this action requires a non-agent principal' } }));
    await expect(cmdShip(['freeze', '--reason', 'hold'])).rejects.toThrow('exit 1');
    expect(requestApi).toHaveBeenCalledTimes(1);
    expect(err.join('')).toMatch(/API 403 POST \/v1\/admin\/ship-freeze\/freeze/);
  });

  const COMMIT = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';

  it('records an override once, with its code and run, and prints its id; a refusal exits 1', async () => {
    vi.mocked(requestApi).mockResolvedValueOnce({ id: 'aa_1', recorded_at: '2026-12-20T10:00:00.000Z' });
    vi.stubEnv('STACK_SHIP_OVERRIDE_CODE', 'sfo_code');
    vi.stubEnv('STACK_SHIP_RELEASE_RUN', 'run_1');
    await cmdShip(['record-override', '--step', 'ship api', '--commit', COMMIT, '--said', ' FROZEN: HOLD. ', '--frozen', 'true', '--json']);
    expect(requestApi).toHaveBeenLastCalledWith('POST', SHIP_OVERRIDES_PATH, { body: { step: 'ship api', commit: COMMIT, said: 'FROZEN: HOLD.', frozen: true, code: 'sfo_code', run: 'run_1' } });
    expect(JSON.parse(out.join(''))).toEqual({ id: 'aa_1', recorded_at: '2026-12-20T10:00:00.000Z' });
    vi.mocked(requestApi).mockRejectedValueOnce(new ApiRequestError(404, 'POST', SHIP_OVERRIDES_PATH, { error: { message: 'Not found' } }));
    await expect(cmdShip(['record-override', '--step', 'ship api', '--commit', COMMIT, '--said', 'x', '--frozen', 'false'])).rejects.toThrow('exit 1');
    vi.unstubAllEnvs();
    expect(requestApi).toHaveBeenCalledTimes(2);
  });

  it('refuses an override with a missing or bad field before any request', async () => {
    const rest: string[] = [];
    vi.stubEnv('STACK_SHIP_OVERRIDE_CODE', 'c');
    vi.stubEnv('STACK_SHIP_RELEASE_RUN', 'r');
    await expect(cmdShip(['record-override', '--commit', COMMIT, '--said', 'x', '--frozen', 'true', ...rest])).rejects.toThrow(/--step/);
    await expect(cmdShip(['record-override', '--step', 's', '--commit', '71dd7187e', '--said', 'x', '--frozen', 'true', ...rest])).rejects.toThrow(/--commit/);
    await expect(cmdShip(['record-override', '--step', 's', '--commit', COMMIT, '--frozen', 'true', ...rest])).rejects.toThrow(/--said/);
    await expect(cmdShip(['record-override', '--step', 's', '--commit', COMMIT, '--said', 'x', '--frozen', 'yes', ...rest])).rejects.toThrow(/--frozen/);
    vi.stubEnv('STACK_SHIP_OVERRIDE_CODE', '');
    await expect(cmdShip(['record-override', '--step', 's', '--commit', COMMIT, '--said', 'x', '--frozen', 'true'])).rejects.toThrow(/STACK_SHIP_OVERRIDE_CODE/);
    vi.stubEnv('STACK_SHIP_OVERRIDE_CODE', 'c');
    vi.stubEnv('STACK_SHIP_RELEASE_RUN', '');
    await expect(cmdShip(['record-override', '--step', 's', '--commit', COMMIT, '--said', 'x', '--frozen', 'true'])).rejects.toThrow(/STACK_SHIP_RELEASE_RUN/);
    // A code on the command line is not read: it is an unknown argument.
    vi.stubEnv('STACK_SHIP_RELEASE_RUN', 'r');
    await expect(cmdShip(['record-override', '--step', 's', '--commit', COMMIT, '--said', 'x', '--frozen', 'true', '--code', 'c'])).rejects.toThrow(/Invalid input/);
    vi.unstubAllEnvs();
    expect(requestApi).not.toHaveBeenCalled();
  });

  it('refuses a missing or long reason and stray words before any request', async () => {
    await expect(cmdShip(['freeze'])).rejects.toThrow(/needs --reason/);
    await expect(cmdShip(['freeze', '--reason', ' '])).rejects.toThrow(/needs --reason/);
    await expect(cmdShip(['freeze', '--reason', 'x'.repeat(501)])).rejects.toThrow(/at most 500/);
    await expect(cmdShip(['thaw', 'now'])).rejects.toThrow(/ship takes/);
    await expect(cmdShip(['open'])).rejects.toThrow(/ship takes/);
    expect(requestApi).not.toHaveBeenCalled();
    expect(exit).not.toHaveBeenCalled();
  });
});
