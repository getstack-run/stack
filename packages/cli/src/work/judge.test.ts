import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { api } from '../api.js';
import { handInUnit, JudgeRefusal, type JudgeOptions, type UnitForJudge } from './judge.js';
import { approvedCheckHashes, workPaths } from './local.js';
import { checkHash } from './repository.js';

vi.mock('../api.js', async (importOriginal) => ({ ...(await importOriginal<object>()), api: vi.fn() }));

const j = (...parts: string[]): string => parts.join('');
let root: string;
let repo: string;
let scratch: string;
let paths: ReturnType<typeof workPaths>;

const git = (...args: string[]): string => execFileSync('git', ['-C', repo, '-c', 'user.name=Test', '-c', 'user.email=test@example.test', ...args], { encoding: 'utf8' });
const slash = (path: string): string => path.replaceAll('\\', '/');

beforeEach(() => {
  vi.mocked(api).mockReset();
  root = mkdtempSync(join(tmpdir(), 'stack-judge-test-'));
  repo = join(root, 'repo');
  scratch = join(root, 'scratch');
  execFileSync('git', ['init', '-q', repo]);
  writeFileSync(join(repo, 'a.txt'), 'one\n');
  git('add', '.');
  git('commit', '-q', '-m', 'first');
  paths = workPaths(join(root, 'home'));
  execFileSync('node', ['-e', `require('fs').mkdirSync(${JSON.stringify(scratch)})`]);
});
afterEach(() => rmSync(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 }));

const unitFor = (check: string | null, extra: Partial<UnitForJudge> = {}): UnitForJudge => ({
  id: 'wun_abcdefgh1234',
  key: 'I1',
  check,
  check_sha256: check === null ? null : checkHash(check),
  signed: true,
  ...extra,
});
const options = (extra: Partial<JudgeOptions> = {}): JudgeOptions => ({
  paths,
  cwd: repo,
  sessionId: 'wsn_abcdefgh1234',
  tempRoot: scratch,
  confirm: { isTTY: true, ask: async () => 'yes' },
  ...extra,
});
const nodeCheck = (code: string): string => `node -e "${code}"`;
const accepted = { unit: { state: 'completed' }, attempt: { outcome: 'accepted' } };
const rejected = { unit: { state: 'working' }, attempt: { outcome: 'rejected' } };
const sent = (): { check_result?: Record<string, unknown>; commit?: string; session_id: string } => (vi.mocked(api).mock.calls.at(-1)?.[2] as { body: never }).body;

const slow = (name: string, fn: () => Promise<void>): void => it(name, fn, 60_000);

describe('the judge', () => {
  slow('refuses a check whose hash is not the unit\'s and runs nothing', async () => {
    const marker = slash(join(root, 'marker-1'));
    const check = nodeCheck(`require('fs').writeFileSync('${marker}','x')`);
    const unit = unitFor(check, { check_sha256: 'f'.repeat(64) });
    await expect(handInUnit(unit, options())).rejects.toThrow(JudgeRefusal);
    expect(existsSync(marker)).toBe(false);
    expect(api).not.toHaveBeenCalled();
  });

  slow('refuses an unsigned unit and runs nothing', async () => {
    const marker = slash(join(root, 'marker-2'));
    const unit = unitFor(nodeCheck(`require('fs').writeFileSync('${marker}','x')`), { signed: false });
    await expect(handInUnit(unit, options())).rejects.toThrow(/not signed/);
    expect(existsSync(marker)).toBe(false);
  });

  slow('shows the check and asks the first time on a terminal, and refuses without one unless it was approved before', async () => {
    const marker = slash(join(root, 'marker-3'));
    const check = nodeCheck(`require('fs').writeFileSync('${marker}','x')`);
    const unit = unitFor(check);
    vi.mocked(api).mockResolvedValue(accepted);

    await expect(handInUnit(unit, options({ confirm: { isTTY: false } }))).rejects.toThrow(/terminal/);
    expect(existsSync(marker)).toBe(false);
    expect(approvedCheckHashes(paths).size).toBe(0);

    await expect(handInUnit(unit, options({ confirm: { isTTY: true, ask: async () => 'no' } }))).rejects.toThrow(/not approved/);
    expect(existsSync(marker)).toBe(false);

    expect(await handInUnit(unit, options())).toBe(0);
    expect(existsSync(marker)).toBe(true);
    expect(approvedCheckHashes(paths).has(checkHash(check))).toBe(true);

    rmSync(marker);
    expect(await handInUnit(unit, options({ confirm: { isTTY: false } }))).toBe(0);
    expect(existsSync(marker)).toBe(true);
  });

  slow('sends the commit, the hashes, the exit code and the redacted tail when the check passes', async () => {
    vi.mocked(api).mockResolvedValue(accepted);
    const fake = j("'s'+'k-'+", "'abcdefghijklmnopqrstuvwx1234'");
    const check = nodeCheck(`console.log(${fake})`);
    expect(await handInUnit(unitFor(check), options())).toBe(0);
    const body = sent();
    const output = `${j('s', 'k-', 'abcdefghijklmnopqrstuvwx1234')}\n`;
    expect(body.session_id).toBe('wsn_abcdefgh1234');
    expect(body.commit).toBe(git('rev-parse', 'HEAD').trim());
    expect(body.check_result).toMatchObject({ check_sha256: checkHash(check), exit_code: 0, output_sha256: createHash('sha256').update(output).digest('hex') });
    expect(String(body.check_result?.['output_tail'])).not.toContain('abcdefghijklmnopqrstuvwx1234');
    expect(String(body.check_result?.['output_tail'])).toContain('[redacted]');
  });

  slow('sends a failing exit code and answers 1 when the API rejects', async () => {
    vi.mocked(api).mockResolvedValue(rejected);
    expect(await handInUnit(unitFor(nodeCheck('process.exit(3)')), options())).toBe(1);
    expect(sent().check_result).toMatchObject({ exit_code: 3 });
  });

  slow('removes the worktree and the temporary folder after a pass, a failure and a timeout', async () => {
    vi.mocked(api).mockResolvedValue(rejected);
    for (const [code, timeoutMs] of [['process.exit(0)', undefined], ['process.exit(1)', undefined], ['setTimeout(()=>{},60000)', 700]] as const) {
      await handInUnit(unitFor(nodeCheck(code)), options({ ...(timeoutMs ? { timeoutMs } : {}) }));
      expect(readdirSync(scratch)).toEqual([]);
      expect(git('worktree', 'list').trim().split('\n')).toHaveLength(1);
    }
    expect(sent().check_result).toMatchObject({ exit_code: -1 });
  });

  slow('keeps secret-named variables out of the check\'s environment', async () => {
    vi.mocked(api).mockResolvedValue(accepted);
    const env = { ...process.env, MY_API_KEY_X: 'planted', KEEP_ME: 'yes' };
    await handInUnit(unitFor(nodeCheck('console.log(String(process.env.MY_API_KEY_X),String(process.env.KEEP_ME))')), options({ env }));
    expect(String(sent().check_result?.['output_tail']).trim()).toBe('undefined yes');
  });

  slow('refuses uncommitted changes to tracked files unless a commit is named', async () => {
    vi.mocked(api).mockResolvedValue(accepted);
    const head = git('rev-parse', 'HEAD').trim();
    writeFileSync(join(repo, 'a.txt'), 'changed\n');
    const unit = unitFor(nodeCheck('process.exit(0)'));
    await expect(handInUnit(unit, options())).rejects.toThrow(/uncommitted/);
    expect(await handInUnit(unit, options({ commit: head }))).toBe(0);
    expect(sent().commit).toBe(head);
    git('checkout', '--', 'a.txt');
    writeFileSync(join(repo, 'untracked.txt'), 'x');
    expect(await handInUnit(unit, options())).toBe(0);
  });

  slow('sends a unit with no check without a result and says it waits for a person', async () => {
    vi.mocked(api).mockResolvedValue({ unit: { state: 'input_required' }, attempt: null });
    expect(await handInUnit(unitFor(null), options())).toBe(0);
    expect(vi.mocked(api).mock.calls[0]?.[1]).toBe('/v1/work/units/wun_abcdefgh1234/hand-in');
    expect(sent().check_result).toBeUndefined();
  });
});
