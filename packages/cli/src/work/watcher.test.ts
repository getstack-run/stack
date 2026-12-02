import { appendFileSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { WorkApiError, type Method, type Uploader, type WorkApi } from './http.js';
import type { RepoContext } from './git.js';
import { readSessionIds, readWatcherState, workPaths, type WatchConfig, type WorkPaths } from './local.js';
import { folderRepositoryKey } from './repository.js';
import { insideFolders, Watcher } from './watcher.js';

// Synthetic records: every name, word and key is invented; the key is built from parts at run time.
const j = (...parts: string[]): string => parts.join('');
const FAKE_KEY = j('s', 'k-', 'abcdefghijklmnopqrstuvwx9999');
const INSIDE = 'aaaaaaaa-1111-2222-3333-444444444444';
const OUTSIDE = 'bbbbbbbb-1111-2222-3333-444444444444';

let root: string;
let home: string;
let followed: string;
let elsewhere: string;
let paths: WorkPaths;
let clock: number;
let n: number;

beforeEach(() => {
  root = realpathSync(mkdtempSync(join(tmpdir(), 'stack-watcher-test-')));
  home = join(root, 'home');
  followed = join(root, 'followed');
  elsewhere = join(root, 'elsewhere');
  for (const dir of [home, followed, elsewhere, join(home, '.claude', 'projects', 'p')]) mkdirSync(dir, { recursive: true });
  paths = workPaths(home);
  clock = Date.now();
  n = 0;
});
afterEach(() => rmSync(root, { recursive: true, force: true }));

const stamp = (): string => new Date(clock - 60_000 + n++ * 1000).toISOString();
const line = (value: object): string => `${JSON.stringify(value)}\n`;
const user = (id: string, cwd: string, text: string): string => line({ type: 'user', sessionId: id, cwd, timestamp: stamp(), message: { role: 'user', content: text } });
const reply = (id: string, cwd: string, text: string): string =>
  line({ type: 'assistant', sessionId: id, cwd, timestamp: stamp(), message: { role: 'assistant', stop_reason: 'end_turn', content: [{ type: 'text', text }] } });
const recordPath = (id: string): string => join(home, '.claude', 'projects', 'p', `${id}.jsonl`);

interface Request {
  method: Method;
  path: string;
  body?: unknown;
}

function fakes(): { api: WorkApi; requests: Request[]; uploads: Array<{ name: string; text: string }>; brain: string[][]; uploader: Uploader } {
  const requests: Request[] = [];
  const uploads: Array<{ name: string; text: string }> = [];
  const brain: string[][] = [];
  const api: WorkApi = {
    async call<T>(method: Method, path: string, options?: { body?: unknown }): Promise<T> {
      requests.push({ method, path, body: options?.body });
      if (method === 'PUT') return { work_id: 'wrk_abcdefgh1234', session_id: `wsn_${path.split('/')[4]?.slice(0, 8)}abcdefgh` } as T;
      return undefined as T;
    },
  };
  const uploader: Uploader = {
    async uploadMarkdown(name, text) {
      uploads.push({ name, text });
      return `drv_${uploads.length}abcdefgh`;
    },
    async addToBrain(ids) {
      brain.push(ids);
    },
  };
  return { api, requests, uploads, brain, uploader };
}

const repo = (): RepoContext => ({
  isRepo: true,
  key: folderRepositoryKey('demo'),
  branch: 'feature',
  defaultBranch: 'main',
  onDefaultBranch: false,
  linkedWorktree: false,
  topLevel: followed,
  summary: { branch: 'feature', head: 'abc123', ahead: 1, behind: 0, changed: ['src/a.ts'] },
});

const config = (): WatchConfig => ({ version: 1, folders: [followed], machine_label: 'test-machine', installed: [], platform: null });

function watcherWith(f: ReturnType<typeof fakes>): Watcher {
  return new Watcher({ paths, api: f.api, uploader: f.uploader, state: readWatcherState(paths), now: () => clock, repo, config });
}

const puts = (f: ReturnType<typeof fakes>): Request[] => f.requests.filter((request) => request.method === 'PUT');
const words = (count: number): string => 'word '.repeat(count);

describe('the watcher', () => {
  it('sends only sessions whose folder is followed (I10)', async () => {
    writeFileSync(recordPath(INSIDE), user(INSIDE, join(followed, 'app'), 'Add a shelf') + reply(INSIDE, join(followed, 'app'), 'Done.'));
    writeFileSync(recordPath(OUTSIDE), user(OUTSIDE, elsewhere, 'Private thing') + reply(OUTSIDE, elsewhere, 'Done privately.'));
    const f = fakes();
    const watcher = watcherWith(f);
    clock += 9_000;
    await watcher.tick();
    clock += 40_000;
    await watcher.tick();
    expect(puts(f)).toHaveLength(1);
    expect(puts(f)[0]?.path).toBe(`/v1/work/sessions/claude_code/${INSIDE}/state`);
    const everything = JSON.stringify(f.requests) + JSON.stringify(f.uploads);
    expect(everything).not.toContain(OUTSIDE);
    expect(everything).not.toContain('Private thing');
    expect(readSessionIds(paths)[`claude_code:${INSIDE}`]).toMatch(/^wsn_/);
    const body = puts(f)[0]?.body as { state: Record<string, unknown>; machine_label: string; observed_paths: string[]; tail: string };
    expect(body.state['asked']).toEqual(['Add a shelf']);
    expect(body.state['turn_finished']).toBe(true);
    expect(body.machine_label).toBe('test-machine');
    expect(body.observed_paths).toEqual(['src/a.ts']);
    expect(body.tail).toContain('Done.');
  });

  it('never writes more than 12 times a minute for a session, and ends with the newest state', async () => {
    writeFileSync(recordPath(INSIDE), user(INSIDE, followed, 'start'));
    const f = fakes();
    const watcher = watcherWith(f);
    const times: number[] = [];
    clock += 9_000;
    for (let i = 0; i < 150; i += 1) {
      appendFileSync(recordPath(INSIDE), user(INSIDE, followed, `message ${i}`));
      clock += 1_000;
      const before = puts(f).length;
      await watcher.tick();
      if (puts(f).length > before) times.push(clock);
    }
    expect(times.length).toBeGreaterThan(3);
    for (const at of times) expect(times.filter((other) => other > at - 60_000 && other <= at).length).toBeLessThanOrEqual(12);
    clock += 10_000;
    await watcher.tick();
    const last = puts(f).at(-1)?.body as { state: { asked: string[] } };
    expect(last.state.asked.at(-1)).toBe('message 149');
  });

  it('does not upload a transcript part twice after a restart, and finishes an open part after 20 quiet minutes', async () => {
    const text =
      user(INSIDE, followed, 'first') + reply(INSIDE, followed, words(6500)) +
      user(INSIDE, followed, 'second') + reply(INSIDE, followed, words(6500)) +
      user(INSIDE, followed, 'third') + reply(INSIDE, followed, 'closing words of the third turn, a little longer so the open part has substance. '.repeat(60));
    writeFileSync(recordPath(INSIDE), text);
    const f = fakes();
    let watcher = watcherWith(f);
    clock += 9_000;
    await watcher.tick();
    expect(f.uploads).toHaveLength(1);
    expect(f.uploads[0]?.name).toMatch(/-0001\.md$/);
    expect(f.brain).toEqual([['drv_1abcdefgh']]);
    const link = f.requests.find((request) => request.path.endsWith('/transcripts'))?.body as { file_id: string; part: number; started_at: string };
    expect(link).toMatchObject({ file_id: 'drv_1abcdefgh', part: 1 });
    expect(Date.parse(link.started_at)).not.toBeNaN();

    // A restart: a new process reads the record again from the start, and the state it remembers says part 1 is done.
    watcher = watcherWith(f);
    clock += 9_000;
    await watcher.tick();
    expect(f.uploads).toHaveLength(1);
    expect(f.brain).toHaveLength(1);

    clock += 21 * 60_000;
    await watcher.tick();
    expect(f.uploads).toHaveLength(2);
    expect(f.uploads[1]?.name).toMatch(/-0002\.md$/);
    clock += 21 * 60_000;
    await watcher.tick();
    watcher = watcherWith(f);
    clock += 21 * 60_000;
    await watcher.tick();
    expect(f.uploads).toHaveLength(2);
    expect(readWatcherState(paths).sessions[`claude_code:${INSIDE}`]?.uploaded.map((part) => [part.number, part.linked, part.brain_added])).toEqual([
      [1, true, true],
      [2, true, true],
    ]);
  });

  it('never lets a planted key leave the machine, in a state, a tail, a transcript or a link (I17)', async () => {
    const text = user(INSIDE, followed, `use the key ${FAKE_KEY} for this`) + reply(INSIDE, followed, `I saw ${FAKE_KEY} and did not copy it. ${words(6500)}`) +
      user(INSIDE, followed, `again ${FAKE_KEY}`) + reply(INSIDE, followed, words(6500)) + user(INSIDE, followed, `last ${FAKE_KEY}`);
    writeFileSync(recordPath(INSIDE), text);
    const f = fakes();
    const watcher = watcherWith(f);
    clock += 9_000;
    await watcher.tick();
    clock += 21 * 60_000;
    await watcher.tick();
    expect(f.uploads.length).toBeGreaterThan(0);
    const everything = JSON.stringify(f.requests) + JSON.stringify(f.uploads) + JSON.stringify(f.brain);
    expect(everything).not.toContain('abcdefghijklmnopqrstuvwx9999');
    expect(everything).toContain('[redacted]');
  });

  it('stops with a clear error when the sign-in is refused and keeps nothing else running', async () => {
    writeFileSync(recordPath(INSIDE), user(INSIDE, followed, 'hello'));
    const f = fakes();
    const failing: WorkApi = { call: async () => { throw new WorkApiError(401, 'UNAUTHORIZED', 'no'); } };
    const watcher = new Watcher({ paths, api: failing, uploader: f.uploader, state: readWatcherState(paths), now: () => clock, repo, config });
    clock += 9_000;
    await watcher.tick();
    expect(watcher.fatal).toBe('auth');
    expect(readWatcherState(paths).last_error?.code).toBe('api_401');
  });

  it('compares folders by real path, so a sibling with the same prefix is outside', () => {
    expect(insideFolders(join(followed, 'a', 'b'), [followed])).toBe(true);
    expect(insideFolders(followed, [followed])).toBe(true);
    expect(insideFolders(`${followed}-other`, [followed])).toBe(false);
  });
});

describe('the end of a session', () => {
  const unfinished = (): string =>
    user(INSIDE, followed, 'Build the shelf') +
    line({
      type: 'assistant', sessionId: INSIDE, cwd: followed, timestamp: stamp(),
      message: { role: 'assistant', stop_reason: 'tool_use', content: [{ type: 'tool_use', id: 'toolu_1', name: 'TodoWrite', input: { todos: [{ content: 'Write the tests', status: 'in_progress', activeForm: 'Writing' }, { content: 'Ship it', status: 'pending', activeForm: 'Shipping' }, { content: 'Design', status: 'completed', activeForm: 'Designing' }] } }] },
    });
  const ended = (f: ReturnType<typeof fakes>): Request[] => puts(f).filter((request) => (request.body as { ended: boolean }).ended);

  it('sends one final write with the unfinished task list after 20 quiet minutes, and no more', async () => {
    writeFileSync(recordPath(INSIDE), unfinished());
    const f = fakes();
    const watcher = watcherWith(f);
    clock += 9_000;
    await watcher.tick();
    expect(ended(f)).toHaveLength(0);
    clock += 10 * 60_000;
    await watcher.tick();
    expect(ended(f)).toHaveLength(0);
    clock += 11 * 60_000;
    await watcher.tick();
    expect(ended(f)).toHaveLength(1);
    const body = ended(f)[0]?.body as { state: { turn_finished: boolean; tasks: Array<{ text: string; state: string }> } };
    expect(body.state.turn_finished).toBe(false);
    expect(body.state.tasks.map((task) => [task.text, task.state])).toEqual([['Write the tests', 'in_progress'], ['Ship it', 'pending'], ['Design', 'completed']]);
    for (let i = 0; i < 5; i += 1) {
      clock += 60 * 60_000;
      await watcher.tick();
    }
    expect(ended(f)).toHaveLength(1);
    expect(readWatcherState(paths).sessions[`claude_code:${INSIDE}`]?.ended_sent_at).toBeTruthy();
  });

  it('writes a session that picks up again as a normal write, and ends it again after another quiet time', async () => {
    writeFileSync(recordPath(INSIDE), unfinished());
    const f = fakes();
    const watcher = watcherWith(f);
    clock += 9_000;
    await watcher.tick();
    clock += 21 * 60_000;
    await watcher.tick();
    expect(ended(f)).toHaveLength(1);
    appendFileSync(recordPath(INSIDE), user(INSIDE, followed, 'I am back'));
    clock += 1_000;
    await watcher.tick();
    clock += 9_000;
    await watcher.tick();
    expect(puts(f).at(-1)?.body).toMatchObject({ ended: false, state: { asked: ['Build the shelf', 'I am back'] } });
    expect(readWatcherState(paths).sessions[`claude_code:${INSIDE}`]?.ended_sent_at).toBeNull();
    clock += 21 * 60_000;
    await watcher.tick();
    expect(ended(f)).toHaveLength(2);
  });

  it('does not send the final write again after the watcher restarts', async () => {
    writeFileSync(recordPath(INSIDE), unfinished());
    const f = fakes();
    let watcher = watcherWith(f);
    clock += 9_000;
    await watcher.tick();
    clock += 21 * 60_000;
    await watcher.tick();
    expect(ended(f)).toHaveLength(1);
    const before = puts(f).length;
    watcher = watcherWith(f);
    for (let i = 0; i < 3; i += 1) {
      clock += 25 * 60_000;
      await watcher.tick();
    }
    expect(puts(f)).toHaveLength(before);
  });
});
