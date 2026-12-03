import { afterEach, describe, expect, it, vi } from 'vitest';
import { Stack } from '../index.js';

interface Sent {
  method: string;
  path: string;
  search: string;
  body: unknown;
  headers: Record<string, string>;
}

function stubFetch(reply: { status: number; body?: unknown } = { status: 200, body: {} }): Sent[] {
  const calls: Sent[] = [];
  vi.stubGlobal(
    'fetch',
    vi.fn(async (url: string, init: { method?: string; body?: string; headers?: Record<string, string> }) => {
      const parsed = new URL(url);
      calls.push({
        method: init.method ?? 'GET',
        path: parsed.pathname,
        search: parsed.search,
        body: init.body ? JSON.parse(init.body) : undefined,
        headers: init.headers ?? {},
      });
      return new Response(JSON.stringify(reply.body ?? {}), { status: reply.status, headers: { 'content-type': 'application/json' } });
    }),
  );
  return calls;
}

const stack = () => new Stack({ apiKey: 'sk_live_work_test', baseUrl: 'http://api.fixture' });
const KEY = `sha256:${'a'.repeat(64)}`;
const WORK = 'wrk_0123456789abcdef';
const SESSION = 'wsn_0123456789abcdef';
const SET = 'wst_0123456789abcdef';
const UNIT = 'wun_0123456789abcdef';
const TOKEN = 'jwt.passport.token';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('WorkService', () => {
  it('reads the pick-up, the lists and the board with their queries, and the Passport only on an agent call', async () => {
    const calls = stubFetch({ status: 200, body: { todos: [], owed: [], work: null } });
    await stack().work.resume({ repository_key: KEY, branch: 'feat/x', work_id: WORK });
    await stack().work.resume({ repository_key: KEY }, { passportToken: TOKEN });
    await stack().work.list({ repository_key: KEY, status: 'open', limit: 5 });
    await stack().work.listTodos({ state: 'all', owner_kind: 'agent', limit: 10 });
    await stack().work.listUnitSets({ status: 'signed' });
    await stack().work.board();
    expect(calls[0]).toMatchObject({ method: 'GET', path: '/v1/work/resume' });
    expect(new URLSearchParams(calls[0]!.search).get('branch')).toBe('feat/x');
    expect(new URLSearchParams(calls[0]!.search).get('work_id')).toBe(WORK);
    expect(calls[0]!.headers['X-Passport-Token']).toBeUndefined();
    expect(calls[1]!.headers['X-Passport-Token']).toBe(TOKEN);
    expect(new URLSearchParams(calls[2]!.search).get('limit')).toBe('5');
    expect(new URLSearchParams(calls[3]!.search).get('owner_kind')).toBe('agent');
    expect(new URLSearchParams(calls[4]!.search).get('status')).toBe('signed');
    expect(calls[5]).toMatchObject({ method: 'GET', path: '/v1/work/board' });
  });

  it('sends record only when it is given, as true or false', async () => {
    const calls = stubFetch({ status: 200, body: { todos: [], owed: [], work: null } });
    await stack().work.resume({ repository_key: KEY });
    await stack().work.resume({ repository_key: KEY, record: false });
    await stack().work.resume({ repository_key: KEY, record: true });
    expect(new URLSearchParams(calls[0]!.search).has('record')).toBe(false);
    expect(new URLSearchParams(calls[1]!.search).get('record')).toBe('false');
    expect(new URLSearchParams(calls[2]!.search).get('record')).toBe('true');
  });

  it('writes a session state to the path the client and its session id make, encoding the id', async () => {
    const calls = stubFetch({ status: 200, body: { work_id: WORK, session_id: SESSION, todos: [], owed: [], todo_open: 0, overlaps: [], lost_units: [] } });
    const result = await stack().work.putSessionState('codex', 'a/b', {
      state: { client: 'codex', at: '2026-12-01T10:00:00.000Z' },
      repository_key: KEY,
      repository_label: 'acme/app',
    });
    expect(result.session_id).toBe(SESSION);
    expect(calls[0]).toMatchObject({ method: 'PUT', path: '/v1/work/sessions/codex/a%2Fb/state' });
  });

  it('reads one of its own sessions by the client and its id, and writes a session with no state, tail or changed files', async () => {
    const calls = stubFetch({ status: 200, body: { id: SESSION, work_id: WORK } });
    const found = await stack().work.getSession('claude_code', 'sess/1');
    await stack().work.putSessionState('claude_code', 'sess/1', { repository_key: KEY, repository_label: 'acme/app' });
    expect(found).toEqual({ id: SESSION, work_id: WORK });
    expect(calls[0]).toMatchObject({ method: 'GET', path: '/v1/work/sessions/claude_code/sess%2F1' });
    expect(calls[1]!.body).toEqual({ repository_key: KEY, repository_label: 'acme/app' });
  });

  it('calls each route of a work, a to-do item, a claim, a set and a unit with the verb and path the API has', async () => {
    const calls = stubFetch();
    const s = stack();
    await s.work.get(WORK);
    await s.work.writeNotes(WORK, { notes: 'n' });
    await s.work.close(WORK, { reason: 'done' });
    await s.work.openTodo({ text: 'x' });
    await s.work.closeTodo('owe_0123456789abcdef', { reason: 'r' });
    await s.work.declareClaims({ session_id: SESSION, areas: [{ kind: 'path', value: 'a/**' }] });
    await s.work.releaseClaims({ session_id: SESSION });
    await s.work.getUnitSet(SET);
    await s.work.signUnitSet(SET, { set_hash: 'b'.repeat(64) });
    await s.work.cancelUnitSet(SET);
    await s.work.orderUnitSets({ ids: [SET] });
    await s.work.nextUnit(SET, { session_id: SESSION });
    await s.work.getUnit(UNIT);
    await s.work.releaseUnit(UNIT, { session_id: SESSION, reason: 'r' });
    await s.work.acceptUnit(UNIT);
    await s.work.sendBackUnit(UNIT, { reason: 'r' });
    await s.work.takeOverUnit(UNIT, { session_id: SESSION, reason: 'r' });
    await s.work.signUnit(UNIT);
    await s.work.getSettings();
    await s.work.putSettings({ share_transcripts: false });
    expect(calls.map((c) => `${c.method} ${c.path}`)).toEqual([
      `GET /v1/work/${WORK}`,
      `PUT /v1/work/${WORK}/notes`,
      `POST /v1/work/${WORK}/close`,
      'POST /v1/work/todos',
      'POST /v1/work/todos/owe_0123456789abcdef/close',
      'POST /v1/work/claims',
      'POST /v1/work/claims/release',
      `GET /v1/work/unit-sets/${SET}`,
      `POST /v1/work/unit-sets/${SET}/sign`,
      `POST /v1/work/unit-sets/${SET}/cancel`,
      'PUT /v1/work/unit-sets/order',
      `POST /v1/work/unit-sets/${SET}/next`,
      `GET /v1/work/units/${UNIT}`,
      `POST /v1/work/units/${UNIT}/release`,
      `POST /v1/work/units/${UNIT}/accept`,
      `POST /v1/work/units/${UNIT}/send-back`,
      `POST /v1/work/units/${UNIT}/take-over`,
      `POST /v1/work/units/${UNIT}/sign`,
      'GET /v1/work/settings',
      'PUT /v1/work/settings',
    ]);
  });

  it('hands a unit in with or without a check result, and splits one', async () => {
    const calls = stubFetch();
    const s = stack();
    await s.work.handInUnit(UNIT, { session_id: SESSION, commit: 'abc1234' }, { passportToken: TOKEN });
    await s.work.handInUnit(UNIT, { session_id: SESSION, check_result: { check_sha256: 'c'.repeat(64), exit_code: 0, output_sha256: 'd'.repeat(64), output_tail: 'ok' } });
    await s.work.splitUnit(UNIT, { session_id: SESSION, children: [{ key: 'a', task: 'a' }, { key: 'b', task: 'b' }] });
    expect(calls[0]).toMatchObject({ method: 'POST', path: `/v1/work/units/${UNIT}/hand-in`, body: { session_id: SESSION, commit: 'abc1234' } });
    expect(calls[0]!.headers['X-Passport-Token']).toBe(TOKEN);
    expect((calls[1]!.body as { check_result: { exit_code: number } }).check_result.exit_code).toBe(0);
    expect(calls[2]).toMatchObject({ method: 'POST', path: `/v1/work/units/${UNIT}/split` });
  });

  it('answers the reason when there is no unit to take', async () => {
    stubFetch({ status: 200, body: { status: 'blocked', blocked: 2 } });
    const next = await stack().work.nextUnit(SET, { session_id: SESSION });
    expect(next).toEqual({ status: 'blocked', blocked: 2 });
  });
});
