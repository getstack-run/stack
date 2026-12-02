import assert from 'node:assert/strict';
import { test } from 'node:test';
import { LOADER_GROUP, type ToolGroupPolicy } from '@stack/mcp-server';
import { createSessionToolSet } from './tool-sets.js';
import { ToolPiecesStore, type PiecesReadResult } from './tool-pieces-store.js';

const PIECE = 'email';
const deferred = <T>() => { let resolve!: (v: T) => void; const promise = new Promise<T>((r) => { resolve = r; }); return { promise, resolve }; };
const session = (read: () => Promise<PiecesReadResult>) => ({
  source: { read } as never,
  opts: { principal: 'operator:op_1', apiUrl: 'http://api.test', bearer: 'b', fetchImpl: fetch, timeoutMs: 1000, audience: 'owner' as const },
});

test('a session whose first read overlaps the close of the principal\'s last session still follows changes', async () => {
  let clock = 1_000;
  const store = new ToolPiecesStore(() => clock);
  const a = session(async () => null); // A's read fails: core only, no reading
  const A = await createSessionToolSet(a.source, store, a.opts);
  clock += 10_000; // the pause after the failure is over
  const first = deferred<PiecesReadResult>();
  let answer: PiecesReadResult = { audience: 'owner', operatorId: 'op_1', pieces: [] };
  let reads = 0;
  const b = session(() => { reads += 1; return reads === 1 ? first.promise : Promise.resolve(answer); });
  const opening = createSessionToolSet(b.source, store, b.opts);
  A.detach(); // the old session closes while B's first read is in flight
  first.resolve(answer);
  const B = await opening;
  // The owner switches a piece on; the API's notice arrives, and B also asks for the list after the reading is old.
  answer = { audience: 'owner', operatorId: 'op_1', pieces: [PIECE] };
  store.invalidate('op_1', () => undefined);
  await new Promise((r) => setImmediate(r));
  clock += 10 * 60_000;
  await B.refresh();
  assert.deepEqual([...B.controller.currentPieces], [PIECE]);
});

test('a change notice that arrives while a read is in flight is not forgotten', async () => {
  let clock = 1_000;
  const store = new ToolPiecesStore(() => clock);
  store.setLive(true);
  const pending: Array<ReturnType<typeof deferred<PiecesReadResult>>> = [];
  let reads = 0;
  const s = session(() => { reads += 1; if (reads === 1) return Promise.resolve({ audience: 'owner', operatorId: 'op_1', pieces: [] }); const d = deferred<PiecesReadResult>(); pending.push(d); return d.promise; });
  const S = await createSessionToolSet(s.source, store, s.opts);
  store.invalidate('op_1', () => undefined);          // change 1: read begins
  store.invalidate('op_1', () => undefined);          // change 2 arrives while it is in flight
  pending[0]!.resolve({ audience: 'owner', operatorId: 'op_1', pieces: [] }); // answered from before change 2
  await new Promise((r) => setImmediate(r));
  clock += 1_000;
  assert.equal(S.listIsStale(clock), true, 'the second notice must leave the reading due');
});

test('a notice that arrives during the very first read leaves the reading due', async () => {
  let clock = 1_000;
  const store = new ToolPiecesStore(() => clock);
  store.setLive(true);
  const first = deferred<PiecesReadResult>();
  let asked = 0;
  const s = session(() => { asked += 1; return asked === 1 ? first.promise : new Promise<PiecesReadResult>(() => {}); });
  const opening = createSessionToolSet(s.source, store, s.opts);
  store.invalidate('op_1', () => undefined);
  first.resolve({ audience: 'owner', operatorId: 'op_1', pieces: [] });
  const S = await opening;
  clock += 1_000;
  assert.equal(S.listIsStale(clock), true);
});

test('loading a tool group reads the pieces again first when the reading is over 30 seconds old, though the loader is listed', async () => {
  let clock = 1_000;
  const store = new ToolPiecesStore(() => clock);
  store.setLive(true);
  const s = session(async () => ({ audience: 'owner', operatorId: 'op_1', pieces: [] }));
  // A session that loads groups, as the hosted standard profile does: the loader is then a listed tool.
  const groups: ToolGroupPolicy = {
    core: { owner: new Set(), agent: new Set(), both: new Set() } as ToolGroupPolicy['core'],
    parseConnect: () => ({ ok: true, groups: [] }),
    connectOrder: ['calls'],
  };
  const S = await createSessionToolSet(s.source, store, { ...s.opts, groups });
  // Registered as the server registers it: a core tool of both audiences in the loader group, so the rules list it.
  S.controller.attach('stack_load_tools', { enabled: false }, {
    group: 'tool-groups', audience: 'both', pieces: [], deferred: false, loadGroup: LOADER_GROUP,
  } as never);
  assert.equal(S.controller.listedByRules('stack_load_tools'), true);
  const load ={ method: 'tools/call', params: { name: 'stack_load_tools', arguments: { groups: ['calls'] } } };
  clock += 10_000;
  assert.equal(S.callNeedsReread(load, clock), false, 'a fresh reading is used as it is');
  clock += 25_000;
  // A phone piece that became ready after this reading must be seen by the loader, or it adds the pieceless tools only.
  assert.equal(S.callNeedsReread(load, clock), true);
});

test('a read that is failing is not repeated by every list once a reading exists: it waits out the pause, which grows', async () => {
  let clock = 1_000;
  const store = new ToolPiecesStore(() => clock);
  let reads = 0;
  let failing = false;
  const s = session(async () => { reads += 1; return failing ? null : { audience: 'owner', operatorId: 'op_1', pieces: [] }; });
  const S = await createSessionToolSet(s.source, store, s.opts);
  clock += 10_000; // past the five second age without notices: due
  failing = true;
  assert.equal(S.listIsStale(clock), true);
  await S.refresh();
  assert.equal(reads, 2);
  assert.equal(S.listIsStale(clock), false, 'inside the pause nothing is due');
  assert.equal(S.callNeedsReread({ method: 'tools/call', params: { name: 'stack_send_letter' } }, clock), false);
  clock += 5_001;
  assert.equal(S.listIsStale(clock), true);
  await S.refresh();
  clock += 5_001;
  assert.equal(S.listIsStale(clock), false, 'the second pause is ten seconds');
  clock += 5_000;
  assert.equal(S.listIsStale(clock), true);
  assert.equal(reads, 3);
});

test('a notice while the API is failing does not read at once: it waits out the pause and stays due', async () => {
  let clock = 1_000;
  const store = new ToolPiecesStore(() => clock);
  store.setLive(true);
  let reads = 0;
  let failing = false;
  const s = session(async () => { reads += 1; return failing ? null : { audience: 'owner', operatorId: 'op_1', pieces: [] }; });
  const S = await createSessionToolSet(s.source, store, s.opts);
  failing = true;
  store.invalidate('op_1', () => undefined);
  await new Promise((r) => setImmediate(r));
  assert.equal(reads, 2);
  store.invalidate('op_1', () => undefined);
  await new Promise((r) => setImmediate(r));
  assert.equal(reads, 2, 'a second notice inside the pause reads nothing');
  assert.equal(S.listIsStale(clock), false);
  clock += 5_001;
  assert.equal(S.listIsStale(clock), true);
});
