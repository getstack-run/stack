import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { LoadedGroupsMemory, type GroupsBackend } from './loaded-groups-memory.js';

function fakeBackend() {
  const store = new Map<string, { value: string; seconds: number }>();
  const backend: GroupsBackend = {
    async get(key) { return store.get(key)?.value ?? null; },
    async set(key, value, _mode, seconds) { store.set(key, { value, seconds }); },
  };
  return { backend, store };
}

describe('the groups a principal has loaded', () => {
  it('are recalled for the idle time and then forgotten', async () => {
    let clock = 1_000;
    const memory = new LoadedGroupsMemory(() => clock, 10_000);
    await memory.remember('agent:a', ['messaging']);
    await memory.remember('agent:a', ['calls']);
    assert.deepEqual((await memory.recall('agent:a')).sort(), ['calls', 'messaging']);
    assert.deepEqual(await memory.recall('agent:b'), []);
    clock += 10_001;
    assert.deepEqual(await memory.recall('agent:a'), []);
  });

  it('are shared through a backend keyed by a hash of the principal, with the idle time as expiry', async () => {
    const { backend, store } = fakeBackend();
    const one = new LoadedGroupsMemory(() => 0, 7_200_000);
    one.useBackend(backend);
    await one.remember('operator:op_1', ['messaging']);
    const [[key, held]] = [...store];
    assert.doesNotMatch(key!, /op_1/);
    assert.equal(held!.seconds, 7200);
    const other = new LoadedGroupsMemory(() => 0, 7_200_000);
    other.useBackend(backend);
    assert.deepEqual(await other.recall('operator:op_1'), ['messaging']);
    assert.deepEqual(await other.recall('operator:op_2'), []);
  });

  it('fall back to this process when the backend fails', async () => {
    const memory = new LoadedGroupsMemory(() => 0, 10_000);
    memory.useBackend({ get: async () => { throw new Error('down'); }, set: async () => { throw new Error('down'); } });
    await memory.remember('agent:a', ['messaging']);
    assert.deepEqual(await memory.recall('agent:a'), ['messaging']);
  });
});
