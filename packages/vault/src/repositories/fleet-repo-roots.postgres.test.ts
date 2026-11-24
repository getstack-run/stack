import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { inArray } from 'drizzle-orm';
import { agents, createDb, fleetPolicies, operators, type Database } from '@stack/shared';
import { FleetRepository } from './fleet-repo.js';

const databaseUrl = process.env['DATABASE_URL'];
const withDb = databaseUrl ? describe : describe.skip;

withDb('which agents of a list are the root of a fleet policy', () => {
  const suffix = Math.random().toString(36).slice(2);
  const op = `op_roots_${suffix}`;
  const root = `agt_root_${suffix}`;
  const plain = `agt_plain_${suffix}`;
  let db: Database;
  let repo: FleetRepository;

  beforeAll(async () => {
    db = createDb(databaseUrl!);
    repo = new FleetRepository(db);
    await db.insert(operators).values({ id: op, email: `${op}@test.invalid`, api_key_hash: op });
    await db.insert(agents).values([{ id: root, operator_id: op, name: 'Root' }, { id: plain, operator_id: op, name: 'Plain' }]);
    await db.insert(fleetPolicies).values({ id: `fp_${suffix}`, operator_id: op, root_agent_id: root, revision: 1 });
  });

  afterAll(async () => {
    await db.delete(fleetPolicies).where(inArray(fleetPolicies.root_agent_id, [root]));
    await db.delete(agents).where(inArray(agents.id, [root, plain]));
    await db.delete(operators).where(inArray(operators.id, [op]));
    await (db as unknown as { $client: { end(o: { timeout: number }): Promise<void> } }).$client.end({ timeout: 5 });
  });

  it('answers with the roots among the ids in one read, and agrees with the read for one agent', async () => {
    expect([...(await repo.rootAgentIds([root, plain, 'agt_missing']))]).toEqual([root]);
    expect((await repo.rootForAgent(root))?.root_agent_id).toBe(root);
    expect(await repo.rootForAgent(plain)).toBeUndefined();
    expect((await repo.rootAgentIds([])).size).toBe(0);
  });
});
