// The agent list's page, read in SQL: the order (name, then id, byte by byte), the cursor edges, the filter that hides
// retired agents from an agent reading its teammates, and agents a deployment hides, all as the in-memory pager answered.

import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { eq } from 'drizzle-orm';
import { NotFoundError, agents, createDb, operators, pageSorted, type Database } from '@stack/shared';
import { AgentRepository } from './agent-repo.js';
import { AgentService } from '../services/agent-service.js';
import { resolveVaultFixtureDatabaseUrl } from '../test/dedicated-test-database.js';

const fixtureUrl = resolveVaultFixtureDatabaseUrl();

describe.runIf(Boolean(fixtureUrl))('a page of the agent list in PostgreSQL', () => {
  const suffix = Math.random().toString(36).slice(2);
  const operatorId = `op_agent_page_${suffix}`;
  const otherOperatorId = `op_agent_page_other_${suffix}`;
  let db: Database;
  let repo: AgentRepository;

  // Names that a locale collation would order differently from bytes (`_` against `-` and digits), a retired agent that
  // shares a live agent's name (ordered by id), and ids that tie-break.
  const rows = [
    { id: `agt_b_${suffix}`, name: 'alpha', status: 'active' },
    { id: `agt_a_${suffix}`, name: 'alpha', status: 'revoked' },
    { id: `agt_c_${suffix}`, name: 'alpha-2', status: 'active' },
    { id: `agt_d_${suffix}`, name: 'alpha_2', status: 'suspended' },
    { id: `agt_e_${suffix}`, name: 'alpha0', status: 'active' },
    { id: `agt_f_${suffix}`, name: 'beta', status: 'revoked' },
    { id: `agt_g_${suffix}`, name: 'gamma', status: 'active' },
    { id: `agt_h_${suffix}`, name: 'zeta', status: 'blocked' },
  ];

  beforeAll(async () => {
    db = createDb(fixtureUrl!);
    repo = new AgentRepository(db);
    for (const id of [operatorId, otherOperatorId]) {
      await db.insert(operators).values({ id, email: `${id}@example.test`, api_key_hash: `hash_${id}` });
    }
    await db.insert(agents).values(rows.map((row) => ({ ...row, operator_id: operatorId })));
    await db.insert(agents).values({ id: `agt_x_${suffix}`, name: 'alpha', status: 'active', operator_id: otherOperatorId });
  });

  afterAll(async () => {
    for (const id of [operatorId, otherOperatorId]) {
      await db.delete(agents).where(eq(agents.operator_id, id));
      await db.delete(operators).where(eq(operators.id, id));
    }
    await (db as unknown as { $client: { end: (o: { timeout: number }) => Promise<void> } }).$client.end({ timeout: 5 });
  });

  /** What the in-memory pager answered over the whole list, page by page. */
  function expectedPages(list: Array<{ id: string; name: string }>, limit: number): string[][] {
    const pages: string[][] = [];
    let after: string | undefined;
    for (;;) {
      const page = pageSorted(list, { limit, after, defaultLimit: 50, maxLimit: 200, key: (a) => a.name, id: (a) => a.id });
      pages.push(page.items.map((a) => a.id));
      if (!page.next_cursor) return pages;
      after = page.next_cursor;
    }
  }

  async function sqlPages(service: AgentService, limit: number, viewerAgentId?: string): Promise<string[][]> {
    const pages: string[][] = [];
    let after: { name: string; id: string } | undefined;
    for (let n = 0; n < 20; n += 1) {
      const page = await service.listPage(operatorId, { limit, after, viewerAgentId });
      pages.push(page.agents.map((a) => a.id));
      const last = page.agents[page.agents.length - 1];
      if (!page.has_more || !last) return pages;
      after = { name: last.name, id: last.id };
    }
    throw new Error('the pages did not end');
  }

  it('orders by name then id byte by byte, as the in-memory pager did, at every page size, for this operator only', async () => {
    const service = new AgentService(repo);
    const all = await service.list(operatorId);
    expect(all).toHaveLength(rows.length);
    for (const limit of [1, 2, 3, rows.length - 1, rows.length, rows.length + 1, 200]) {
      expect(await sqlPages(service, limit)).toEqual(expectedPages(all, limit));
    }
    expect((await sqlPages(service, 200)).flat()).toEqual([
      `agt_a_${suffix}`, `agt_b_${suffix}`, `agt_c_${suffix}`, `agt_e_${suffix}`, `agt_d_${suffix}`,
      `agt_f_${suffix}`, `agt_g_${suffix}`, `agt_h_${suffix}`,
    ]);
  });

  it('marks the last page exactly full as the last, and answers an empty page past the end', async () => {
    const service = new AgentService(repo);
    const full = await service.listPage(operatorId, { limit: rows.length });
    expect(full.agents).toHaveLength(rows.length);
    expect(full.has_more).toBe(false);
    expect(await service.listPage(operatorId, { limit: 5, after: { name: 'zeta', id: `agt_h_${suffix}` } }))
      .toEqual({ agents: [], has_more: false });
    // A position between two rows (a deleted agent's) goes on from the next.
    const between = await service.listPage(operatorId, { limit: 2, after: { name: 'alpha', id: `agt_a_${suffix}zz` } });
    expect(between.agents.map((a) => a.id)).toEqual([`agt_b_${suffix}`, `agt_c_${suffix}`]);
  });

  it('hides retired agents from an agent reading its teammates, but never the agent itself', async () => {
    const service = new AgentService(repo);
    const live = (await service.list(operatorId)).filter((a) => a.status !== 'revoked');
    expect(await sqlPages(service, 2, `agt_g_${suffix}`)).toEqual(expectedPages(live, 2));
    const retiredSelf = (await service.list(operatorId)).filter((a) => a.status !== 'revoked' || a.id === `agt_f_${suffix}`);
    expect(await sqlPages(service, 3, `agt_f_${suffix}`)).toEqual(expectedPages(retiredSelf, 3));
  });

  it('drops agents a deployment hides and reads on past them, so only the last page is short', async () => {
    const hidden = new Set([`agt_b_${suffix}`, `agt_c_${suffix}`, `agt_e_${suffix}`, `agt_d_${suffix}`]);
    const withHider = new AgentService(repo);
    withHider.setExternalAgentGuard(async () => undefined);
    withHider.setExternalAgentHider(async (_op, ids) => new Set(ids.filter((id) => hidden.has(id))));
    const visible = await withHider.list(operatorId);
    expect(visible.map((a) => a.id)).not.toContain(`agt_b_${suffix}`);
    for (const limit of [1, 2, 3]) expect(await sqlPages(withHider, limit)).toEqual(expectedPages(visible, limit));

    const withGuard = new AgentService(repo);
    withGuard.setExternalAgentGuard(async (_op, id) => {
      if (hidden.has(id)) throw new NotFoundError('Agent', id);
    });
    expect(await sqlPages(withGuard, 2)).toEqual(expectedPages(visible, 2));
  });
});
