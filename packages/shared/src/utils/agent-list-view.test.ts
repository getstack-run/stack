import { describe, expect, it } from 'vitest';
import {
  AGENT_LIST_DEFAULT_LIMIT,
  AGENT_LIST_DESCRIPTION_CHARS,
  AGENT_LIST_MAX_LIMIT,
  AgentCursorError,
  asksForAgentPage,
  pageAgentList,
} from './agent-list-view.js';

const agent = (index: number) => ({
  id: `agt_${String(index).padStart(3, '0')}`,
  name: `agent-${String(index).padStart(3, '0')}`,
  status: 'active',
  accountability_mode: 'logged',
  passport_blocked: false,
  description: `agent number ${index}`,
  operator_id: 'op_x',
  pubkey: { x: 'k' },
  twin_policy: 'per_mission',
});
const many = (count: number) => Array.from({ length: count }, (_, index) => agent(index));

describe('the agent list view', () => {
  it('asks for a page only when a query says so', () => {
    expect(asksForAgentPage({})).toBe(false);
    expect(asksForAgentPage({ limit: 5 })).toBe(true);
    expect(asksForAgentPage({ after: 'x' })).toBe(true);
    expect(asksForAgentPage({ view: 'full' })).toBe(true);
  });

  it('keeps what picks an agent and drops the rest of its record', () => {
    const { agents } = pageAgentList([agent(1)], {});
    expect(agents).toEqual([{ id: 'agt_001', name: 'agent-001', status: 'active', accountability_mode: 'logged', passport_blocked: false, description: 'agent number 1' }]);
  });

  it('gives the full records on request', () => {
    expect(pageAgentList([agent(1)], { view: 'full' }).agents).toEqual([agent(1)]);
  });

  it('cuts a long description and leaves a short one', () => {
    const long = { ...agent(1), description: 'x'.repeat(500) };
    const [summary] = pageAgentList([long], {}).agents;
    expect((summary!['description'] as string).length).toBe(AGENT_LIST_DESCRIPTION_CHARS);
    expect(summary!['description']).toMatch(/…$/);
  });

  it('leaves an entry that is only an id and a name as it is', () => {
    expect(pageAgentList([{ id: 'agt_mate', name: 'mate' }], {}).agents).toEqual([{ id: 'agt_mate', name: 'mate' }]);
  });

  it('pages in name order with a cursor, and every agent is on exactly one page', () => {
    const everyone = many(120).reverse();
    const seen: string[] = [];
    let cursor: string | undefined;
    let pages = 0;
    do {
      const page = pageAgentList(everyone, { limit: 50, ...(cursor ? { after: cursor } : {}) });
      seen.push(...page.agents.map((entry) => entry['id'] as string));
      cursor = page.next_cursor ?? undefined;
      pages += 1;
    } while (cursor);
    expect(pages).toBe(3);
    expect(seen).toEqual(many(120).map((entry) => entry.id));
  });

  it('defaults and bounds the limit', () => {
    expect(pageAgentList(many(300), {}).agents.length).toBe(AGENT_LIST_DEFAULT_LIMIT);
    expect(pageAgentList(many(300), { limit: 5000 }).agents.length).toBe(AGENT_LIST_MAX_LIMIT);
    expect(pageAgentList(many(10), { limit: 0 }).agents.length).toBe(1);
    expect(pageAgentList(many(10), { limit: 10 }).next_cursor).toBeNull();
  });

  it('answers nothing, not an error, for a cursor past the end, and refuses one it did not make', () => {
    const last = pageAgentList(many(3), { limit: 2 });
    const end = pageAgentList(many(3), { limit: 2, after: last.next_cursor! });
    expect(end.agents.map((entry) => entry['id'])).toEqual(['agt_002']);
    expect(pageAgentList(many(3), { after: Buffer.from(JSON.stringify(['zzz', 'zzz'])).toString('base64url') }).agents).toEqual([]);
    expect(() => pageAgentList(many(3), { after: 'not a cursor' })).toThrow(AgentCursorError);
    expect(() => pageAgentList(many(3), { after: Buffer.from('{"a":1}').toString('base64url') })).toThrow(AgentCursorError);
  });
});
