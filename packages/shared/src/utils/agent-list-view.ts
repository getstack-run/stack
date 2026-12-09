// The agent list in the shape a model can afford to read (GET /v1/agents with `limit`, `after` or `view`, and the MCP tool
// stack_list_agents). An agent's full record is about 35 fields and runs near a thousand characters; to choose an agent a
// model needs who it is, whether it is usable, and how it is held. Without a query the route answers the full list as ever,
// which the SDK, the CLI and the Console read.

import { ListCursorError, pageSorted, truncateText } from './list-page.js';

/** What the summary view keeps of an agent: who it is, whether it is usable, and how it is held. */
export const AGENT_LIST_SUMMARY_FIELDS = ['id', 'name', 'status', 'accountability_mode', 'passport_blocked', 'description'] as const;

/** The summary's description is cut here, so one agent with a long description cannot dominate a page. */
export const AGENT_LIST_DESCRIPTION_CHARS = 120;

export const AGENT_LIST_DEFAULT_LIMIT = 50;
export const AGENT_LIST_MAX_LIMIT = 200;

export type AgentListView = 'summary' | 'full';

export interface AgentListQuery {
  limit?: number;
  /** The `next_cursor` of the page before. */
  after?: string;
  /** `summary` (default when a query is given) or `full`. */
  view?: AgentListView;
}

export interface AgentListPage {
  agents: Array<Record<string, unknown>>;
  /** Pass as `after` for the next page; null on the last. */
  next_cursor: string | null;
}

/** Whether a query asks for a page or a view, as opposed to the unchanged full list. */
export function asksForAgentPage(query: AgentListQuery): boolean {
  return query.limit !== undefined || query.after !== undefined || query.view !== undefined;
}

/** A cursor that is not one this function made. */
export class AgentCursorError extends ListCursorError {
  constructor() {
    super();
    this.name = 'AgentCursorError';
  }
}

/**
 * One page of an agent list: sorted by name then id (a stable order whatever the store returns), from after the cursor,
 * as the summary or the full records. The summary is a projection of each record; an entry that carries only an id and a
 * name (what an agent is shown of its teammates) stays as it is.
 */
export function pageAgentList(agents: ReadonlyArray<{ id: string; name: string } & Record<string, unknown>>, query: AgentListQuery): AgentListPage {
  let page;
  try {
    page = pageSorted(agents, { limit: query.limit, after: query.after, defaultLimit: AGENT_LIST_DEFAULT_LIMIT, maxLimit: AGENT_LIST_MAX_LIMIT, key: (agent) => agent.name, id: (agent) => agent.id });
  } catch (error) {
    if (error instanceof ListCursorError) throw new AgentCursorError();
    throw error;
  }
  return {
    agents: projectAgentList(page.items, query.view),
    next_cursor: page.next_cursor,
  };
}

/** A page's agents as the view asks: the full records, or (the default) the summary of each. */
export function projectAgentList(agents: ReadonlyArray<Record<string, unknown>>, view: AgentListView | undefined): Array<Record<string, unknown>> {
  return view === 'full' ? [...agents] : agents.map(summaryOf);
}

function summaryOf(agent: Record<string, unknown>): Record<string, unknown> {
  const summary: Record<string, unknown> = {};
  for (const field of AGENT_LIST_SUMMARY_FIELDS) {
    if (!(field in agent)) continue;
    const value = agent[field];
    summary[field] = field === 'description' && typeof value === 'string' ? truncateText(value, AGENT_LIST_DESCRIPTION_CHARS) : value;
  }
  return summary;
}
