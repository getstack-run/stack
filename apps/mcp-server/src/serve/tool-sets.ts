import { LOAD_TOOLS_TOOL, ToolSetController, type ToolGroupPolicy } from '@stack/mcp-server';
import type { ToolSetSource } from '../extension.js';
import type { SessionToolSet } from './types.js';
import type { PiecesMember, ToolPiecesStore } from './tool-pieces-store.js';

/** The signed forwarded-client value for a read made now, as the field a read takes, or nothing. */
const forwardedClientOf = (signed: (() => string | undefined) | undefined): { forwardedClient?: string } => {
  const value = signed?.();
  return value ? { forwardedClient: value } : {};
};

/**
 * What decides which tools one session lists (the MCP tool list design): an agent's session lists the
 * agent's tools of the pieces its account has on, an owner's or a member's the administration tools and the
 * agent-level tools of any piece one of its accounts has on. The pieces are read from the API with a session's own
 * bearer, so what the API says about the caller is all there is to it.
 *
 * The pieces are read once for all the sessions of one principal on this process (`ToolPiecesStore`): when the first
 * opens, then when the API says the account changed or the reading is old (`tool-pieces-store.ts`). A session reads
 * only when there is no reading to share; every other session of the principal gets the answer the first one read, and a
 * later change reaches all of them from the one read.
 *
 * A read that fails leaves the list as it was (a new session lists the core only): fewer tools is the safe way
 * to be wrong. The next read waits out a pause that grows with each failure in a row, so a failing API is not asked again
 * by every call; the next `tools/list` after it, the interval and the API's notice read again.
 */
export async function createSessionToolSet(
  source: ToolSetSource,
  store: ToolPiecesStore,
  session: { principal: string; apiUrl: string; bearer: string | (() => string); fetchImpl: typeof fetch; timeoutMs: number; audience: 'agent' | 'owner'; agentToolsToOwner?: boolean; everyPiece?: boolean; groups?: ToolGroupPolicy; initialGroups?: readonly string[]; onGroupsLoaded?: (groups: readonly string[]) => void; connectUrl?: string; logger?: Pick<Console, 'error'>; forwardedClient?: () => string | undefined },
): Promise<SessionToolSet> {
  const read = () => source.read({ apiUrl: session.apiUrl, bearer: typeof session.bearer === 'function' ? session.bearer() : session.bearer, fetchImpl: session.fetchImpl, timeoutMs: session.timeoutMs, ...(session.logger ? { logger: session.logger } : {}), ...forwardedClientOf(session.forwardedClient) });
  let rejected = false;
  let controller: ToolSetController | undefined;
  let operatorId: string | undefined;
  const member: PiecesMember = {
    read,
    apply: (reading) => {
      operatorId = reading.operatorId;
      controller?.update(reading.pieces);
    },
    markRejected: () => {
      rejected = true;
    },
    isRejected: () => rejected,
  };
  // Join before anything is awaited: the account is then held by this session while its first read is under way, so a
  // session of the principal that ends meanwhile cannot take the account away from it.
  const account = store.join(session.principal, member);
  // The first session of a principal reads; the others take what was read.
  if (!account.reading && account.due(store.now())) await account.read(member);
  const first = account.reading;
  operatorId = first?.operatorId;
  const ownController = new ToolSetController(session.audience, first?.pieces ?? [], {
    ...(session.agentToolsToOwner ? { agentToolsToOwner: true } : {}),
    ...(session.everyPiece ? { everyPiece: true } : {}),
    ...(session.groups ? { groups: session.groups } : {}),
    ...(session.initialGroups ? { initialGroups: session.initialGroups } : {}),
    ...(session.onGroupsLoaded ? { onGroupsLoaded: session.onGroupsLoaded } : {}),
    ...(session.connectUrl ? { connectUrl: session.connectUrl } : {}),
  });
  controller = ownController;
  let detached = false;
  return {
    controller: ownController,
    get operatorId() {
      return operatorId;
    },
    get readAt() {
      return account.readAt;
    },
    get rejected() {
      return rejected;
    },
    async refresh() {
      try {
        await account.read(member);
      } catch {
        // The list stays as it was.
      }
    },
    listIsStale: (now) => account.due(now),
    callNeedsReread(body, now) {
      const called = calledToolNames(body);
      if (called.length === 0) return false;
      if (account.readAt === 0) return account.due(now);
      // A tool the rules list but whose group is off is refused with the group to switch on: reading the pieces again
      // cannot change that, so only a tool the rules do not list asks for a new reading. The loader is the exception:
      // what it adds depends on the pieces, so a group loaded right after a piece came on reads them first.
      return called.some((name) => name === LOAD_TOOLS_TOOL || !ownController.listedByRules(name)) && account.dueForUnlistedCall(now);
    },
    detach() {
      if (detached) return;
      detached = true;
      store.leave(session.principal, member);
    },
  };
}

/** Whether a request body asks for the tool list: a single call or a batch containing one. */
export function asksForToolList(body: unknown): boolean {
  const isList = (message: unknown) =>
    typeof message === 'object' && message !== null && (message as { method?: unknown }).method === 'tools/list';
  return Array.isArray(body) ? body.some(isList) : isList(body);
}

/** The names of the tools a request body calls: a single `tools/call` or the ones in a batch. */
function calledToolNames(body: unknown): string[] {
  const names: string[] = [];
  for (const message of Array.isArray(body) ? body : [body]) {
    if (typeof message !== 'object' || message === null || (message as { method?: unknown }).method !== 'tools/call') continue;
    const name = (message as { params?: { name?: unknown } }).params?.name;
    names.push(typeof name === 'string' ? name : '');
  }
  return names;
}
