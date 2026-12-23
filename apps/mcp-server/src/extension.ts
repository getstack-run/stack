import type { IncomingMessage } from 'node:http';
import type { AgentPassportSource, ConfirmerFactory, DirectoryClientKind, McpToolModule, ResultHandoff, ToolGroupPolicy } from '@stack/mcp-server';
import type { AuthContextCache } from './serve/auth-cache.js';
import type { LoadedGroupsMemory } from './serve/loaded-groups-memory.js';
import type { ToolPiecesStore } from './serve/tool-pieces-store.js';
import type { SessionEntry } from './serve/types.js';

/** What a deployment says about the tools a session lists. */
export interface ToolSetSource {
  /**
   * Which pieces are on for the session behind a bearer, and whose it is. Null when it cannot be read: the
   * session then lists the core only, and reads again on its next `tools/list`. 'rejected' when the API refused the
   * bearer itself (a 401): the session can never read again, and its holder ends it.
   */
  read(request: { apiUrl: string; bearer: string; fetchImpl: typeof fetch; timeoutMs: number; logger?: Pick<Console, 'error'>; forwardedClient?: string }): Promise<{
    audience: 'agent' | 'owner';
    operatorId: string;
    pieces: readonly string[];
  } | 'rejected' | null>;
}

/** What a deployment's own start-up work is given: the open sessions, where logs go, and Redis. */
interface McpServeContext {
  /** The sessions open right now, read when something is to be sent to one. */
  sessions: () => Iterable<SessionEntry>;
  logger: Pick<Console, 'error'>;
  /** Where the API publishes what a deployment pushes to open sessions. Unset: nothing arrives. */
  redisUrl: string | undefined;
  /**
   * What the API said about a bearer a moment ago. A deployment that hears the API's revocations turns it on
   * (`setLive(true)`), empties it on each one (`clear()`) and turns it off when its connection to them is lost
   * (`setLive(false)`); one that does not never turns it on, and every request then asks the API. Only Passport revocations
   * are announced: for any other bearer its few seconds of life are the only bound.
   */
  authCache: AuthContextCache;
  /**
   * The pieces of the accounts the open sessions belong to, read once for all of an account's sessions. A deployment that
   * hears the API's change notices says so (`setLive`) and names each changed operator (`invalidate`).
   */
  toolPieces: ToolPiecesStore;
  /**
   * The tool groups each principal has switched on, kept for the idle life of a session. It starts in this process alone; a
   * deployment with several machines gives it a shared store (`useBackend`) so a reconnect on another machine finds them too.
   */
  groupsMemory: LoadedGroupsMemory;
}

/**
 * What a deployment adds to the engine's MCP server. The engine serves the
 * engine's tools and opens an approval's page in the person's browser; a
 * deployment that sells more passes its tool groups, its own in-chat
 * confirmation, and any background work that reaches open sessions.
 */
export interface McpServeExtension {
  /** The tool groups served, in addition to none: the engine's own are never implied. */
  modules: readonly McpToolModule[];
  /** Builds, per MCP session, what decides a pending governance approval in the chat. Absent: the engine's, which opens the approval page. */
  confirmer?: ConfirmerFactory;
  /** Saves a tool result too large for one call and says where it went. Absent: such a result is refused in words, and the session carries on. */
  resultHandoff?: ResultHandoff;
  /** Lists a session only the tools that apply to who is connected and which pieces are on. Absent: every tool, as the engine lists them. */
  toolSets?: ToolSetSource;
  /**
   * The core and the groups a session of the standard profile lists by, when it loads its tools on demand (the server's
   * `toolGroups` setting, on by default). Needs `toolSets`: a session lists by group only where it lists by who is connected.
   * Absent: every tool the rules list is listed, as before.
   */
  toolGroups?: ToolGroupPolicy;
  /** Declare the `logging` capability on an agent's own session, so something can be pushed to it. */
  wakeNotifications?: boolean;
  /** What the server tells a client at initialize, on the standard profile. Absent: nothing. */
  instructions?: string;
  /** What it tells one on the directory profile, by the kind of client. Absent, or undefined for a kind: nothing. */
  directoryInstructions?: (client: DirectoryClientKind) => string | undefined;
  /** What a directory session that lists no tool that moves money answers when one is called. Absent: an unknown tool. */
  paymentRefusal?: string;
  /**
   * Obtains the Passport of an account's agent for a directory session that is never asked for one. Absent: such a session
   * does not list the tools that need one.
   */
  agentPassports?: AgentPassportSource;
  /**
   * Derives, from the attestation key the server shares with the API, the key that signs the `x-stack-forwarded-client` header
   * on a session's API calls; null for no header. Absent: no call carries one.
   */
  forwardedClientKey?: (attestationKey: string) => string | null;
  /**
   * The address of the end client a request came from, as the deployment's own infrastructure states it, or null when the
   * request has none or it is not an IP address. The engine has no default reader: without this, no request has an address
   * and no call carries the forwarded-client header.
   */
  clientAddress?: (request: IncomingMessage) => string | null;
  /** Start work that needs the open sessions; resolves to the function that stops it. */
  onStart?(context: McpServeContext): Promise<() => Promise<void>>;
}
