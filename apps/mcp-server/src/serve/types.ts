import type { Server } from 'node:http';
import type { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import type { McpProfile, ToolSetController, createStackMcpServer } from '@stack/mcp-server';

export interface EndpointConfig {
  profile: McpProfile;
  /** RFC 9728 metadata URL named in this endpoint's 401 challenge. */
  metadataUrl: string;
  /** Scopes named in this endpoint's 401 challenge (the client's default request). */
  scopes: readonly string[];
  /** Whether a credential with this signed OAuth resource may use the endpoint. */
  acceptsResource: (resource: string | undefined) => boolean;
}

export interface SessionState {
  /** In-chat confirmations (MCP elicitation) waiting on the person. */
  pendingElicitations: number;
  /** When the last of them was answered (ms, the server's clock), 0 when none was: a call approved then has a full deadline from here. */
  lastElicitationEndedAt: number;
  /** Notification streams (GET) open on the session right now: where a wake-up can be sent. */
  notificationStreams: number;
  /** The end client's address from the latest request on the session as the deployment's `clientAddress` reads it, when there was one. */
  clientAddress?: string | undefined;
}

export interface SessionEntry {
  transport: StreamableHTTPServerTransport;
  /** The session's tool server, which a wake-up notification is sent through. */
  server: ReturnType<typeof createStackMcpServer>;
  /** The SHA-256 of the session's bearer: the one that opened it, or the renewed Passport it last moved to. */
  apiKeyHash: Buffer;
  bearerFingerprint: string;
  /**
   * What a renewed Passport must match for the session to carry on under it: the Missions of the agent's Passport that
   * opened the session. Absent when the session was not opened by an agent's Passport, or by one with a platform intent:
   * then any other bearer is answered 404, and the client opens a new session.
   */
  renewalKey?: string;
  /** Moves the session to a renewed Passport: every API call of its tool server and its tool-set reads send it from now on. */
  setBearer(bearer: string): void;
  /**
   * The fingerprints of the bearers the session moved away from, with when: an old Passport is still valid until it
   * expires, and it never takes the session back. Kept longer than a Passport can live, then dropped.
   */
  retiredBearers?: Map<string, number>;
  principalFingerprint: string;
  isPlatformStaff: boolean;
  /** The endpoint that created the session. A session never crosses paths. */
  profile: McpProfile;
  lastSeenAt: number;
  /** POST responses stream as SSE, so the server can ask the client mid-call. */
  sse: boolean;
  state: SessionState;
  /** What decides which tools the session lists; absent when the deployment lists every tool. */
  toolSet?: SessionToolSet;
}

export interface SessionToolSet {
  controller: ToolSetController;
  /** The operator the list was made for, once the pieces have been read (a Redis message names an operator). */
  readonly operatorId: string | undefined;
  /** When the pieces of the session's principal were last read on this process, in the server's clock; zero when never. */
  readonly readAt: number;
  /** True once the API refused the session's bearer when it read the pieces: the session cannot read again and is ended. */
  readonly rejected: boolean;
  /**
   * Reads which pieces are on again and updates the list of every session of the principal (one notice each when it
   * changed). Never throws, and one read at a time for the principal.
   */
  refresh(): Promise<void>;
  /** Whether a `tools/list` at this time reads the pieces again first. */
  listIsStale(now: number): boolean;
  /** Whether a request body that calls tools reads the pieces again before the call is dispatched. */
  callNeedsReread(body: unknown, now: number): boolean;
  /** The session has ended: it no longer receives the principal's readings. */
  detach(): void;
}

export interface ValidAuthContext {
  status: 'valid';
  principalFingerprint: string;
  isPlatformStaff: boolean;
  /** Exact resource signed into an OAuth MCP token; undefined otherwise. */
  oauthResource?: string;
  /** The OAuth client id signed into an OAuth MCP token; undefined otherwise. */
  oauthClientId?: string;
  /** For an agent that sent a STACK Passport: its Missions (sorted, each once) and whether it carries a platform intent. */
  passport?: { missionIds: readonly string[]; platformIntent: boolean };
}

interface InvalidAuthContext {
  status: 'invalid';
}

/** STACK could not prove the credential valid or invalid; the caller retries after the wait. */
interface UnavailableAuthContext {
  status: 'unavailable';
  /** Whole seconds, 1 through 300, from the API's Retry-After or a default. */
  retryAfterSeconds: number;
}

/**
 * The API's request allowance for this client is used up (a 429): the credential was not looked at, and nothing is wrong
 * with STACK. The caller is told to slow down for the wait the API named, which is not an outage and not a refused credential.
 */
interface RateLimitedAuthContext {
  status: 'rate_limited';
  /** Whole seconds, 1 through 300, from the API's Retry-After or a default. */
  retryAfterSeconds: number;
}

/**
 * The credential is good but its account has no platform subscription: the API answered 402
 * `PLATFORM_SUBSCRIPTION_REQUIRED`, and the session is refused with that same answer.
 */
interface SubscriptionRequiredAuthContext {
  status: 'subscription_required';
  /** The API's own error body, passed on as it is (the message and `details.subscribe` say how to start one). */
  body: unknown;
}

export type AuthContext =
  | ValidAuthContext
  | InvalidAuthContext
  | UnavailableAuthContext
  | RateLimitedAuthContext
  | SubscriptionRequiredAuthContext;

export interface StackMcpHttpServerOptions {
  apiUrl?: string;
  mcpResource?: string;
  /** Resource URL of the connector-directory endpoint. Default: <mcp origin>/directory. */
  directoryResource?: string;
  /** OpenAI apps domain-verification token served at /.well-known/openai-apps-challenge. */
  openaiAppsChallengeToken?: string;
  oauthEnabled?: boolean;
  fetchImpl?: typeof fetch;
  now?: () => number;
  sessionIdleTtlMs?: number;
  /** How long the tool groups a principal switched on are remembered; see `DEFAULT_LOADED_GROUPS_TTL_MS`. */
  toolGroupsMemoryTtlMs?: number;
  sessionSweepIntervalMs?: number;
  authValidationTimeoutMs?: number;
  maxSessionsPerBearer?: number;
  maxSessionsPerProcess?: number;
  maxRequestBodyBytes?: number;
  /** What a request may carry before its bearer is known to be a session's own. Default 1 MiB, never above `maxRequestBodyBytes`. */
  maxNewSessionBodyBytes?: number;
  /** How long a body larger than `maxNewSessionBodyBytes` may take to arrive. */
  bodyReceiveTimeoutMs?: number;
  /** How often a buffered response that is still being made gets a space to keep its connection open. */
  jsonKeepaliveMs?: number;
  /** How many raw bytes of the bodies larger than `maxNewSessionBodyBytes` one process holds at once, counted as they arrive. Default 150 MiB. */
  maxLargeBodyBytesInFlight?: number;
  /** How long a tool call may run, from the tool's name. Default: the tool's own deadline (`toolDeadlineMs` of `@stack/mcp-server`). */
  toolDeadlineMs?: (tool: string) => number;
  /** How long after a tool's deadline the transport ends the request itself. Default 15 seconds. */
  toolBackstopMs?: number;
  maxResponseBytes?: number;
  requestTimeoutMs?: number;
  maxInFlightRequests?: number;
  maxInFlightPerBearer?: number;
  maxInFlightPerSession?: number;
  /**
   * Shared with the API; enables in-chat approval. Default
   * MCP_ELICITATION_ATTESTATION_KEY. Unset or shorter than 32 characters:
   * approvals fall back to the approval link and nothing is ever unsigned.
   */
  elicitationAttestationKey?: string;
  /** How long a tool call may wait for the person's answer. */
  elicitationTimeoutMs?: number;
  /** This process's machine id, for session affinity. Default: the machine id its host platform sets. */
  machineId?: string;
  /** Mark every answer `X-Robots-Tag: noindex, nofollow`. Default: on for a staging deployment (`STACK_STAGING=true`). */
  noindex?: boolean;
  sseKeepaliveMs?: number;
  /**
   * List a session of the standard profile by tool group (a small core, then the groups the session switches on), when the
   * deployment names groups (`McpServeExtension.toolGroups`). Default on; `MCP_TOOL_GROUPS=off` (or `false`, `0`) turns it off, and
   * every tool the rules list is listed at once, as before. The directory profile never lists by group.
   */
  toolGroups?: boolean;
  /**
   * Where wake-ups for an agent's open sessions arrive (the API publishes them): a Redis URL.
   * Default REDIS_URL. Unset or empty: the server runs without them, and the API's other channels carry the wake.
   */
  redisUrl?: string;
  logger?: Pick<Console, 'error'> & Partial<Pick<Console, 'warn' | 'info'>>;
}

export interface StackMcpHttpServer {
  httpServer: Server;
  listen(port: number, host: string): Promise<void>;
  /** Stops the server. With `drainMs` it first lets the requests in progress finish, for at most that long; without it they are cut. */
  close(options?: { drainMs?: number }): Promise<void>;
  pruneIdleSessions(): Promise<void>;
  sessionCount(): number;
}
