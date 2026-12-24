import { randomUUID } from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { createStackMcpServer, directoryClientKindOf, directoryListsEveryPiece, ENGINE_TOOL_MODULES } from '@stack/mcp-server';
import { signForwardedClient } from '@stack/shared';
import type { McpServeExtension } from '../extension.js';
import { apiKeyMatches, hashApiKey } from './bearer-binding.js';
import {
  LargeBodyCapacityError,
  PayloadTooLargeError,
  RequestBodySyntaxError,
  RequestDeadlineError,
  advertisesElicitation,
  declaredBodyIsTooLarge,
  requestIdsOf,
  toolCallsOf,
  installResponseByteLimit,
  installStreamingResponseLimit,
  readBoundedJsonBody,
} from './body-limits.js';
import { MACHINE_SESSION_ID } from './config.js';
import { resolveAuthContext } from './auth-context.js';
import { handleHealth, handleOpenaiAppsChallenge } from './health.js';
import { isAllowedOrigin, setCorsHeaders } from './origin.js';
import { handleProtectedResourceMetadata } from './resource-metadata.js';
import {
  sendBodyCapacityUnavailable,
  sendCapacityUnavailable,
  sendInvalidGroups,
  answerUnlessAccepted,
  sendInvalidToken,
  sendPayloadTooLarge,
  sendRequestDeadlineError,
  sendRequestTimeout,
  sendSessionNotFound,
  sendTooManyRequests,
} from './responses.js';
import type { SessionRegistry } from './sessions.js';
import { releaseAnsweredJsonStreams } from './transport-cleanup.js';
import { NO_REQUEST_LOG, createDirectoryRequestLogger } from './request-log.js';
import { asksForToolList, createSessionToolSet } from './tool-sets.js';
import type { AuthContextCache } from './auth-cache.js';
import type { ServerSettings } from './settings.js';
import type { LoadedGroupsMemory } from './loaded-groups-memory.js';
import type { ToolPiecesStore } from './tool-pieces-store.js';
import type { SessionState, SessionToolSet, ValidAuthContext } from './types.js';

/**
 * What a renewed Passport must match for a session to carry on under it, or undefined when the bearer may never move a
 * session: only an agent's own STACK Passport with no platform intent and no OAuth resource can, and only to another
 * Passport of the same agent issued for exactly the same Missions. Whoever holds such a Passport could open a session with
 * the same rights anyway, so carrying the old one on grants nothing new.
 */
/** How long a session refuses a bearer it moved away from: longer than a Passport can live (one hour), so it has expired by then. */
export const RETIRED_BEARER_TTL_MS = 2 * 60 * 60 * 1000;

export function renewalKeyOf(context: ValidAuthContext): string | undefined {
  if (!context.principalFingerprint.startsWith('agent:')) return undefined;
  if (!context.passport || context.passport.platformIntent) return undefined;
  if (context.oauthResource !== undefined || context.isPlatformStaff) return undefined;
  return JSON.stringify(context.passport.missionIds);
}

/**
 * The request pipeline for every path: CORS and Origin, health, discovery,
 * then the two MCP endpoints (bearer validation, session lookup or creation,
 * admission limits, request deadline).
 */
export function createHttpRequestHandler(
  settings: ServerSettings,
  registry: SessionRegistry,
  extension: McpServeExtension | null,
  shared: { authCache: AuthContextCache; toolPieces: ToolPiecesStore; groupsMemory: LoadedGroupsMemory },
): (req: IncomingMessage, res: ServerResponse) => Promise<void> {
  const { authCache, toolPieces, groupsMemory } = shared;
  const {
    apiUrl, oauthEnabled, fetchImpl, now, sessionIdleTtlMs, authValidationTimeoutMs,
    maxRequestBodyBytes, maxNewSessionBodyBytes, bodyReceiveTimeoutMs, jsonKeepaliveMs, maxResponseBytes, requestTimeoutMs,
    openaiAppsChallengeToken, endpoints, elicitationAttestationKey, elicitationTimeoutMs, sseKeepaliveMs, machineId,
    toolDeadlineMs, toolBackstopMs, maxLargeBodyBytesInFlight,
  } = settings;
  const {
    transports, closeTransports, closeEntries, pruneIdleSessions, reserveInitialization, reserveRequest,
  } = registry;

  // The key that signs the forwarded-client header, derived once: null when the deployment sends none or the shared key is
  // unset or too short. It is never logged.
  const forwardedClientKey = extension?.forwardedClientKey?.(elicitationAttestationKey) ?? null;

  // The end client's address of a request as the deployment states it; with no hook, none.
  const clientAddressOf = (req: IncomingMessage): string | undefined => extension?.clientAddress?.(req) ?? undefined;

  // The signed header for an end client's address, or undefined with no key or no address.
  const forwardedClientFor = (address: string | undefined): string | undefined =>
    forwardedClientKey && address ? signForwardedClient(address, forwardedClientKey, now()) : undefined;

  // One structured line per request on the connector directory path, written when the response has ended.
  const beginDirectoryLog = createDirectoryRequestLogger({ logger: settings.logger, now });

  // The memory the bodies over the size of a message that opens a session take now, across requests, counted as they arrive.
  let largeBodyBytesInFlight = 0;

  async function handleHttpRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    // Scanner probes like `GET //.env.save.1` parse as protocol-relative
    // URLs (`//host` -> hostname ".env.save.1" -> TypeError). Return 400.
    let url: URL;
    try {
      url = new URL(req.url ?? '/', 'http://localhost');
    } catch {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'bad request' }));
      return;
    }

    setCorsHeaders(res);
    const directoryLog = Object.hasOwn(endpoints, url.pathname) && endpoints[url.pathname]!.profile === 'directory'
      ? beginDirectoryLog(req, res)
      : NO_REQUEST_LOG;

    // A request that has a body still arriving has this long to deliver it, whoever it is from and whatever it is answered
    // with; a body that was admitted as a large one is given longer (below). The server's own limit on receiving a request is off:
    // it is one number for every request, and a long one would hold an unauthenticated socket as long as an admitted upload.
    let bodyGuard: NodeJS.Timeout | undefined;
    const guardBody = (ms: number) => {
      clearTimeout(bodyGuard);
      if (req.complete) return;
      // A little after the handler's own deadline, so the answer to a slow body (a 504) is sent before the connection is closed.
      bodyGuard = setTimeout(() => {
        if (!req.complete) req.destroy();
      }, ms + 2_000);
      bodyGuard.unref();
    };
    guardBody(requestTimeoutMs);
    const bodyArrived = () => clearTimeout(bodyGuard);
    req.once('end', bodyArrived);
    req.once('close', bodyArrived);
    // An answer sent before the body was read (a refusal, a 404) ends the connection once it is sent, so a sender that keeps
    // sending cannot hold it: the half-close lets the answer arrive, and what is left of the connection is cut a second later.
    res.once('finish', () => {
      if (req.complete || req.destroyed) return;
      req.socket.end();
      setTimeout(() => req.destroy(), 1_000).unref();
    });

    if (!isAllowedOrigin(req.headers['origin'])) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Origin not allowed' }));
      req.resume();
      return;
    }

    if (req.method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }

    if (handleHealth(url, res)) return;

    if (handleOpenaiAppsChallenge(url, req, res, openaiAppsChallengeToken)) return;

    if (handleProtectedResourceMetadata(url, res, settings)) return;

    const endpoint = Object.hasOwn(endpoints, url.pathname) ? endpoints[url.pathname]! : undefined;
    if (!endpoint) {
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Not found' }));
      return;
    }

    if (req.method === 'POST' && declaredBodyIsTooLarge(req, maxRequestBodyBytes)) {
      sendPayloadTooLarge(res, 'request', maxRequestBodyBytes);
      req.resume();
      return;
    }

    const authHeader = req.headers['authorization'];
    const apiKey = authHeader?.startsWith('Bearer ') ? authHeader.slice(7) : '';
    if (!apiKey) {
      sendInvalidToken(res, oauthEnabled, endpoint);
      return;
    }

    const sessionId = req.headers['mcp-session-id'] as string | undefined;
    directoryLog.session(sessionId);
    // Session affinity: a session lives in the memory of the machine that
    // created it (an in-flight tool call waiting on the person's answer
    // cannot move). Send the request to that machine once; a request that
    // already was replayed is never replayed again.
    //
    // A release replaces every machine, so the owner is often gone. A replay
    // that names a machine with `instance=` the app no longer has is answered
    // by the proxy with an empty 400, before any fallback, and no client
    // recovers from that. `prefer_instance=` goes to the owner while it exists
    // and otherwise to another machine of the app, which sees `fly-replay-src`
    // and answers 404 like any ended session: the client opens a new one by
    // itself. A replay handed back with `fly-replay-failed` is answered the same.
    const owner = typeof sessionId === 'string' ? MACHINE_SESSION_ID.exec(sessionId)?.[1] : undefined;
    if (owner && machineId && owner !== machineId) {
      req.resume();
      if (req.headers['fly-replay-src'] !== undefined || req.headers['fly-replay-failed'] !== undefined) {
        sendSessionNotFound(res);
        return;
      }
      res.writeHead(409, { 'Content-Type': 'application/json', 'fly-replay': `prefer_instance=${owner}` });
      res.end(JSON.stringify({ error: 'Session is held by another instance' }));
      return;
    }
    // A session id from the other endpoint is unknown here, so a /mcp
    // session can never be driven through /directory or the reverse.
    const candidate = sessionId ? transports.get(sessionId) : undefined;
    const entry = candidate && candidate.profile === endpoint.profile ? candidate : undefined;
    const apiKeyHash = hashApiKey(apiKey);
    const bearerFingerprint = apiKeyHash.toString('hex');
    // A session's own bearer may send the largest input a tool advertises; anything else, before its bearer is
    // checked, the small body that opens a session.
    const ownSession = entry !== undefined && apiKeyMatches(apiKey, entry.apiKeyHash);
    const bodyLimit = ownSession ? maxRequestBodyBytes : maxNewSessionBodyBytes;
    if (req.method === 'POST' && declaredBodyIsTooLarge(req, bodyLimit)) {
      sendPayloadTooLarge(res, 'request', bodyLimit);
      req.resume();
      return;
    }
    const releaseRequest = reserveRequest(bearerFingerprint, sessionId);
    if (!releaseRequest) {
      const scope = registry.limitHitBy(bearerFingerprint, sessionId);
      sendTooManyRequests(res, { scope, limit: registry.limits[scope] });
      req.resume();
      return;
    }

    // A large body holds its raw bytes against the process's budget from the moment it is known to be large until the request
    // ends: the bytes it declared before a byte is read, or, when it declared none, every byte it has sent once it passes the
    // small size and each piece after.
    let largeBodyBytes = 0;
    let largeBodyAdmitted = false;
    const takeLargeBody = (bytes: number): boolean => {
      if (largeBodyBytesInFlight + bytes > maxLargeBodyBytesInFlight) return false;
      largeBodyBytesInFlight += bytes;
      largeBodyBytes += bytes;
      if (!largeBodyAdmitted) {
        largeBodyAdmitted = true;
        // Admitted: it has longer to arrive.
        armDeadline(bodyReceiveTimeoutMs);
        guardBody(bodyReceiveTimeoutMs);
      }
      return true;
    };
    const deadline = new AbortController();
    let teardownRequest: () => Promise<void> = async () => {};
    if (sessionId && entry) {
      teardownRequest = async () => {
        if (transports.get(sessionId) === entry) transports.delete(sessionId);
        await closeEntries([entry]);
      };
    }
    let teardownStarted = false;
    const teardownOnce = () => {
      if (teardownStarted) return;
      teardownStarted = true;
      deadline.abort();
      void teardownRequest();
    };
    let startedAt = now();
    let timeout: NodeJS.Timeout | undefined;
    // The window the request is in: reading it (a large body has longer), then, for a tool call, its tool's deadline.
    let windowMs = requestTimeoutMs;
    // The tool calls of the request once it is read: the ids that were sent, to answer each, and nothing else.
    let toolCallIds: Array<string | number> | null = null;
    const onDeadline = () => {
      // A tool call waiting for the person's in-chat answer keeps its
      // stream open, bounded by the confirmation timeout.
      const state = sessionId ? transports.get(sessionId)?.state : undefined;
      const waiting = (state?.pendingElicitations ?? 0) > 0;
      if (waiting && now() - startedAt < elicitationTimeoutMs + windowMs) {
        timeout = setTimeout(onDeadline, windowMs);
        timeout.unref();
        return;
      }
      // A call the person approved is not ended while the approved action runs: its window starts again when the last
      // answer came, as the tool server's own deadline does, so this backstop never answers before the tool server could.
      const left = windowMs - (now() - Math.max(startedAt, state?.lastElicitationEndedAt ?? 0));
      if (!waiting && left > 0) {
        timeout = setTimeout(onDeadline, left);
        timeout.unref();
        return;
      }
      if (req.method === 'GET') {
        // The GET notification stream ends; the session stays. The client
        // reconnects, and an in-flight tool call is not cancelled.
        deadline.abort();
        if (!res.writableEnded) res.end();
        return;
      }
      if (toolCallIds && sessionId && entry) {
        // A tool call past its tool's deadline (the tool answers first, so this is the backstop): only this request
        // ends, with an error for each call in it. The session and its other calls carry on.
        deadline.abort();
        sendRequestDeadlineError(res, toolCallIds);
        return;
      }
      teardownOnce();
      sendRequestTimeout(res);
    };
    const armDeadline = (ms: number) => {
      clearTimeout(timeout);
      windowMs = ms;
      startedAt = now();
      timeout = setTimeout(onDeadline, ms);
      timeout.unref();
    };
    // Every request starts with the ordinary time; a large body is given longer once its sender has been checked (below).
    armDeadline(requestTimeoutMs);
    let released = false;
    const releaseOnFinish = () => {
      if (released) return;
      released = true;
      clearTimeout(timeout);
      largeBodyBytesInFlight -= largeBodyBytes;
      largeBodyBytes = 0;
      releaseRequest();
    };
    res.once('finish', releaseOnFinish);
    res.once('close', releaseOnFinish);

    let parsedBody: unknown;
    if (req.method === 'POST') {
      const declaredLength = Number(req.headers['content-length']);
      const lengthDeclared = Number.isFinite(declaredLength);
      if (lengthDeclared && declaredLength > maxNewSessionBodyBytes) {
        // A body that declares itself large takes the memory it will need before a byte is read.
        if (!takeLargeBody(declaredLength)) {
          sendBodyCapacityUnavailable(res);
          return;
        }
      }
      try {
        // A body that declared no length takes its memory piece by piece once it passes the size of a message that opens a session.
        parsedBody = await readBoundedJsonBody(req, bodyLimit, deadline.signal, {
          after: maxNewSessionBodyBytes,
          take: lengthDeclared ? () => true : takeLargeBody,
        });
      } catch (error) {
        if (error instanceof PayloadTooLargeError) {
          sendPayloadTooLarge(res, 'request', bodyLimit);
        } else if (error instanceof LargeBodyCapacityError) {
          sendBodyCapacityUnavailable(res);
        } else if (error instanceof RequestBodySyntaxError) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Request body is not valid JSON' }));
        } else if (!(error instanceof RequestDeadlineError)) {
          throw error;
        }
        return;
      }
      // The body is read: a tool call now has its tool's own deadline, from the longest tool in the request, and
      // the transport backs it up a little later.
      directoryLog.body(parsedBody);
      const calls = toolCallsOf(parsedBody);
      if (calls.length > 0) {
        toolCallIds = calls.map((call) => call.id);
        armDeadline(Math.max(...calls.map((call) => toolDeadlineMs(call.tool))) + toolBackstopMs);
      } else {
        armDeadline(requestTimeoutMs);
      }
      // A session that asked for SSE streams its responses so the server can
      // send an elicitation mid-call; the ceiling then ends an oversized
      // stream. Every other POST is buffered so an oversized result is a
      // clean 413 before any byte reaches the client. A result past the ceiling
      // ends that response only: the session stays, and every other call carries on.
      const sse = entry ? entry.sse : advertisesElicitation(parsedBody);
      const resultTooLarge = () => undefined;
      // Past the ceiling after the headers went out (a keepalive sent them), the answer is an error for each request in the body.
      const requestIds = requestIdsOf(parsedBody);
      if (sse) installStreamingResponseLimit(res, maxResponseBytes, resultTooLarge, sseKeepaliveMs, requestIds);
      else installResponseByteLimit(res, maxResponseBytes, resultTooLarge, jsonKeepaliveMs, requestIds);
    }

    // What the API says about the bearer: asked once for a burst of requests when the process hears the revocation channel
    // (the answer is kept for seconds and dropped on each message, but the channel carries Passport revocations only), asked
    // on every request when it does not.
    const authenticate = () => authCache.resolve(bearerFingerprint, () => resolveAuthContext(
      apiUrl,
      apiKey,
      fetchImpl,
      authValidationTimeoutMs,
      forwardedClientFor(clientAddressOf(req)),
      { logger: settings.logger },
    ));

    if (sessionId && entry) {
      if (entry.lastSeenAt <= now() - sessionIdleTtlMs) {
        transports.delete(sessionId);
        await closeEntries([entry]);
        sendSessionNotFound(res);
        return;
      }

      // A session belongs to its bearer. Any other bearer gets the MCP session-expired status, so the client opens a new
      // session, and the old one is left alone: a leaked session id without its bearer must never end or take a session.
      // The one exception is an agent's renewed Passport (a Passport lasts an hour at most): a valid Passport of the same
      // agent for the same Missions carries the session on, and from then on the old bearer no longer works on it.
      const ownBearer = apiKeyMatches(apiKey, entry.apiKeyHash);
      if (!ownBearer && (entry.renewalKey === undefined || entry.retiredBearers?.has(bearerFingerprint))) {
        sendSessionNotFound(res);
        return;
      }

      const authContext = await authenticate();
      if (deadline.signal.aborted) return;
      if (
        !ownBearer
        && (
          authContext.status !== 'valid'
          || authContext.principalFingerprint !== entry.principalFingerprint
          || renewalKeyOf(authContext) !== entry.renewalKey
        )
      ) {
        // Not a renewed Passport of the session's agent and Missions, or STACK could not say: refused like any other bearer.
        sendSessionNotFound(res);
        return;
      }
      if (authContext.status === 'valid') directoryLog.client(authContext.oauthClientId);
      if (!answerUnlessAccepted(res, oauthEnabled, endpoint, authContext)) return;

      // Re-check the entry after the network call. A sweep or a concurrent
      // DELETE can close it while credential validation is in flight.
      if (transports.get(sessionId) !== entry || entry.lastSeenAt <= now() - sessionIdleTtlMs) {
        if (transports.get(sessionId) === entry) {
          transports.delete(sessionId);
          await closeEntries([entry]);
        }
        sendSessionNotFound(res);
        return;
      }
      if (
        authContext.principalFingerprint !== entry.principalFingerprint
        || authContext.isPlatformStaff !== entry.isPlatformStaff
      ) {
        // The credential is valid, but its effective security context changed.
        // Rebuild the MCP server so its registered tool set matches that context.
        sendSessionNotFound(res);
        return;
      }
      if (ownBearer) {
        // The session moved to a renewed Passport while this bearer was checked: the old bearer no longer works on it.
        if (!apiKeyMatches(apiKey, entry.apiKeyHash)) {
          sendSessionNotFound(res);
          return;
        }
      } else {
        // The renewed Passport takes the session over: its hash binds the session, its fingerprint counts the session's
        // limits, and the tool server and tool-set reads send it on every API call from now on.
        // A bearer the session moved away from while this one was checked never takes it back.
        if (entry.retiredBearers?.has(bearerFingerprint)) {
          sendSessionNotFound(res);
          return;
        }
        const retired = entry.retiredBearers ?? new Map<string, number>();
        for (const [fingerprint, at] of retired) {
          if (at <= now() - RETIRED_BEARER_TTL_MS) retired.delete(fingerprint);
        }
        retired.set(entry.bearerFingerprint, now());
        entry.retiredBearers = retired;
        entry.apiKeyHash = apiKeyHash;
        entry.bearerFingerprint = bearerFingerprint;
        entry.setBearer(apiKey);
        settings.logger.info?.('MCP session moved to a renewed Passport');
      }

      // A session that lists by who is connected and which pieces are on answers `tools/list` from the pieces of its
      // account as this process last read them. They are read again before the answer only when the account changed
      // (the API says so), the reading is old, or none was ever made: one read for all the account's sessions.
      if (entry.toolSet && req.method === 'POST' && asksForToolList(parsedBody) && entry.toolSet.listIsStale(now())) {
        await entry.toolSet.refresh();
        if (deadline.signal.aborted) return;
      }
      // A tool call reads them again first when they were never read and the pause after the failed read is over, or
      // when the tool it names is not listed and the reading is older than the account's window, so a failed first
      // read is never what refuses a tool the account has, and never what makes every call read again. One read at
      // most; a tool still not listed after it is refused as before.
      if (entry.toolSet && req.method === 'POST' && entry.toolSet.callNeedsReread(parsedBody, now())) {
        await entry.toolSet.refresh();
        if (deadline.signal.aborted) return;
      }

      entry.lastSeenAt = now();
      entry.state.clientAddress = clientAddressOf(req);
      if (req.method === 'GET') {
        // The notification stream: where a wake-up for an agent's session is sent. Counted while it is open.
        entry.state.notificationStreams += 1;
        let ended = false;
        res.once('close', () => {
          if (ended) return;
          ended = true;
          entry.state.notificationStreams = Math.max(0, entry.state.notificationStreams - 1);
        });
      }
      try {
        await entry.transport.handleRequest(req, res, parsedBody);
      } finally {
        releaseAnsweredJsonStreams(entry.transport);
      }
      return;
    }

    if (sessionId) {
      sendSessionNotFound(res);
      return;
    }

    // Only POST can initialize a new session.
    if (req.method !== 'POST') {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Session ID required for GET and DELETE requests' }));
      return;
    }

    // Delete expired entries before the admission decision. A stale session
    // must not block a valid reconnect.
    await pruneIdleSessions();
    const releaseReservation = reserveInitialization(bearerFingerprint);
    if (!releaseReservation) {
      sendCapacityUnavailable(res);
      return;
    }

    let partialTransport: StreamableHTTPServerTransport | undefined;
    let retained = false;
    let partialClosed = false;
    // The session's share of what its principal's sessions read together; given up when the session ends.
    let sessionToolSet: SessionToolSet | undefined;
    // The bearer the session's API calls send: the one that opened it, until it moves to a renewed Passport.
    let sessionBearer = apiKey;
    const bearerOfSession = () => sessionBearer;
    try {
      const authContext = await authenticate();
      if (deadline.signal.aborted) return;
      if (authContext.status === 'valid') directoryLog.client(authContext.oauthClientId);
      if (!answerUnlessAccepted(res, oauthEnabled, endpoint, authContext)) return;

      // The tool groups the client asked for in the URL it connected with (`/mcp?groups=agents,messaging`), read once, when the
      // session opens: the query is no part of the path the endpoint, the OAuth resource and the protected-resource metadata
      // are matched on, so none of them changes with it. An unknown group is refused here, in words that name the valid ones.
      // The directory endpoint and a server with grouping off ignore it. `all` lists every tool the rules list, as before groups.
      const groupsPolicy = endpoint.profile === 'standard' && settings.toolGroups ? extension?.toolGroups : undefined;
      let connectGroups: readonly string[] | 'all' = [];
      if (groupsPolicy) {
        const asked = groupsPolicy.parseConnect(url.searchParams.getAll('groups'));
        if (!asked.ok) {
          const first = Array.isArray(parsedBody) ? parsedBody[0] : parsedBody;
          const id = typeof first === 'object' && first !== null ? (first as { id?: unknown }).id : undefined;
          sendInvalidGroups(res, asked.message, typeof id === 'string' || typeof id === 'number' ? id : null);
          return;
        }
        connectGroups = asked.groups;
      }
      const sessionGroups = connectGroups === 'all' ? undefined : groupsPolicy;

      // A client that advertises elicitation gets SSE responses: the only way
      // to send it `elicitation/create` on the stream of the tool call that
      // needs the person's answer. JSON responses would drop that request.
      // Every other POST response is finite, so the response-byte ceiling can
      // make an admission decision before any tool output reaches the client.
      // GET remains the Streamable HTTP notification channel.
      const sse = advertisesElicitation(parsedBody);
      const transport = new StreamableHTTPServerTransport({
        sessionIdGenerator: () => (machineId ? `${machineId}.${randomUUID()}` : randomUUID()),
        enableJsonResponse: !sse,
      });
      const state: SessionState = {
        pendingElicitations: 0,
        lastElicitationEndedAt: 0,
        notificationStreams: 0,
        clientAddress: clientAddressOf(req),
      };
      partialTransport = transport;
      teardownRequest = async () => {
        partialClosed = true;
        if (transport.sessionId && transports.get(transport.sessionId)?.transport === transport) {
          transports.delete(transport.sessionId);
        }
        await closeTransports([transport]);
      };

      transport.onclose = () => {
        sessionToolSet?.detach();
        if (transport.sessionId && transports.get(transport.sessionId)?.transport === transport) {
          transports.delete(transport.sessionId);
        }
      };

      const principal = authContext.principalFingerprint.startsWith('operator:')
        || authContext.principalFingerprint.startsWith('member:')
        ? authContext.principalFingerprint
        : undefined;
      // The groups this principal had on in a session that has since dropped start this one on, with the ones the URL names.
      // Only groups the policy knows are taken: what the memory holds is a hint, never a grant (the rules still apply).
      const remembered = sessionGroups
        ? (await groupsMemory.recall(authContext.principalFingerprint)).filter((group) => sessionGroups.connectOrder.includes(group))
        : [];
      // A session that starts with them counts as use: the memory's time starts again, so a principal that keeps connecting keeps them.
      if (remembered.length > 0) void groupsMemory.remember(authContext.principalFingerprint, remembered);
      const startGroups = [...new Set([...(connectGroups as readonly string[]), ...remembered])];
      if (deadline.signal.aborted) return;
      const directoryClient = directoryClientKindOf(authContext.oauthClientId);
      // Who is connected and which pieces are on decide which tools are listed, on both profiles. Without a deployment
      // that says so, every tool is listed.
      const toolSet = extension?.toolSets
        ? await createSessionToolSet(extension.toolSets, toolPieces, {
          principal: authContext.principalFingerprint,
          apiUrl,
          bearer: bearerOfSession,
          fetchImpl,
          timeoutMs: authValidationTimeoutMs,
          audience: authContext.principalFingerprint.startsWith('agent:') ? 'agent' : 'owner',
          // The directory's sessions are a person's, who has always been offered the tools for an agent there (the person gives the
          // call the agent's Passport): they are narrowed by the account's pieces and not by who is connected.
          ...(endpoint.profile === 'directory' ? { agentToolsToOwner: true } : {}),
          // ChatGPT serves its users only the tools its own scan was listed, so its sessions list the tools of every piece.
          ...(endpoint.profile === 'directory' && directoryListsEveryPiece(directoryClient) ? { everyPiece: true } : {}),
          // The standard profile lists a small core and the groups the session switches on; the directory's list is fixed.
          ...(sessionGroups ? { groups: sessionGroups, initialGroups: startGroups, onGroupsLoaded: (groups) => void groupsMemory.remember(authContext.principalFingerprint, groups), connectUrl: settings.mcpResource } : {}),
          forwardedClient: () => forwardedClientFor(state.clientAddress),
          logger: settings.logger,
        })
        : undefined;
      sessionToolSet = toolSet;
      if (deadline.signal.aborted) return;
      const instructions = endpoint.profile === 'standard' ? extension?.instructions : extension?.directoryInstructions?.(directoryClient);
      const server = createStackMcpServer(apiUrl, bearerOfSession, {
        isPlatformStaff: authContext.isPlatformStaff,
        ...(toolSet ? { toolSet: toolSet.controller } : {}),
        profile: endpoint.profile,
        // Only a client positively identified as another than ChatGPT lists the money tools of the directory profile; one
        // that cannot be identified is treated as ChatGPT (`directoryClientKindOf`).
        ...(endpoint.profile === 'directory' ? { directoryClient } : {}),
        // The engine serves the engine's tools and opens an approval's page for the person; a deployment adds its own.
        modules: extension?.modules ?? ENGINE_TOOL_MODULES,
        ...(extension?.confirmer ? { confirmer: extension.confirmer } : {}),
        // Where a result too large for one call is saved: the deployment's, or nowhere (the engine), where it is refused in words.
        ...(extension?.resultHandoff ? { resultHandoff: extension.resultHandoff } : {}),
        // An agent's own session can be sent a wake-up; an operator's chat never is.
        ...(extension?.wakeNotifications && authContext.principalFingerprint.startsWith('agent:') ? { wakeNotifications: true } : {}),
        // What a client is told at initialize: where the guides are on the standard profile; on the directory profile, what
        // this kind of client is not served.
        ...(instructions ? { instructions } : {}),
        ...(endpoint.profile === 'directory' && extension?.paymentRefusal ? { paymentRefusal: extension.paymentRefusal } : {}),
        ...(endpoint.profile === 'directory' && extension?.agentPassports ? { agentPassports: extension.agentPassports } : {}),
        // Each API call of the session says which end client it is made for, signed fresh, so the API's request allowance
        // counts that client alone. Without a key, or without a valid address on the request, no header is sent.
        ...(forwardedClientKey
          ? { forwardedClient: () => forwardedClientFor(state.clientAddress) }
          : {}),
        chat: {
          // Without a key of at least 32 characters, chat approval is
          // unavailable and every approval falls back to its link.
          ...(elicitationAttestationKey ? { attestationKey: elicitationAttestationKey } : {}),
          sessionId: () => transport.sessionId,
          ...(principal ? { principal } : {}),
          // Only an OAuth access token can relay an approval: the API refuses
          // plain API keys, so this server does not even ask for one.
          oauth: authContext.oauthResource !== undefined,
          timeoutMs: elicitationTimeoutMs,
          onElicitationPending: (delta) => {
            state.pendingElicitations = Math.max(0, state.pendingElicitations + delta);
            if (state.pendingElicitations === 0) state.lastElicitationEndedAt = now();
          },
        },
      });
      await server.connect(transport);

      // handleRequest processes initialize and assigns transport.sessionId.
      try {
        await transport.handleRequest(req, res, parsedBody);
      } finally {
        releaseAnsweredJsonStreams(transport);
      }

      if (deadline.signal.aborted) return;

      directoryLog.session(transport.sessionId);
      if (!transport.sessionId) return;
      const renewalKey = renewalKeyOf(authContext);
      if (transports.has(transport.sessionId)) {
        throw new Error('MCP transport generated a duplicate session id');
      }
      transports.set(transport.sessionId, {
        transport,
        server,
        apiKeyHash,
        bearerFingerprint,
        ...(renewalKey !== undefined ? { renewalKey } : {}),
        setBearer: (next: string) => {
          sessionBearer = next;
        },
        principalFingerprint: authContext.principalFingerprint,
        isPlatformStaff: authContext.isPlatformStaff,
        profile: endpoint.profile,
        lastSeenAt: now(),
        sse,
        state,
        ...(toolSet ? { toolSet } : {}),
      });
      retained = true;
    } finally {
      releaseReservation();
      if (!retained) sessionToolSet?.detach();
      if (partialTransport && !retained && !partialClosed) {
        await closeTransports([partialTransport]);
      }
    }
  }

  return handleHttpRequest;
}
