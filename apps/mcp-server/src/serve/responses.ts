import type { ServerResponse } from 'node:http';
import { temporarilyUnavailableMessage } from '@stack/mcp-server';
import { CAPACITY_RETRY_AFTER_SECONDS } from './config.js';
import type { AuthContext, EndpointConfig, ValidAuthContext } from './types.js';

function oauthChallenge(oauthEnabled: boolean, metadataUrl: string, scopes: readonly string[]): string {
  return oauthEnabled
    ? `Bearer realm="stack-mcp", resource_metadata="${metadataUrl}", scope="${scopes.join(' ')}", error="invalid_token"`
    : 'Bearer realm="stack-mcp", error="invalid_token"';
}

export function sendInvalidToken(
  res: import('node:http').ServerResponse,
  oauthEnabled: boolean,
  endpoint: Pick<EndpointConfig, 'metadataUrl' | 'scopes'>,
) {
  res.writeHead(401, {
    'Content-Type': 'application/json',
    'WWW-Authenticate': oauthChallenge(oauthEnabled, endpoint.metadataUrl, endpoint.scopes),
  });
  res.end(JSON.stringify({ error: 'invalid_token' }));
}

/**
 * 400, a JSON-RPC error for the initialize that asked for tool groups the server does not have: the message names the valid
 * ones. No session is opened, so a typo in the URL is found when the client connects.
 */
export function sendInvalidGroups(res: ServerResponse, message: string, id: string | number | null) {
  res.writeHead(400, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ jsonrpc: '2.0', id, error: { code: -32602, message } }));
}

// 402, with the API's own body: the credential is valid and its account has no platform
// subscription, so no session is opened. A body that is not the API's error shape is replaced
// by the fixed one, never relayed.
function sendSubscriptionRequired(res: import('node:http').ServerResponse, body: unknown) {
  const error = (body as { error?: { code?: unknown } } | undefined)?.error;
  const relay = error !== null && typeof error === 'object' && error.code === 'PLATFORM_SUBSCRIPTION_REQUIRED';
  res.writeHead(402, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(relay ? body : {
    error: {
      code: 'PLATFORM_SUBSCRIPTION_REQUIRED',
      message: 'This account needs a STACK platform subscription. Start one in the Console under billing.',
    },
  }));
}

export const SESSION_NOT_FOUND_MESSAGE =
  'This MCP session has ended or was opened with a different access token. Send initialize without a session id to open a new one.';

export function sendSessionNotFound(res: import('node:http').ServerResponse) {
  res.writeHead(404, { 'Content-Type': 'application/json' });
  // The message is what a client that shows only a message reads: a session ends when it idles out, when the machine restarts,
  // and whenever the access token changes (an OAuth token lasts an hour), and the client's next step is always the same.
  res.end(JSON.stringify({ error: 'Session not found', message: SESSION_NOT_FOUND_MESSAGE }));
}

// A 503, never a 401: STACK could not check the bearer, which says nothing
// about the bearer. The message is the same temporary-outage text a tool error
// carries, and Retry-After says when to retry.
function sendAuthenticationUnavailable(res: import('node:http').ServerResponse, retryAfterSeconds: number) {
  res.writeHead(503, {
    'Content-Type': 'application/json',
    'Retry-After': String(retryAfterSeconds),
  });
  res.end(JSON.stringify({
    error: 'Authentication service unavailable',
    message: temporarilyUnavailableMessage(retryAfterSeconds),
  }));
}

// A 429, never a 503: the API's request allowance for this client is used up, which says nothing about STACK being down
// or about the bearer. The wait is the one the API named.
function sendRateLimited(res: import('node:http').ServerResponse, retryAfterSeconds: number) {
  res.writeHead(429, {
    'Content-Type': 'application/json',
    'Retry-After': String(retryAfterSeconds),
  });
  res.end(JSON.stringify({
    error: 'Too many requests',
    message: `Too many requests from this address. Slow down and retry in ${retryAfterSeconds} ${retryAfterSeconds === 1 ? 'second' : 'seconds'}.`,
  }));
}

export function sendCapacityUnavailable(res: import('node:http').ServerResponse) {
  res.writeHead(503, {
    'Content-Type': 'application/json',
    'Retry-After': String(CAPACITY_RETRY_AFTER_SECONDS),
  });
  res.end(JSON.stringify({ error: 'MCP session capacity reached' }));
}

export function sendBodyCapacityUnavailable(res: import('node:http').ServerResponse) {
  if (res.writableEnded) return;
  res.writeHead(503, {
    'Content-Type': 'application/json',
    'Retry-After': String(CAPACITY_RETRY_AFTER_SECONDS),
  });
  res.end(JSON.stringify({ error: 'Too many large requests are being read. Retry shortly.' }));
}

export function sendInternalError(res: import('node:http').ServerResponse) {
  if (res.headersSent) {
    if (!res.writableEnded) res.end();
    return;
  }
  res.writeHead(500, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ error: 'Internal server error' }));
}

function describeBytes(bytes: number): string {
  const mib = 1024 * 1024;
  return bytes >= mib ? `${Number((bytes / mib).toFixed(1))} MiB` : `${bytes} bytes`;
}

/**
 * A request over the limit names the limit and the way round it for a file; a response over it only says so.
 * `limitBytes` is the limit the request was held to (the session's, or the smaller one that opens a session).
 */
export function sendPayloadTooLarge(res: ServerResponse, kind: 'request' | 'response', limitBytes?: number) {
  if (res.writableEnded) return;
  res.statusCode = 413;
  res.removeHeader('Content-Length');
  res.setHeader('Content-Type', 'application/json');
  const message = kind === 'request' && limitBytes !== undefined
    ? `MCP request exceeds the size limit of ${describeBytes(limitBytes)}. A file sent inline is a third larger than itself once encoded: for a file, call stack_drive_upload_link and send the bytes to the URL it returns, which has no such limit.`
    : `MCP ${kind} exceeds size limit`;
  res.end(JSON.stringify({ error: message }));
}

/** The ceiling that refused a request, and how many requests it allows at once. */
export interface RequestLimitHit {
  scope: 'session' | 'bearer' | 'process';
  limit: number;
}

export function sendTooManyRequests(res: ServerResponse, hit?: RequestLimitHit) {
  if (res.writableEnded) return;
  const where = hit?.scope === 'session' ? 'this MCP session' : hit?.scope === 'bearer' ? 'this sign-in' : 'this server';
  const error = hit
    ? `Too many concurrent MCP requests: ${where} allows ${hit.limit} at once and all of them are in use. Retry after ${CAPACITY_RETRY_AFTER_SECONDS} seconds (the Retry-After header).`
    : 'Too many concurrent MCP requests';
  res.writeHead(429, {
    'Content-Type': 'application/json',
    'Retry-After': String(CAPACITY_RETRY_AFTER_SECONDS),
  });
  res.end(JSON.stringify({ error }));
}

export function sendRequestTimeout(res: ServerResponse) {
  if (res.writableEnded) return;
  if (res.headersSent) {
    res.end();
    return;
  }
  res.writeHead(504, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ error: 'MCP request timed out' }));
}

/**
 * Ends one request that took longer than STACK waits for it, with a JSON-RPC error for each call in it (code -32001, the
 * MCP request timeout). Only this request ends: the session is still open and its other calls carry on.
 */
export function sendRequestDeadlineError(res: ServerResponse, requestIds: ReadonlyArray<string | number>) {
  if (res.writableEnded) return;
  const errors = requestIds.map((id) => ({
    jsonrpc: '2.0',
    id,
    error: { code: -32001, message: 'This call took longer than STACK waits for it. The session is still open; the call may have finished or may still be running.' },
  }));
  const body = JSON.stringify(errors.length === 1 ? errors[0] : errors);
  if (res.headersSent) {
    if (String(res.getHeader('content-type') ?? '').startsWith('text/event-stream')) res.end(`event: message\ndata: ${body}\n\n`);
    else res.end(body);
    return;
  }
  res.writeHead(200, { 'Content-Type': 'application/json' });
  res.end(body);
}

/**
 * Answers a request whose credential is not valid (the 401 challenge, the subscription refusal, the rate limit or the
 * unavailable answer, as its status asks) or is valid but granted for the other MCP resource: a token signed for one resource
 * is refused on the other path with that path's OAuth challenge. True, and nothing sent, when the request may go on.
 */
export function answerUnlessAccepted(
  res: ServerResponse,
  oauthEnabled: boolean,
  endpoint: EndpointConfig,
  authContext: AuthContext,
): authContext is ValidAuthContext {
  if (authContext.status !== 'valid') {
    if (authContext.status === 'invalid') {
      sendInvalidToken(res, oauthEnabled, endpoint);
    } else if (authContext.status === 'subscription_required') {
      sendSubscriptionRequired(res, authContext.body);
    } else if (authContext.status === 'rate_limited') {
      sendRateLimited(res, authContext.retryAfterSeconds);
    } else {
      sendAuthenticationUnavailable(res, authContext.retryAfterSeconds);
    }
    return false;
  }
  if (!endpoint.acceptsResource(authContext.oauthResource)) {
    sendInvalidToken(res, oauthEnabled, endpoint);
    return false;
  }
  return true;
}
