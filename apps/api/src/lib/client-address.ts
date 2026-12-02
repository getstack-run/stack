// The one place a request's source address is decided, before Fastify or any plugin reads the request.

import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { FastifyServerFactory } from 'fastify';
import { API_HTTP_OPTIONS } from './http-options.js';

/**
 * The address of the end client a request came from, as the deployment's own infrastructure states it, or null when the
 * request has none or it is not an IP address.
 */
export type ClientAddressRule = (request: IncomingMessage) => string | null;

/** The timeouts Fastify resolves from its options and sets on a server it creates itself; a factory's server gets none of them. */
interface ResolvedServerTimeouts {
  readonly keepAliveTimeout?: number;
  readonly requestTimeout?: number;
  readonly connectionTimeout?: number;
  readonly maxRequestsPerSocket?: number;
}

/**
 * The server factory of an API that takes its caller's address from the deployment's infrastructure and from nothing the
 * caller wrote. Before Fastify sees a request, `x-forwarded-for` is made to hold exactly the address the rule vouches for,
 * or is removed when the rule gives none, so with `trustProxy` on `request.ip` is that address (or the socket's when there is
 * none) in every handler, plugin and rate limit, whatever the caller put in the header. Fastify reads no other header for the
 * address. A websocket upgrade never reaches the request handler, so the same is done on the server's `upgrade` event, by a
 * listener added before any plugin adds its own.
 *
 * The server is the one Fastify would have made: created with `API_HTTP_OPTIONS` and given the keep-alive, request and
 * connection timeouts Fastify resolved, which Fastify leaves to the factory. Without them Node's own apply (a connection
 * kept 5 seconds, not 72, which a proxy that reuses connections meets as a reset; a request body given 5 minutes to arrive).
 */
export function clientAddressServerFactory(rule: ClientAddressRule): FastifyServerFactory {
  const setAddress = (request: IncomingMessage): void => {
    let address: string | null;
    try {
      address = rule(request);
    } catch {
      address = null;
    }
    if (address === null) delete request.headers['x-forwarded-for'];
    else request.headers['x-forwarded-for'] = address;
  };
  return (handler, options): Server => {
    const server = createServer(API_HTTP_OPTIONS, (request: IncomingMessage, response: ServerResponse) => {
      setAddress(request);
      handler(request, response);
    });
    server.on('upgrade', setAddress);
    const timeouts = options as ResolvedServerTimeouts;
    if (typeof timeouts.keepAliveTimeout === 'number') server.keepAliveTimeout = timeouts.keepAliveTimeout;
    if (typeof timeouts.requestTimeout === 'number') server.requestTimeout = timeouts.requestTimeout;
    if (typeof timeouts.connectionTimeout === 'number') server.setTimeout(timeouts.connectionTimeout);
    if (typeof timeouts.maxRequestsPerSocket === 'number' && timeouts.maxRequestsPerSocket > 0) {
      server.maxRequestsPerSocket = timeouts.maxRequestsPerSocket;
    }
    return server;
  };
}
