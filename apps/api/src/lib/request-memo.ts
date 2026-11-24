// Facts one request reads more than once (an agent's account, say) are read once and handed to the next reader.
//
// The memo lives and dies with the request object: nothing crosses requests, operators or agents, and it is never
// consulted for authentication or revocation, which stay live on every call. A reader names the key by what it
// asks (operator and agent ids included), so one request that touches two agents keeps two entries.

import type { FastifyRequest } from 'fastify';

const memos = new WeakMap<FastifyRequest, Map<string, Promise<unknown>>>();

function memoOf(request: FastifyRequest): Map<string, Promise<unknown>> {
  let memo = memos.get(request);
  if (!memo) {
    memo = new Map();
    memos.set(request, memo);
  }
  return memo;
}

/** The value for `key` on this request: loaded once; a load that fails is not kept, so the next reader tries again. */
export function memoOnRequest<T>(request: FastifyRequest, key: string, load: () => Promise<T>): Promise<T> {
  const memo = memoOf(request);
  const known = memo.get(key);
  if (known) return known as Promise<T>;
  const pending = load();
  memo.set(key, pending);
  pending.catch(() => {
    if (memo.get(key) === pending) memo.delete(key);
  });
  return pending;
}

/** Hands the value a reader already has to the readers after it (no effect when the key is already held). */
export function seedRequestMemo<T>(request: FastifyRequest, key: string, value: T): void {
  const memo = memoOf(request);
  if (!memo.has(key)) memo.set(key, Promise.resolve(value));
}

/** The key under which an agent's account row is held on a request. */
export const accountOfAgentKey = (operatorId: string, agentId: string): string => `accountOfAgent:${operatorId}:${agentId}`;
