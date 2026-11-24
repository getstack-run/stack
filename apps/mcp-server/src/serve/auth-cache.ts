import type { AuthContext, ValidAuthContext } from './types.js';

/** How long an answer that a bearer is valid is reused: seconds, never more. */
export const AUTH_CONTEXT_CACHE_TTL_MS = 3_000;
/** The most bearers one process remembers at once; past it the oldest go first. */
const MAX_ENTRIES = 2_000;

export interface AuthContextCacheOptions {
  now: () => number;
  ttlMs?: number;
}

/**
 * What the API said about a bearer a moment ago, so one burst of requests on a session does not ask the API about the
 * same bearer once each.
 *
 * Every STACK-verified call checks revocation live, and nothing here changes that: a tool call still reaches the API
 * with the bearer, which checks it again. What this holds is only the answer to "is this bearer valid, and whose is
 * it", and only on these terms:
 *
 *   - It is keyed by the SHA-256 of the bearer (never the bearer), so an answer is only ever reused for the same
 *     bearer: it never crosses an operator, a member or an agent.
 *   - Only a positive answer is kept, and for at most `AUTH_CONTEXT_CACHE_TTL_MS` (seconds).
 *   - It works only while the process hears the revocation channel. The deployment that listens (the hosted one, on
 *     `stack:revoked`) says so with `setLive(true)`; every message on it empties the cache at once (`clear`), and a lost
 *     connection to the channel (`setLive(false)`) empties it and turns it off until the connection is back, so a
 *     message that was missed while disconnected is never what keeps a bearer working. A process that cannot hear the
 *     channel (the engine without Redis) never keeps an answer: every request asks the API, as before.
 *
 * What that channel carries is only the revocation of Passports. The revocation of an OAuth token, an API key, an MCP
 * session or a member is published on no channel, so for those the few seconds of the TTL are the only bound on how long
 * a revoked bearer is still taken as valid by a request that makes no API call of its own (a `tools/list`, a
 * notification stream). A tool call is never helped by this: the API checks its bearer when the tool's own request
 * arrives, and refuses it there.
 *   - Requests that arrive while the API is still answering the first ask for the same bearer share that one answer, but
 *     never an answer that began before a revocation was announced.
 */
export interface AuthContextCache {
  /** The answer for a bearer: kept and shared while the cache is live, asked fresh otherwise. */
  resolve(bearerHash: string, load: () => Promise<AuthContext>): Promise<AuthContext>;
  /** Forget everything (a revocation was announced, or a reading may have been missed). */
  clear(): void;
  /** Whether the process hears revocations now. Either way it starts empty. */
  setLive(live: boolean): void;
  isLive(): boolean;
}

export function createAuthContextCache(options: AuthContextCacheOptions): AuthContextCache {
  const { now } = options;
  const ttlMs = options.ttlMs ?? AUTH_CONTEXT_CACHE_TTL_MS;
  const answers = new Map<string, { context: ValidAuthContext; expiresAt: number }>();
  const asking = new Map<string, Promise<AuthContext>>();
  let live = false;
  // Counts the revocations (and losses of the channel) seen, so an answer whose ask began before one is not kept.
  let generation = 0;

  const clear = (): void => {
    generation += 1;
    answers.clear();
    asking.clear();
  };

  return {
    resolve(bearerHash, load) {
      if (!live) return load();
      const kept = answers.get(bearerHash);
      if (kept) {
        if (kept.expiresAt > now()) return Promise.resolve(kept.context);
        answers.delete(bearerHash);
      }
      const sharing = asking.get(bearerHash);
      if (sharing) return sharing;
      const startedIn = generation;
      const ask = load().then((context) => {
        if (generation === startedIn) {
          if (asking.get(bearerHash) === ask) asking.delete(bearerHash);
          if (live && context.status === 'valid') {
            if (answers.size >= MAX_ENTRIES) {
              const oldest = answers.keys().next().value;
              if (oldest !== undefined) answers.delete(oldest);
            }
            answers.set(bearerHash, { context, expiresAt: now() + ttlMs });
          }
        }
        return context;
      }, (error: unknown) => {
        if (asking.get(bearerHash) === ask) asking.delete(bearerHash);
        throw error;
      });
      asking.set(bearerHash, ask);
      return ask;
    },
    clear,
    setLive(next) {
      // Turning it on empties it too: nothing kept before the channel was heard can be trusted.
      clear();
      live = next;
    },
    isLive: () => live,
  };
}
