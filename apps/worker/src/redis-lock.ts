import { randomBytes } from 'node:crypto';

/**
 * A Redis lock that only its holder can extend or release.
 *
 * `SET key <token> PX ttl NX` takes it with a random token only this holder knows. A plain `DEL` on release could drop a
 * lock another machine took after this one's expired (a slow run, a long pause), letting a third machine in beside the
 * second; release and renewal are therefore compare-and-act Lua scripts that touch the key only while it still holds
 * this holder's token. A run that may outlast the TTL renews it on a timer (`keepAlive`); the TTL itself is then only
 * how long a crashed holder blocks the next one.
 *
 * A daily lock that is never released is `takeDailyLock` (`apps/worker/src/daily-lock.ts`), not this.
 */

/** Extends the lock only while it holds this holder's token. */
export const LOCK_RENEW_SCRIPT = `if redis.call('get', KEYS[1]) == ARGV[1] then return redis.call('pexpire', KEYS[1], ARGV[2]) else return 0 end`;
/** Deletes the lock only while it holds this holder's token. */
export const LOCK_RELEASE_SCRIPT = `if redis.call('get', KEYS[1]) == ARGV[1] then return redis.call('del', KEYS[1]) else return 0 end`;

/** The part of the Redis client the lock uses (ioredis satisfies it). */
export interface TokenLockRedis {
  set(key: string, value: string, mode: 'PX', ms: number, flag: 'NX'): Promise<unknown>;
  eval(script: string, numKeys: number, ...args: string[]): Promise<unknown>;
}

export interface HeldLock {
  readonly key: string;
  readonly token: string;
  /** True once a renewal found the key no longer holds this token: the lock expired and may be someone else's. */
  readonly lost: boolean;
  /** Extend the lock to its full TTL again; false when it is no longer this holder's. A Redis error throws. */
  renew(): Promise<boolean>;
  /** Renew every `everyMs` until the returned stop is called or the lock is lost. A failed renewal is tried again on the next beat. */
  keepAlive(everyMs?: number): () => void;
  /** Delete the lock if it is still this holder's; never throws (a lock that cannot be released expires on its TTL). */
  release(): Promise<boolean>;
}

/** Take `key` for `ttlMs`, or null when another holder has it. A Redis error throws. */
export async function acquireTokenLock(redis: TokenLockRedis, key: string, ttlMs: number): Promise<HeldLock | null> {
  if (!Number.isInteger(ttlMs) || ttlMs < 1) throw new RangeError('lock TTL must be a positive whole number of milliseconds');
  const token = randomBytes(16).toString('hex');
  const taken = await redis.set(key, token, 'PX', ttlMs, 'NX');
  if (taken !== 'OK') return null;

  let lost = false;
  const lock: HeldLock = {
    key,
    token,
    get lost() {
      return lost;
    },
    async renew() {
      const extended = Number(await redis.eval(LOCK_RENEW_SCRIPT, 1, key, token, String(ttlMs)));
      if (extended !== 1) lost = true;
      return extended === 1;
    },
    keepAlive(everyMs = Math.max(1, Math.floor(ttlMs / 3))) {
      let stopped = false;
      let inFlight = false;
      const timer = setInterval(() => {
        if (stopped || inFlight) return;
        inFlight = true;
        lock
          .renew()
          .then((held) => {
            if (!held) stop();
          })
          .catch(() => undefined)
          .finally(() => {
            inFlight = false;
          });
      }, everyMs);
      timer.unref?.();
      const stop = () => {
        stopped = true;
        clearInterval(timer);
      };
      return stop;
    },
    async release() {
      try {
        return Number(await redis.eval(LOCK_RELEASE_SCRIPT, 1, key, token)) === 1;
      } catch {
        return false;
      }
    },
  };
  return lock;
}

/**
 * Run `fn` holding `key`, renewed every `renewEveryMs` (a third of the TTL by default) while it runs, and released when
 * it ends, whether it returns or throws. `{ acquired: false }` when another holder has the lock; `fn`'s error is thrown
 * after the release.
 */
export async function withTokenLock<T>(
  redis: TokenLockRedis,
  key: string,
  opts: { ttlMs: number; renewEveryMs?: number },
  fn: (lock: HeldLock) => Promise<T>,
): Promise<{ acquired: true; value: T } | { acquired: false }> {
  const lock = await acquireTokenLock(redis, key, opts.ttlMs);
  if (!lock) return { acquired: false };
  const stop = lock.keepAlive(opts.renewEveryMs);
  try {
    return { acquired: true, value: await fn(lock) };
  } finally {
    stop();
    await lock.release();
  }
}
