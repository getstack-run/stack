import { describe, expect, it } from 'vitest';
import { LOCK_RELEASE_SCRIPT, LOCK_RENEW_SCRIPT, type TokenLockRedis } from '../redis-lock.js';
import { cmekMigrationLocks } from './cmek.js';

/** An in-memory Redis that runs the lock scripts as Redis would, with a clock the test moves. */
function memoryRedis() {
  let now = 0;
  const store = new Map<string, { value: string; expiresAt: number }>();
  const live = (key: string) => {
    const entry = store.get(key);
    if (entry && entry.expiresAt <= now) store.delete(key);
    return store.get(key);
  };
  const redis: TokenLockRedis & { advance(ms: number): void; peek(key: string): string | undefined; evals: string[] } = {
    evals: [],
    async set(key, value, _mode, ms) {
      if (live(key)) return null;
      store.set(key, { value, expiresAt: now + ms });
      return 'OK';
    },
    async eval(script, _numKeys, key, token, ttl) {
      redis.evals.push(script);
      const entry = live(key!);
      if (!entry || entry.value !== token) return 0;
      if (script === LOCK_RELEASE_SCRIPT) store.delete(key!);
      if (script === LOCK_RENEW_SCRIPT) entry.expiresAt = now + Number(ttl);
      return 1;
    },
    advance(ms) {
      now += ms;
    },
    peek(key) {
      return live(key)?.value;
    },
  };
  return redis;
}

const KEY = 'cmek_migration:lock:op_a:service_connections:enable';

describe('the CMEK migration locks', () => {
  it('let one machine hold a store at a time and release it with its own token', async () => {
    const redis = memoryRedis();
    const one = cmekMigrationLocks(redis);
    const two = cmekMigrationLocks(redis);
    expect(await one.acquireLock(KEY, 600)).toBe(true);
    expect(await two.acquireLock(KEY, 600)).toBe(false);
    await one.releaseLock(KEY);
    expect(redis.evals).toContain(LOCK_RELEASE_SCRIPT);
    expect(redis.peek(KEY)).toBeUndefined();
    expect(await two.acquireLock(KEY, 600)).toBe(true);
    await two.releaseLock(KEY);
  });

  it('never delete a lock that expired and was taken by another machine', async () => {
    const redis = memoryRedis();
    const slow = cmekMigrationLocks(redis);
    const next = cmekMigrationLocks(redis);
    expect(await slow.acquireLock(KEY, 1)).toBe(true);
    redis.advance(1_500);
    expect(await next.acquireLock(KEY, 600)).toBe(true);
    const nextToken = redis.peek(KEY);
    await slow.releaseLock(KEY);
    expect(redis.peek(KEY)).toBe(nextToken);
    await next.releaseLock(KEY);
    expect(redis.peek(KEY)).toBeUndefined();
  });

  it('do nothing for a lock this machine does not hold', async () => {
    const redis = memoryRedis();
    const other = cmekMigrationLocks(redis);
    const mine = cmekMigrationLocks(redis);
    await other.acquireLock(KEY, 600);
    await mine.releaseLock(KEY);
    expect(redis.peek(KEY)).toBeDefined();
    await other.releaseLock(KEY);
  });
});
