import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { LOCK_RELEASE_SCRIPT, LOCK_RENEW_SCRIPT, acquireTokenLock, withTokenLock, type TokenLockRedis } from './redis-lock.js';

/** An in-memory Redis that runs the two scripts as Redis would, with a clock the test moves. */
function memoryRedis() {
  let now = 0;
  const store = new Map<string, { value: string; expiresAt: number }>();
  const live = (key: string) => {
    const entry = store.get(key);
    if (entry && entry.expiresAt <= now) store.delete(key);
    return store.get(key);
  };
  const redis: TokenLockRedis & { advance(ms: number): void; peek(key: string): string | undefined } = {
    async set(key, value, _mode, ms) {
      if (live(key)) return null;
      store.set(key, { value, expiresAt: now + ms });
      return 'OK';
    },
    async eval(script, _numKeys, key, token, ttl) {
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

describe('the token-checked Redis lock', () => {
  it('lets one holder in at a time and releases only its own lock', async () => {
    const redis = memoryRedis();
    const first = await acquireTokenLock(redis, 'job:lock', 1_000);
    expect(first).not.toBeNull();
    expect(await acquireTokenLock(redis, 'job:lock', 1_000)).toBeNull();

    // The first run outlives its lock; a second machine takes it; the first one's late release must not drop it.
    redis.advance(1_001);
    const second = await acquireTokenLock(redis, 'job:lock', 1_000);
    expect(second).not.toBeNull();
    expect(await first!.release()).toBe(false);
    expect(redis.peek('job:lock')).toBe(second!.token);
    expect(await first!.renew()).toBe(false);
    expect(first!.lost).toBe(true);

    expect(await second!.release()).toBe(true);
    expect(redis.peek('job:lock')).toBeUndefined();
  });

  it('renews a long run so it keeps the lock past its TTL, and stops renewing when told', async () => {
    vi.useFakeTimers();
    try {
      const redis = memoryRedis();
      const lock = (await acquireTokenLock(redis, 'job:lock', 900))!;
      const stop = lock.keepAlive(300);
      for (let i = 0; i < 10; i++) {
        redis.advance(300);
        await vi.advanceTimersByTimeAsync(300);
      }
      expect(redis.peek('job:lock')).toBe(lock.token);
      stop();
      redis.advance(901);
      expect(redis.peek('job:lock')).toBeUndefined();
    } finally {
      vi.useRealTimers();
    }
  });

  it('withTokenLock releases after the work, and after work that throws, and skips when the lock is held', async () => {
    const redis = memoryRedis();
    const done = await withTokenLock(redis, 'job:lock', { ttlMs: 1_000 }, async () => 42);
    expect(done).toEqual({ acquired: true, value: 42 });
    expect(redis.peek('job:lock')).toBeUndefined();

    await expect(withTokenLock(redis, 'job:lock', { ttlMs: 1_000 }, async () => { throw new Error('boom'); })).rejects.toThrow('boom');
    expect(redis.peek('job:lock')).toBeUndefined();

    const held = await acquireTokenLock(redis, 'job:lock', 1_000);
    const work = vi.fn();
    expect(await withTokenLock(redis, 'job:lock', { ttlMs: 1_000 }, work)).toEqual({ acquired: false });
    expect(work).not.toHaveBeenCalled();
    await held!.release();
  });

  it('a release that cannot reach Redis does not throw: the lock expires on its TTL', async () => {
    const redis = memoryRedis();
    const lock = (await acquireTokenLock(redis, 'job:lock', 1_000))!;
    redis.eval = async () => { throw new Error('connection closed'); };
    await expect(lock.release()).resolves.toBe(false);
  });
});

// The scripts against a real Redis, when the test Redis is named (STACK_TEST_REDIS_URL, a database index on a local server).
const REDIS_URL = process.env.STACK_TEST_REDIS_URL;
const describeWithRedis = REDIS_URL && /^redis:\/\/(127\.0\.0\.1|localhost):\d+\/\d{1,2}$/.test(REDIS_URL) ? describe : describe.skip;

describeWithRedis('the token-checked Redis lock on a real Redis', () => {
  let client: import('ioredis').Redis;
  const key = `redis-lock-test:${Math.random().toString(36).slice(2)}`;

  beforeAll(async () => {
    const { Redis } = await import('ioredis');
    client = new Redis(REDIS_URL!, { lazyConnect: true, maxRetriesPerRequest: 1 });
    await client.connect();
  });

  afterAll(async () => {
    if (!client) return;
    await client.del(key);
    client.disconnect();
  });

  it('takes, renews and releases with its token, and leaves another holder\'s lock alone', async () => {
    const lock = (await acquireTokenLock(client, key, 2_000))!;
    expect(lock).not.toBeNull();
    expect(await acquireTokenLock(client, key, 2_000)).toBeNull();
    expect(await lock.renew()).toBe(true);
    expect(await client.pttl(key)).toBeGreaterThan(1_500);

    // Someone else's value under the key: neither renew nor release touches it.
    await client.set(key, 'another-holder', 'PX', 2_000);
    expect(await lock.renew()).toBe(false);
    expect(await lock.release()).toBe(false);
    expect(await client.get(key)).toBe('another-holder');
    await client.del(key);

    const again = (await acquireTokenLock(client, key, 2_000))!;
    expect(await again.release()).toBe(true);
    expect(await client.exists(key)).toBe(0);
  });
});
