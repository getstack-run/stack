import { randomBytes } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { redisVerificationSendLimiter } from './verification-send-limiter.js';

// The script runs in Redis, so it is tested against a real one: the throwaway Redis the worktree tests use, never a
// shared one (only STACK_TEST_REDIS_URL is read).
const redisUrl = process.env['STACK_TEST_REDIS_URL'];

describe.skipIf(!redisUrl)('the verification-code limiter on Redis', () => {
  let redis: import('ioredis').Redis;
  beforeAll(async () => {
    const { Redis } = await import('ioredis');
    redis = new Redis(redisUrl!, { maxRetriesPerRequest: 1, lazyConnect: false });
  });
  afterAll(async () => {
    await redis?.quit();
  });

  const target = () => `destination:test_${randomBytes(6).toString('hex')}`;

  it('allows one send, then refuses the next inside 60 seconds with the time left', async () => {
    let now = 1_800_000_000_000;
    const limiter = redisVerificationSendLimiter(redis, () => now);
    const t = target();

    expect(await limiter.take(t)).toEqual({ allowed: true });
    now += 15_000;
    const refused = await limiter.take(t);
    expect(refused).toMatchObject({ allowed: false, reason: 'cooldown' });
    expect((refused as { retryAfterSeconds: number }).retryAfterSeconds).toBeGreaterThan(0);
    expect((refused as { retryAfterSeconds: number }).retryAfterSeconds).toBeLessThanOrEqual(60);
    // Another delivery method is not held by this one's cooldown.
    expect(await limiter.take(target())).toEqual({ allowed: true });
  });

  it('allows ten sends in 24 hours and refuses the eleventh until the oldest leaves the window', async () => {
    let now = 1_800_000_000_000;
    const limiter = redisVerificationSendLimiter(redis, () => now);
    const t = target();
    const first = now;
    for (let i = 0; i < 10; i += 1) {
      expect(await limiter.take(t)).toEqual({ allowed: true });
      // Past the cooldown, which lives in real Redis time.
      await redis.del(`notification:verify:cooldown:${t}`);
      now += 60_000;
    }
    const refused = await limiter.take(t);
    expect(refused).toMatchObject({ allowed: false, reason: 'daily_limit' });
    const wait = (refused as { retryAfterSeconds: number }).retryAfterSeconds;
    expect(wait).toBe(Math.ceil((first + 24 * 60 * 60 * 1000 - now) / 1000));

    // A refused send counts nothing, and once the first send is 24 hours old one more is allowed.
    now = first + 24 * 60 * 60 * 1000 + 1;
    expect(await limiter.take(t)).toEqual({ allowed: true });
  });

  it('throws when Redis cannot answer, so the service refuses the send', async () => {
    const broken = { eval: vi.fn(async () => { throw new Error('Connection is closed.'); }) };
    await expect(redisVerificationSendLimiter(broken).take(target())).rejects.toThrow();
  });
});
