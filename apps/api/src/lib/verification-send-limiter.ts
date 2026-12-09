import { randomBytes } from 'node:crypto';
import {
  VERIFICATION_CODE_COOLDOWN_SECONDS,
  VERIFICATION_CODE_MAX_PER_DAY,
  type VerificationSendLimiter,
} from '@stack/vault';

const DAY_MS = 24 * 60 * 60 * 1000;

/**
 * One atomic check per send. KEYS[1] is the cooldown key, KEYS[2] the sorted set of the day's sends (scored by time).
 * ARGV: now (ms), cooldown (ms), day (ms), the day's cap, a unique member. Answers {1} when the send is taken, or
 * {0, reason, wait in ms} with reason 1 for the cooldown and 2 for the day's cap. A refused send counts nothing.
 */
const TAKE = `
local now = tonumber(ARGV[1])
local cooldown = tonumber(ARGV[2])
local day = tonumber(ARGV[3])
local cap = tonumber(ARGV[4])
local wait = redis.call('PTTL', KEYS[1])
if wait > 0 then return {0, 1, wait} end
redis.call('ZREMRANGEBYSCORE', KEYS[2], '-inf', now - day)
if redis.call('ZCARD', KEYS[2]) >= cap then
  local oldest = redis.call('ZRANGE', KEYS[2], 0, 0, 'WITHSCORES')
  return {0, 2, math.max(1, tonumber(oldest[2]) + day - now)}
end
redis.call('ZADD', KEYS[2], now, ARGV[5])
redis.call('PEXPIRE', KEYS[2], day)
redis.call('SET', KEYS[1], '1', 'PX', cooldown)
return {1}
`;

interface EvalClient {
  eval(script: string, numKeys: number, ...args: Array<string | number>): Promise<unknown>;
}

/**
 * The verification-code limiter on Redis: one code per delivery method every `VERIFICATION_CODE_COOLDOWN_SECONDS`, at
 * most `VERIFICATION_CODE_MAX_PER_DAY` in any rolling 24 hours, counted across every API machine. A Redis error is
 * thrown, and the notification service refuses the send for it.
 */
export function redisVerificationSendLimiter(redis: EvalClient, now: () => number = Date.now): VerificationSendLimiter {
  return {
    async take(target) {
      const result = await redis.eval(
        TAKE,
        2,
        `notification:verify:cooldown:${target}`,
        `notification:verify:sends:${target}`,
        now(),
        VERIFICATION_CODE_COOLDOWN_SECONDS * 1000,
        DAY_MS,
        VERIFICATION_CODE_MAX_PER_DAY,
        `${now()}:${randomBytes(6).toString('hex')}`,
      );
      if (!Array.isArray(result)) throw new Error('verification send limiter answered nothing it could read');
      if (Number(result[0]) === 1) return { allowed: true };
      const reason = Number(result[1]) === 1 ? 'cooldown' : 'daily_limit';
      return { allowed: false, reason, retryAfterSeconds: Math.max(1, Math.ceil(Number(result[2]) / 1000)) };
    },
  };
}
