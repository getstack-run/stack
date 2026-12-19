import { StackError, sha256 } from '@stack/shared';

interface RatePipeline {
  incr(key: string): RatePipeline;
  expire(key: string, seconds: number): RatePipeline;
  exec(): Promise<Array<[Error | null, unknown]> | null>;
}

export interface TokenExchangeRateStore {
  multi(): RatePipeline;
}

/** Token exchanges a minute from one source address: room for a fleet of agents behind one address. */
export const TOKEN_EXCHANGE_PER_ADDRESS_PER_MINUTE = 60;
/** Token exchanges a minute for one agent, counted only once its Passport's signature has verified. */
export const TOKEN_EXCHANGE_PER_AGENT_PER_MINUTE = 20;

/**
 * One fixed-minute counter of the token exchange. The OAuth token endpoint is outside the global rate limit (it
 * refreshes and polls often), so the exchange holds its own. A counter keyed on an agent is taken only after the
 * Passport's signature verified: a key read from an unverified token would let anyone exhaust another agent's.
 * Fails closed: a counter that cannot be read refuses the exchange (503).
 */
export async function takeTokenExchangeSlot(input: {
  redis: TokenExchangeRateStore;
  scope: 'address' | 'agent';
  subject: string;
  now?: Date;
}): Promise<void> {
  const limit =
    input.scope === 'address' ? TOKEN_EXCHANGE_PER_ADDRESS_PER_MINUTE : TOKEN_EXCHANGE_PER_AGENT_PER_MINUTE;
  const minute = Math.floor((input.now ?? new Date()).getTime() / 60_000);
  const key = `oauth_token_exchange:${input.scope}:${sha256(input.subject)}:${minute}`;
  let result: Array<[Error | null, unknown]> | null;
  try {
    result = await input.redis.multi().incr(key).expire(key, 120).exec();
  } catch {
    throw new StackError('The token exchange is temporarily unavailable', 'SERVICE_UNAVAILABLE', 503);
  }
  const count = Number(result?.[0]?.[1]);
  if (!Number.isFinite(count)) {
    throw new StackError('The token exchange is temporarily unavailable', 'SERVICE_UNAVAILABLE', 503);
  }
  if (count > limit) {
    throw new StackError('Too many token exchanges, try again in a minute', 'RATE_LIMITED', 429);
  }
}
