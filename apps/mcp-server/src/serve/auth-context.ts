import { FORWARDED_CLIENT_HEADER, retryAfterSeconds } from '@stack/mcp-server';
import type { AuthContext } from './types.js';

/** The pause before the one new try of a check whose connection broke before any answer. */
const AUTH_RETRY_DELAY_MS = 250;
/** Statuses that say the API could not answer. */
const UNAVAILABLE_STATUSES: ReadonlySet<number> = new Set([500, 502, 503, 504]);
/**
 * The two a proxy answers while an API machine is restarting (a rolling deploy): the check is asked once more, on a new
 * connection the platform may route to another machine. A 500 is the API itself failing and a 504 is the API too slow,
 * so neither is asked again.
 */
const PROXY_RESTART_STATUSES: ReadonlySet<number> = new Set([502, 503]);
/** A wait the API names that is longer than this is passed to the caller, never retried against. */
const MAX_RETRIED_WAIT_SECONDS = 2;

export interface AuthContextOptions {
  /** Where one fixed-code line per failed check goes: never the bearer, the address or any part of an answer. */
  logger?: Pick<Console, 'error'> & Partial<Pick<Console, 'warn'>>;
  retryDelayMs?: number;
}

type Attempt =
  | { kind: 'response'; response: Response }
  | { kind: 'failed'; code: 'timeout' | 'network' };

/**
 * Validate the bearer before the MCP server registers any tools.
 *
 * A 401 or 403 means that the credential cannot authorize this session.
 * An upstream or malformed response means that STACK cannot prove the
 * credential valid. That path returns 503 so a server fault never starts a
 * new login ceremony or gets mislabeled as a bad user credential. It carries
 * the wait the API named (its Retry-After header or retry_after_seconds, else
 * 5 seconds, clamped to 1 through 300) so the 503 can say when to retry.
 *
 * The check is a read, asked once, and once more only when the first try says nothing about the credential and costs
 * the API nothing to repeat: the connection broke before any answer came, or the proxy answered 502 or 503 (an API
 * machine restarting in a rolling deploy) without naming a wait longer than two seconds. An API that is slow or failing
 * is never asked twice: no answer in time, a 500, a 504, and a 502 or 503 that names a longer wait end the check as 503
 * at once, because a second try against an API that is struggling doubles the load it is struggling with.
 * Every failed check logs one fixed code, never the bearer or any part of an answer.
 *
 * `forwardedClient` is the signed `x-stack-forwarded-client` value naming the end client this call is made for, when
 * there is one, so the API's request allowance counts that client and not this server's address.
 */
export async function resolveAuthContext(
  apiUrl: string,
  apiKey: string,
  fetchImpl: typeof fetch,
  timeoutMs: number,
  forwardedClient?: string,
  options: AuthContextOptions = {},
): Promise<AuthContext> {
  const { logger, retryDelayMs = AUTH_RETRY_DELAY_MS } = options;

  const ask = async (): Promise<Attempt> => {
    try {
      const response = await fetchImpl(`${apiUrl}/v1/auth/context`, {
        headers: { Authorization: `Bearer ${apiKey}`, ...(forwardedClient ? { [FORWARDED_CLIENT_HEADER]: forwardedClient } : {}) },
        signal: AbortSignal.timeout(timeoutMs),
      });
      return { kind: 'response', response };
    } catch (error) {
      return { kind: 'failed', code: error instanceof Error && error.name === 'TimeoutError' ? 'timeout' : 'network' };
    }
  };

  const first = await ask();
  if (first.kind === 'failed') {
    // No answer in time: the API is slow, and is not asked again.
    if (first.code === 'timeout') {
      logger?.error('MCP auth check failed: timeout');
      return unavailable();
    }
    return afterBrokenConnection();
  }
  if (!UNAVAILABLE_STATUSES.has(first.response.status)) return interpret(first.response);

  const failure = await unavailableOf(first.response);
  const code = failureCode(first.response.status);
  if (!PROXY_RESTART_STATUSES.has(first.response.status) || failure.namedLongWait) {
    logger?.error(`MCP auth check failed: ${code}`);
    return unavailable(failure.seconds);
  }
  return afterBrokenConnection(code);

  async function afterBrokenConnection(firstCode: string = 'network'): Promise<AuthContext> {
    await new Promise<void>((resolve) => setTimeout(resolve, retryDelayMs));
    const second = await ask();
    if (second.kind === 'failed') {
      logger?.error(`MCP auth check failed: ${second.code} after retry`);
      return unavailable();
    }
    if (UNAVAILABLE_STATUSES.has(second.response.status)) {
      const again = await unavailableOf(second.response);
      logger?.error(`MCP auth check failed: ${failureCode(second.response.status)} after retry`);
      return unavailable(again.seconds);
    }
    logger?.warn?.(`MCP auth check recovered on retry: ${firstCode}`);
    return interpret(second.response);
  }
}

function failureCode(status: number): string {
  return status === 503 ? 'upstream_unavailable' : 'upstream_error';
}

/** The wait a failed answer names (header or body, else the default) and whether it is one worth retrying against. */
async function unavailableOf(response: Response): Promise<{ seconds: number; namedLongWait: boolean }> {
  const header = response.headers.get('retry-after');
  const body: unknown = await response.json().catch(() => undefined);
  const seconds = retryAfterSeconds(header, body);
  const bodyWait = (body as { error?: { details?: { retry_after_seconds?: unknown } } } | null | undefined)?.error?.details?.retry_after_seconds;
  const named = header !== null || bodyWait !== undefined;
  return { seconds, namedLongWait: named && seconds > MAX_RETRIED_WAIT_SECONDS };
}

async function interpret(response: Response): Promise<AuthContext> {
  if (response.status === 401 || response.status === 403) {
    return { status: 'invalid' };
  }
  if (response.status === 402) {
    // A good credential on an account with no platform subscription: the same 402 the API gives, not a fault.
    return { status: 'subscription_required', body: await response.json().catch(() => undefined) };
  }
  if (response.status === 429) {
    // The allowance of the caller's address is used up. Not an outage: the caller slows down for the wait the API named.
    const body: unknown = await response.json().catch(() => undefined);
    return { status: 'rate_limited', retryAfterSeconds: retryAfterSeconds(response.headers.get('retry-after'), body) };
  }
  if (!response.ok) {
    let body: unknown;
    try {
      body = await response.json();
    } catch {
      body = undefined;
    }
    return unavailable(retryAfterSeconds(response.headers.get('retry-after'), body));
  }

  try {
    const context = (await response.json()) as {
      principal?: { type?: unknown; id?: unknown };
      is_platform_staff?: unknown;
      oauth_resource?: unknown;
      oauth_client_id?: unknown;
      passport?: unknown;
    };
    const principalType = context.principal?.type;
    const principalId = context.principal?.id;
    if (
      (principalType !== 'operator' && principalType !== 'member' && principalType !== 'agent')
      || typeof principalId !== 'string'
      || principalId.length === 0
      || typeof context.is_platform_staff !== 'boolean'
      || (context.oauth_resource !== undefined && typeof context.oauth_resource !== 'string')
    ) {
      return unavailable();
    }
    return {
      status: 'valid',
      principalFingerprint: `${principalType}:${principalId}`,
      isPlatformStaff: context.is_platform_staff,
      ...(typeof context.oauth_resource === 'string' ? { oauthResource: context.oauth_resource } : {}),
      ...(typeof context.oauth_client_id === 'string' ? { oauthClientId: context.oauth_client_id } : {}),
      ...(principalType === 'agent' ? passportOf(context.passport) : {}),
    };
  } catch {
    return unavailable();
  }
}

/**
 * The Passport an agent sent, as the API describes it: its Missions and whether it carries a platform intent. One that is
 * missing or malformed is left out, so the session it opens can never move to another bearer (fail closed): it is refused
 * as before.
 */
function passportOf(value: unknown): { passport: { missionIds: readonly string[]; platformIntent: boolean } } | Record<string, never> {
  if (typeof value !== 'object' || value === null) return {};
  const { mission_ids: missionIds, platform_intent: platformIntent } = value as { mission_ids?: unknown; platform_intent?: unknown };
  if (!Array.isArray(missionIds) || !missionIds.every((id) => typeof id === 'string' && id.length > 0)) return {};
  if (typeof platformIntent !== 'boolean') return {};
  return { passport: { missionIds: [...new Set(missionIds as string[])].sort(), platformIntent } };
}

function unavailable(seconds: number = retryAfterSeconds(null)): AuthContext {
  return { status: 'unavailable', retryAfterSeconds: seconds };
}
