import { isIP } from 'node:net';
import { StartupReasonError } from '@stack/shared';

/** The engine setting naming the proxies in front of the API whose `X-Forwarded-For` it believes. */
export const TRUSTED_PROXIES_SETTING = 'STACK_TRUSTED_PROXIES';

/** What Fastify's `trustProxy` takes from the setting: no proxy, a hop count, or the proxies' addresses and ranges. */
export type TrustedProxies = false | number | string[];

/** The largest hop count accepted: more proxies than this in front of one API is a typing slip, not a topology. */
const MAX_HOPS = 32;

/** The address ranges `proxy-addr` names itself, accepted beside literal addresses. */
const NAMED_RANGES = new Set(['loopback', 'linklocal', 'uniquelocal']);

export class TrustedProxiesError extends Error {
  constructor() {
    super(
      `${TRUSTED_PROXIES_SETTING} must be a hop count (a whole number from 1 to ${MAX_HOPS}) or a comma-separated list of `
      + 'IP addresses and CIDR ranges (or loopback, linklocal, uniquelocal); unset means no proxy is trusted',
    );
    this.name = 'TrustedProxiesError';
  }
}

function validEntry(entry: string): boolean {
  if (NAMED_RANGES.has(entry)) return true;
  const slash = entry.indexOf('/');
  if (slash === -1) return isIP(entry) !== 0;
  const address = entry.slice(0, slash);
  const prefix = entry.slice(slash + 1);
  const family = isIP(address);
  if (family === 0 || !/^\d{1,3}$/.test(prefix)) return false;
  return Number(prefix) <= (family === 4 ? 32 : 128);
}

/**
 * Reads `STACK_TRUSTED_PROXIES`. Unset or empty trusts no proxy, so `request.ip` is the socket's address and a caller
 * cannot choose its own by writing `X-Forwarded-For` (fail closed). A whole number is the count of proxies in front;
 * anything else is a comma-separated list of addresses and CIDR ranges. A value that is neither throws: guessing would
 * either trust callers or break every per-address limit.
 */
export function parseTrustedProxies(raw: string | undefined): TrustedProxies {
  const value = (raw ?? '').trim();
  if (value === '') return false;
  if (/^\d+$/.test(value)) {
    const hops = Number(value);
    if (hops < 1 || hops > MAX_HOPS) throw new TrustedProxiesError();
    return hops;
  }
  const entries = value.split(',').map((entry) => entry.trim());
  if (entries.some((entry) => !validEntry(entry))) throw new TrustedProxiesError();
  return entries;
}

/** Fastify's trust function: `i` counts the addresses from the socket's (0) back through `X-Forwarded-For`. */
export type TrustByHops = (address: string, i: number) => boolean;

/**
 * Fastify (5.12 and later) reads a numeric `trustProxy` as trusting nothing, since a hop count cannot tell the proxy
 * from a caller that reached the API directly. The setting's hop count is the operator's own statement that every
 * request comes through that many proxies, so it is given to Fastify as the function that trusts exactly those hops;
 * an install whose API can be reached any other way lists the proxies' addresses instead (`docs/self-managed/operations.md`).
 */
export function toFastifyTrust(trusted: TrustedProxies): false | string[] | TrustByHops {
  if (typeof trusted !== 'number') return trusted;
  const hops = trusted;
  return (_address: string, i: number) => i < hops;
}

/**
 * The `trustProxy` the API's server runs with. A deployment that states its client address (`ApiExtension.clientAddress`)
 * rewrites `X-Forwarded-For` to exactly that address before anything reads it, so the header is trusted as it always
 * was. The engine has no such rule and trusts only what `STACK_TRUSTED_PROXIES` names; an invalid value refuses the
 * boot with a fixed line that names the setting and never echoes its value.
 */
export function engineTrustProxy(
  clientAddress: unknown,
  raw: string | undefined = process.env[TRUSTED_PROXIES_SETTING],
): boolean | string[] | TrustByHops {
  if (clientAddress) return true;
  try {
    return toFastifyTrust(parseTrustedProxies(raw));
  } catch (error) {
    if (!(error instanceof TrustedProxiesError)) throw error;
    console.error('[server] STACK_TRUSTED_PROXIES is invalid: give a hop count or proxy addresses');
    throw new StartupReasonError({ configInvalid: TRUSTED_PROXIES_SETTING }, error.message);
  }
}
