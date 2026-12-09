import { RequestTimeoutError } from './errors.js';
export { RequestTimeoutError } from './errors.js';

/** How long a request to STACK may take when neither the client (`ClientOptions.timeoutMs`) nor the call sets a limit. */
export const DEFAULT_TIMEOUT_MS = 30_000;

/**
 * The limit, when none is set, for the calls STACK holds open while the work they ask for is done: a model's answer, a phone
 * call or meeting turn that waits for what the other side says (up to 60 s), a workspace command (120 s unless the call says
 * otherwise), a browser action, a tool run, a call through the credential proxy to another service. Thirty seconds would cut
 * those off while they were working as intended; ten minutes still ends a call that hangs.
 */
export const LONG_REQUEST_TIMEOUT_MS = 10 * 60_000;

const LONG_HELD_PATHS: readonly RegExp[] = [
  /^\/v1\/llm\//,
  /^\/v1\/accounts\/[^/]+\/calls(\/[^/]+\/(answer|say|keys|voice))?$/,
  /^\/v1\/accounts\/[^/]+\/meetings(\/[^/]+\/(say|chat))?$/,
  /^\/v1\/accounts\/[^/]+\/workspaces\//,
  /^\/v1\/accounts\/[^/]+\/browser\//,
  /^\/v1\/accounts\/[^/]+\/tools\/(discover|inspect|run)$/,
  /^\/v1\/proxy$/,
  /^\/v1\/services\/[^/]+\/mcp/,
];

/** The limit of a request to `pathname` when neither the client nor the call sets one. */
export function defaultTimeoutFor(pathname: string): number {
  return LONG_HELD_PATHS.some((pattern) => pattern.test(pathname)) ? LONG_REQUEST_TIMEOUT_MS : DEFAULT_TIMEOUT_MS;
}

/** A path for an error message: the URL's path only, never its query (which can carry a name or a token). */
function pathOf(url: string): string {
  try {
    return new URL(url).pathname;
  } catch {
    return '(request)';
  }
}

/**
 * Runs `work` with a signal that aborts it after `timeoutMs` (`0` or `undefined`: no limit), turning that abort into a
 * `RequestTimeoutError` that names the method and path. The limit covers everything `work` awaits, so a `work` that reads the
 * body is limited as a whole; a caller that hands a stream on returns the `Response` from `work` and reads it outside.
 */
export async function withTimeout<T>(
  method: string,
  url: string,
  timeoutMs: number | undefined,
  work: (signal: AbortSignal | undefined) => Promise<T>,
): Promise<T> {
  if (timeoutMs === undefined || timeoutMs <= 0) return work(undefined);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await work(controller.signal);
  } catch (error) {
    if (controller.signal.aborted) throw new RequestTimeoutError(method, pathOf(url), timeoutMs);
    throw error;
  } finally {
    clearTimeout(timer);
  }
}

/** One `fetch` with the default limit, for the SDK's requests outside `HttpClient` (enrollment, the browser sign-in). */
export function fetchWithTimeout(url: string, init: RequestInit = {}, timeoutMs: number = DEFAULT_TIMEOUT_MS): Promise<Response> {
  return withTimeout(init.method ?? 'GET', url, timeoutMs, (signal) => fetch(url, signal ? { ...init, signal } : init));
}
