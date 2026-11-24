import { MCP_SURFACE_DIRECTORY, MCP_SURFACE_HEADER, OAUTH_RESOURCE_MCP_DIRECTORY } from '@stack/shared';

/**
 * Whether a request comes from a connector-directory session (the MCP server's /directory endpoint, for the Claude and
 * ChatGPT directories).
 *
 * Anthropic's directory policy allows software that moves money only with a person's approval in the loop, so every
 * money action of such a session is held for one every time, whatever the account's trust switch says ("Trust my
 * agents" does not skip it). Two signs say it, and either is enough:
 *
 * - the bearer is a token granted for the directory resource (its signed `resource` claim), and
 * - the request carries the MCP server's surface header. A call that has to be made as the account's agent (a wallet
 *   payment) is sent with the agent's Passport as the bearer, so the bearer cannot say where it came from: the MCP
 *   server marks every call of a directory session instead.
 *
 * The header is not authenticated, and does not need to be: it can only make a request ask for a person's approval, so
 * a caller who sets it on its own calls makes itself ask, and one who leaves it off is not on the directory's surface
 * (the standard profile, which never sends it, keeps the trust switch).
 */
export function isDirectorySurface(request: {
  oauthResource?: string | undefined;
  headers: Record<string, string | string[] | undefined>;
}): boolean {
  if (request.oauthResource === OAUTH_RESOURCE_MCP_DIRECTORY) return true;
  const header = request.headers[MCP_SURFACE_HEADER];
  const value = Array.isArray(header) ? header[0] : header;
  return typeof value === 'string' && value.trim().toLowerCase() === MCP_SURFACE_DIRECTORY;
}
