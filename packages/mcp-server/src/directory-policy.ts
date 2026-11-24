/**
 * What the directory profile (served at /directory, for the Claude and ChatGPT connector directories) serves.
 *
 * It serves every tool the standard profile does, except the staff-only ones (a module's `directoryExcluded`, which
 * only the repo group sets) and, for a client that is not positively identified as one that may move money, the tools
 * in `DIRECTORY_MONEY_TOOLS`. The two directories' rules differ:
 *
 * - Anthropic's Software Directory Policy (4.A) allows software that transfers money or executes financial
 *   transactions only with human-in-the-loop safeguards. A money action from any /directory session is therefore held
 *   for a person's approval every time, whatever the account's trust switch says (`apps/api/src/lib/directory-surface.ts`
 *   in the API; the MCP server marks every API call of a directory session with `MCP_SURFACE_HEADER`).
 * - OpenAI's publisher attestation says the app does not initiate or execute money transfers, crypto transfers or
 *   investment trades on behalf of users. A session whose OAuth client is ChatGPT, or whose client cannot be
 *   identified, never lists the money tools and cannot call them.
 */

/**
 * Every tool whose purpose is to pay, buy, top up or move money or crypto. Hidden from ChatGPT sessions; held for a
 * person's approval on every call from every other directory session. Selling (payment links and checkout pages the
 * customer gets paid through, `stack_payments_*`) and configuration (`stack_set_wallet_caps`) are not in it.
 */
export const DIRECTORY_MONEY_TOOLS: readonly string[] = [
  // A payment from the agent account's own USDC wallet.
  'stack_request_wallet_payment',
  // The customer's card: starting a checkout on a merchant page and reporting how it ended.
  'stack_browser_checkout',
  'stack_report_purchase_result',
  // Adding to the STACK wallet by card.
  'stack_start_wallet_top_up',
  // Opening and topping up a RentAHuman account, both steps, paid in USDC from the agent's wallet.
  'stack_join_rentahuman',
  'stack_join_rentahuman_complete',
  'stack_fund_rentahuman',
  'stack_fund_rentahuman_complete',
  // Ordering from the customer's own print supplier account, which then charges the customer.
  'stack_order_making',
  'stack_place_making_order',
];

/** Who is on the other side of a directory session's OAuth client. */
export type DirectoryClientKind = 'chatgpt' | 'other' | 'unknown';

/** The hosts whose client metadata documents name OpenAI's ChatGPT as the client. */
const CHATGPT_CLIENT_HOSTS: readonly string[] = ['chatgpt.com', 'openai.com'];

/**
 * Which kind of client an OAuth client id names. A client id that is an https URL is a client metadata document the
 * authorization server fetched from that host and checked names itself, so its host is the client's own: a host of
 * ChatGPT is `chatgpt`, any other https host is `other`. Anything else (no client id, an id from dynamic registration,
 * which says nothing about who registered it, a URL that does not parse) is `unknown`, and `unknown` is treated as
 * ChatGPT: the money tools are listed only for a client positively identified as another one.
 */
export function directoryClientKindOf(clientId: string | undefined): DirectoryClientKind {
  if (!clientId) return 'unknown';
  let url: URL;
  try {
    url = new URL(clientId);
  } catch {
    return 'unknown';
  }
  if (url.protocol !== 'https:' || url.hostname === '') return 'unknown';
  const host = url.hostname.toLowerCase();
  if (CHATGPT_CLIENT_HOSTS.some((chatgpt) => host === chatgpt || host.endsWith(`.${chatgpt}`))) return 'chatgpt';
  return 'other';
}

/** The tools a directory session of this kind of client never lists. Fail closed: only `other` lists the money tools. */
export function directoryHiddenToolsFor(kind: DirectoryClientKind | undefined): ReadonlySet<string> {
  return kind === 'other' ? new Set() : new Set(DIRECTORY_MONEY_TOOLS);
}

/**
 * Whether a directory session of this kind of client may not make images, video or speech with a model
 * (`stack_call_openrouter`). Claude's directory listing offers everything except AI generation of images, video and
 * audio; ChatGPT's offers it. Fail closed: only a client positively identified as ChatGPT may, so Claude and a client
 * that cannot be identified may not. `undefined` is a session outside the directory profile, which is never limited.
 */
export function directoryRefusesMediaGeneration(kind: DirectoryClientKind | undefined): boolean {
  return kind !== undefined && kind !== 'chatgpt';
}
