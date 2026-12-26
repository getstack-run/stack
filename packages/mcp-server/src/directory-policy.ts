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
 * - OpenAI's app guidelines also forbid collecting a credential through the chat (4.2b) and tools that run operations
 *   they do not expose (6.2b). The same sessions never list `CHATGPT_HIDDEN_TOOLS` and are never asked for an agent's
 *   Passport: the server obtains the one a tool needs with the owner's own sign-in (`directoryHidesAgentCredentials`).
 */

import { toolsThatMoveMoney } from './tool-approval.js';

/**
 * Every tool that pays, buys, tops up or pays out: the tools of `tool-approval.ts` whose row
 * says `movesMoney`. Hidden from ChatGPT sessions; held for a person's approval, or approved by the customer on their
 * own device, as that table says, for every other directory session. Selling (payment links and checkout pages the
 * customer gets paid through, `stack_payments_*`), configuration (`stack_set_wallet_caps`) and metered use at the
 * provider's cost (texts, calls, model calls, workspace time, stored files) are not in it.
 */
export const DIRECTORY_MONEY_TOOLS: readonly string[] = toolsThatMoveMoney();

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

/**
 * The tools a ChatGPT session never lists besides the money tools, by OpenAI's app guidelines:
 *
 * - A credential or a one-time code as a model argument (4.2b): a Passport to renew, check or delegate from, and the
 *   code that proves a delivery address.
 * - A tool that runs operations it does not expose one by one (6.2b): a call through a connection to any of the
 *   service's endpoints, a service's own MCP tools, a paid tool provider's endpoints, any OpenRouter model, a skill.
 * - A tool that only an agent's own session may call (enrolling in a fleet, renewing a fleet Mission): a ChatGPT session is
 *   the owner's, so it would always be refused. And `stack_start_mission`, which answers with a new Passport's token in the
 *   chat: `stack_open_mission` and `stack_issue_passport` do the same for an owner.
 * - A tool whose name says something it no longer does: `stack_set_mission_making_allowance` only clears a limit that nothing
 *   reads any more.
 * - A tool that asks for a government identifier: `stack_submit_account_text_registration` takes a business's US tax number, and
 *   a home address and contact details with it, and charges a one-time fee.
 *
 * A tool that needs an agent's Passport is served without asking for it (`directoryHidesAgentCredentials`): the rule reads
 * the tool's arguments, so it holds for a tool added later.
 */
export const CHATGPT_HIDDEN_TOOLS: readonly string[] = [
  'stack_refresh_passport',
  'stack_verify_passport',
  'stack_delegate_passport',
  'stack_verify_delivery_method',
  'stack_proxy_request',
  'stack_service_tools',
  'stack_run_account_tool',
  'stack_discover_account_tools',
  'stack_inspect_account_tool',
  'stack_call_openrouter',
  'stack_invoke_skill',
  'stack_fleet_enrollment_challenge',
  'stack_enroll_fleet_agent',
  'stack_renew_mission',
  'stack_start_mission',
  'stack_set_mission_making_allowance',
  'stack_submit_account_text_registration',
];

/**
 * The tools a directory session of this kind of client never lists. Fail closed: only `other` lists the money tools and
 * the tools of `CHATGPT_HIDDEN_TOOLS`.
 */
export function directoryHiddenToolsFor(kind: DirectoryClientKind | undefined): ReadonlySet<string> {
  return kind === 'other' ? new Set() : new Set([...DIRECTORY_MONEY_TOOLS, ...CHATGPT_HIDDEN_TOOLS]);
}

/**
 * Whether a directory session of this kind of client lists the tools of every account piece, switched on or not
 * (`ToolSetController`, `everyPiece`). OpenAI scans the server signed in to one account and offers ChatGPT's users only the
 * tools that scan passed. A client that cannot be identified is treated as ChatGPT here as everywhere else.
 */
export function directoryListsEveryPiece(kind: DirectoryClientKind | undefined): boolean {
  return kind !== 'other';
}

/** Whether a directory session of this kind of client is served no tool that moves money. */
export function directoryHidesMoneyTools(kind: DirectoryClientKind | undefined): boolean {
  return kind !== 'other';
}

/**
 * Whether a directory session of this kind of client is never asked for an agent's Passport. In ChatGPT the person is
 * signed in as the owner, and OpenAI's guidelines (4.2b) do not let an app collect a credential through the chat, so
 * an optional `passport_token` is not offered (the tool acts as the owner), and for a tool that cannot run without one the
 * server obtains the Passport of the agent of the account the call names, with the owner's own sign-in and through the API
 * (`agent-passport-source.ts`); where a deployment gives it no way to, the tool is not listed. Claude's directory keeps both: a person there may hand a tool an agent's Passport to act as that agent.
 * Fail closed: only `other` is asked. `undefined` is a session outside the directory profile, which always is.
 */
export function directoryHidesAgentCredentials(kind: DirectoryClientKind | undefined): boolean {
  return kind !== undefined && kind !== 'other';
}

/**
 * Whether a directory session of this kind of client may not make images, video or speech with a model
 * (`stack_call_openrouter`). Claude's directory listing offers everything except AI generation of images, video and
 * audio. A ChatGPT session does not list the tool at all (`CHATGPT_HIDDEN_TOOLS`). Fail closed: only a client
 * positively identified as ChatGPT may, so Claude and a client that cannot be identified may not. `undefined` is a
 * session outside the directory profile, which is never limited.
 */
export function directoryRefusesMediaGeneration(kind: DirectoryClientKind | undefined): boolean {
  return kind !== undefined && kind !== 'chatgpt';
}
