import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { CallToolRequestSchema, ListToolsRequestSchema, type CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import { MCP_SURFACE_DIRECTORY } from '@stack/shared';
import { createApiClient, type ForwardedClientHeader } from './api-client.js';
import type { AgentPassportSource } from './agent-passport-source.js';
import { DIRECTORY_MONEY_TOOLS, directoryHidesAgentCredentials, directoryHidesMoneyTools, type DirectoryClientKind } from './directory-policy.js';
import { CHAT_CONFIRMATION_TIMEOUT_MS, Elicitor, type ChatConfirmationOptions } from './elicitation.js';
import { tidyRefusal } from './tool-arguments.js';
import { runInSession, sessionTools, toolCatalogueFor, type SessionBinding, type SharedRegisteredTool, type ToolCatalogue } from './tool-catalogue.js';
import { createToolCallRunner, type ResultHandoff } from './tool-call.js';
import { confirmGovernance, ElicitationConfirmer, type ConfirmerFactory } from './governance-confirm.js';
import type { McpProfile } from './tool-annotations.js';
import type { ToolContext } from './tools/context.js';
import { LOAD_TOOLS_TOOL, ToolSetController } from './exposure.js';
import {
  ENGINE_TOOL_MODULES,
  orderedToolModules,
  type McpToolModule,
} from './modules.js';

type ToolCallHandler = (request: unknown, extra: unknown) => Promise<CallToolResult>;

/**
 * Put the refusals the SDK words itself into words a caller can act on, for every tool: a tool the session does not list
 * says whose tool it is or which piece it needs (the SDK says "Tool X disabled"), and a refused argument loses the SDK's
 * own wrapper (the argument check words the refusal itself, `tool-arguments.ts`). The SDK keeps its handler for
 * `tools/call` in a table it does not expose, so it is read from there once and wrapped through the public setter.
 */
function wordRefusals(mcp: McpServer, toolSet: ToolSetController | undefined, binding: SessionBinding, paymentRefusal: string | undefined): void {
  const sdk = mcp as unknown as { _registeredTools: Record<string, { enabled: boolean }> };
  const handlers = (mcp.server as unknown as { _requestHandlers?: Map<string, ToolCallHandler> })._requestHandlers;
  const original = handlers?.get('tools/call');
  // No tool registered: the SDK installed no handler and there is nothing to word.
  if (!original) return;
  const refused = (text: string): CallToolResult => ({ isError: true, content: [{ type: 'text', text }] });
  mcp.server.setRequestHandler(CallToolRequestSchema, async (request, extra) => {
    const name = request.params.name;
    const registered = sdk._registeredTools[name];
    // A tool that moves money, asked for where none is served: say so, and where it is, rather than "unknown tool".
    if (!registered && paymentRefusal && DIRECTORY_MONEY_TOOLS.includes(name)) return refused(paymentRefusal);
    // A tool of a group that is off is switched on for the call (the group only decides what is listed, the API authorises the
    // call); a tool the rules never list stays refused, in words.
    if (registered && !registered.enabled && toolSet?.switchOnForCall(name)) {
      // Listed now: fall through and run it.
    } else if (registered && !registered.enabled) {
      return refused(toolSet?.unlistedReason(name) ?? `${name} is not available in this session.`);
    }
    // Every shared handler the call reaches runs for this session: its API client, its confirmations, its deadlines.
    const result = await runInSession(binding, () => original(request, extra));
    const first = result?.isError ? result.content?.[0] : undefined;
    if (first && first.type === 'text') {
      const tidy = tidyRefusal(first.text);
      if (tidy !== first.text) return { ...result, content: [{ ...first, text: tidy }, ...result.content.slice(1)] };
    }
    return result;
  });
}

/**
 * Give the session's server the shared tools. Each of the session's registered tools inherits the shared registration
 * and owns whether it is listed; the SDK's own handlers then list and call them as they would tools registered here, and
 * the list is the one converted once for the whole process instead of converted again on every `tools/list`.
 * The SDK keeps its registered tools in a table it does not expose, so it is set through that table, as `wordRefusals`
 * reads the SDK's handler table; the tests list and call through the real protocol and pin each answer.
 */
function installTools(mcp: McpServer, catalogue: ToolCatalogue, tools: Record<string, SharedRegisteredTool>): void {
  const internals = mcp as unknown as { _registeredTools: Record<string, SharedRegisteredTool>; setToolRequestHandlers(): void };
  internals._registeredTools = tools;
  internals.setToolRequestHandlers();
  mcp.server.setRequestHandler(ListToolsRequestSchema, () => ({
    tools: catalogue.tools.filter((tool) => tools[tool.name]!.enabled).map((tool) => tool.definition),
  }));
}

/**
 * Create the STACK MCP server instance with all tools registered.
 * The server is transport-agnostic — callers connect it to Streamable HTTP or stdio.
 *
 * @param apiBaseUrl - Base URL of the STACK API (e.g. http://localhost:3000)
 * @param apiKey - The session's credential, or a function that returns it on each API call (the hosted transport moves a
 *   session to its agent's renewed Passport)
 * @param opts - Session context.
 *   `modules` is the set of tool groups to register; it defaults to the engine's
 *   (`ENGINE_TOOL_MODULES`), so a server built with no options can never
 *   register a hosted tool. A deployment that serves more passes its own list;
 *   the order of `tools/list` is the order of the modules' `order`.
 *   `isPlatformStaff` gates the platform-staff-only `stack_repo_*`
 *   introspection tools (a module marked `staffOnly`): they are registered ONLY
 *   when true, so a non-staff session's `tools/list` never advertises them (and
 *   `tools/call` returns tool-not-found). Fail-closed: omit / false → tools not
 *   registered.
 *   `profile` selects the tool set. 'standard' (default) is the full
 *   catalog served at /mcp. 'directory' is the subset served at /directory
 *   for the Claude and ChatGPT connector directories: it never registers the
 *   tools in DIRECTORY_EXCLUDED_TOOLS (the staff-only ones), serves the rest
 *   as the standard profile does (a `passport_token` parameter included) and,
 *   unless `directoryClient` is 'other', never registers the money tools
 *   (`directory-policy.ts`). Every API call of a directory session carries
 *   `MCP_SURFACE_HEADER`, so the API holds a money action for a person's
 *   approval on every call, whatever the account's trust switch says.
 *   Every tool in both profiles carries a title and explicit readOnlyHint,
 *   destructiveHint and openWorldHint annotations, from the module that
 *   registers it (`annotations`), and a module names the tools the directory
 *   profile leaves out (`directoryExcluded`).
 *   `chat` is what the transport knows about the session, for the person's
 *   confirmation of a governance approval: asked of the person, never the
 *   model. The engine opens the approval page in the person's browser when the
 *   client can show one, and every other approval falls back to its approval
 *   link. `confirmer` builds a deployment's own confirmation for the session
 *   instead (STACK's hosted deployment asks in the chat and relays the answer
 *   with an attestation only this server can sign).
 *   `toolSet` decides which of the registered tools the session lists (who is connected and
 *   which account pieces are on: exposure.ts). Every tool is registered either way; one that is
 *   not listed is disabled, so `tools/list` leaves it out and `tools/call` refuses it. Absent:
 *   every tool is listed, as for the SDK, the CLI and a server built with no options. It applies
 *   to both profiles; the directory profile is narrowed further by `directoryClient`.
 *   `resultHandoff` saves a tool result that is too large for one call (`TOOL_RESULT_MAX_BYTES`) and answers with the words
 *   that replace it; without one such a result is refused in words. Either way the session carries on. Every call is also
 *   given the deadline of its tool (`toolDeadlineMs`): past it that call alone is answered with an error.
 *   `wakeNotifications` declares the `logging` capability, which is how a wake-up
 *   reaches an agent's open session (a `notifications/message` from logger
 *   `stack.wake`). Only the transport asks for it, and only for an agent's own session.
 *   `instructions` is the text the server gives a client at initialize. Absent: none, as for the engine.
 *   `agentPassports` obtains the Passport of an account's agent for a directory session that is never asked for one
 *   (`directoryHidesAgentCredentials`). Absent: such a session does not list the tools that need one.
 *   `paymentRefusal` is what a directory session that lists no money tool answers when one is called anyway. Absent: an
 *   unknown tool.
 *   `forwardedClient` returns the `x-stack-forwarded-client` header value for the call being made, or undefined for none; the
 *   hosted transport signs the end client's address with it. Absent: no call carries the header.
 */
export function createStackMcpServer(
  apiBaseUrl: string,
  apiKey: string | (() => string),
  opts: {
    isPlatformStaff?: boolean;
    profile?: McpProfile;
    /**
     * Which client a directory session's OAuth client is (`directoryClientKindOf`). Only 'other' lists the money tools;
     * ChatGPT, and a client that could not be identified, never do. Absent is 'unknown': fail closed. The standard
     * profile ignores it.
     */
    directoryClient?: DirectoryClientKind;
    chat?: ChatConfirmationOptions;
    wakeNotifications?: boolean;
    modules?: readonly McpToolModule[];
    confirmer?: ConfirmerFactory;
    toolSet?: ToolSetController;
    resultHandoff?: ResultHandoff;
    instructions?: string;
    paymentRefusal?: string;
    agentPassports?: AgentPassportSource;
    forwardedClient?: ForwardedClientHeader;
  } = {},
) {
  const profile: McpProfile = opts.profile ?? 'standard';
  if (profile !== 'standard' && profile !== 'directory') {
    throw new Error('Unknown MCP profile');
  }
  const moduleList = opts.modules ?? ENGINE_TOOL_MODULES;
  // Which of the registered tools the session lists, by who is connected and which pieces are on: both profiles. What the
  // directory profile never registers (the staff-only tools, the money tools of a client that may not have them) is not
  // here at all, so no tool set can list it.
  const toolSet = opts.toolSet;
  const mcp = new McpServer(
    {
      name: 'stack',
      version: '0.1.0',
    },
    opts.wakeNotifications || opts.instructions
      ? {
        ...(opts.wakeNotifications ? { capabilities: { logging: {} } } : {}),
        ...(opts.instructions ? { instructions: opts.instructions } : {}),
      }
      : undefined,
  );
  toolSet?.bind(mcp);
  // How many confirmations asked of the person are open on this session: a call waiting on the person is not timed.
  let pendingConfirmations = 0;
  let lastConfirmationEndedAt = 0;
  const chatOptions: ChatConfirmationOptions = {
    ...(opts.chat ?? {}),
    onElicitationPending: (delta) => {
      pendingConfirmations = Math.max(0, pendingConfirmations + delta);
      if (pendingConfirmations === 0) lastConfirmationEndedAt = Date.now();
      opts.chat?.onElicitationPending?.(delta);
    },
  };
  const elicitor = new Elicitor(mcp, chatOptions);

  // Only a session that is never asked for an agent's Passport has one obtained for it.
  const agentPassports = profile === 'directory' && directoryHidesAgentCredentials(opts.directoryClient ?? 'unknown') ? opts.agentPassports : undefined;
  const api = createApiClient(apiBaseUrl, apiKey, {
    ...(profile === 'directory' ? { surface: MCP_SURFACE_DIRECTORY } : {}),
    ...(opts.forwardedClient ? { forwardedClient: opts.forwardedClient } : {}),
    ...(agentPassports ? { passportRefused: (token: string) => agentPassports.refused(token) } : {}),
    confirmApproval: (approvalId, approvalUrl, plainApi) => {
      const engine = new ElicitationConfirmer(elicitor, plainApi);
      const confirmer = opts.confirmer
        ? opts.confirmer({ mcp, elicitor, api: plainApi, options: chatOptions, engine })
        : engine;
      return confirmGovernance(confirmer, plainApi, approvalId, approvalUrl);
    },
  });
  // A directory session's handlers know its client: a client that cannot be identified is named `unknown`, never left out.
  const ctx: ToolContext = profile === 'directory' ? { ...api, directoryClient: opts.directoryClient ?? 'unknown' } : api;

  // Every call is timed by its tool's own deadline and its result kept to what one call can carry.
  const runToolCall = createToolCallRunner({
    pendingConfirmations: () => pendingConfirmations,
    lastConfirmationEndedAt: () => lastConfirmationEndedAt,
    confirmationTimeoutMs: chatOptions.timeoutMs ?? CHAT_CONFIRMATION_TIMEOUT_MS,
    api: ctx.api,
    ...(opts.resultHandoff ? { handoff: opts.resultHandoff } : {}),
  });

  // The tools are built once per process for this tool set (`tool-catalogue.ts`) and shared; the session adds its own
  // list of which are enabled, and its own binding, which every shared handler reaches the session's API client through.
  const catalogue = toolCatalogueFor(moduleList, profile, opts.isPlatformStaff === true, opts.directoryClient, agentPassports !== undefined);
  const tools = sessionTools(catalogue);
  for (const shared of catalogue.tools) toolSet?.attach(shared.name, tools[shared.name]!, shared.exposure);
  // The tool that loads groups is for a session whose tools are loaded by group, and for no other (the SDK's and the CLI's
  // view of every tool has no use for it).
  const loader = tools[LOAD_TOOLS_TOOL];
  if (loader && !toolSet) loader.enabled = false;
  const binding: SessionBinding = {
    api: ctx.api,
    apiRaw: ctx.apiRaw,
    ...(toolSet?.loadsGroups ? { loadToolGroups: (groups: readonly string[]) => toolSet.loadGroups(groups) } : {}),
    ...(agentPassports
      ? {
        agentPassport: (accountId: string) =>
          agentPassports.passportFor({ apiBaseUrl, bearer: typeof apiKey === 'function' ? apiKey() : apiKey, api: ctx.api }, accountId),
      }
      : {}),
    runToolCall: runToolCall as SessionBinding['runToolCall'],
  };
  if (catalogue.tools.length > 0) installTools(mcp, catalogue, tools);
  // Resources are added after every tool: a resource is read with the caller's
  // own bearer, in both profiles, so it needs only what its route needs.
  for (const module of orderedToolModules(moduleList)) module.registerResources?.(mcp, ctx);

  const hidesMoney = profile === 'directory' && directoryHidesMoneyTools(opts.directoryClient);
  wordRefusals(mcp, toolSet, binding, hidesMoney ? opts.paymentRefusal : undefined);

  return mcp;
}

export {
  FORBIDDEN_DESCRIPTION_PATTERN,
  PRICE_IN_DESCRIPTION_PATTERN,
  hint,
  type McpProfile,
  type StackToolAnnotation,
} from './tool-annotations.js';
export type { AgentPassportSession, AgentPassportSource } from './agent-passport-source.js';
export {
  APPROVAL_SENTENCES,
  directoryApprovalSentence,
  TOOL_APPROVAL,
  toolsThatMoveMoney,
  type ApprovalKind,
  type ToolApprovalRow,
  type ToolClass,
} from './tool-approval.js';
export {
  CHATGPT_HIDDEN_TOOLS,
  DIRECTORY_MONEY_TOOLS,
  directoryClientKindOf,
  directoryListsEveryPiece,
  directoryHiddenToolsFor,
  directoryHidesAgentCredentials,
  directoryHidesMoneyTools,
  directoryRefusesMediaGeneration,
  type DirectoryClientKind,
} from './directory-policy.js';
export {
  annotationsOf,
  directoryApprovalOf,
  directoryDescriptionsOf,
  directoryExclusionsOf,
  DIRECTORY_EXCLUDED_TOOLS,
  ENGINE_TOOL_MODULES,
  orderedToolModules,
  TOOL_ANNOTATIONS,
  type McpServedBy,
  type McpToolModule,
} from './modules.js';
export {
  exposureOf,
  LOAD_ON_DEMAND_META,
  LOAD_TOOLS_TOOL,
  LOADER_GROUP,
  ToolSetController,
  type ModuleExposure,
  type ToolExposure,
  type ToolExposureRule,
  type ToolGroupPolicy,
  type ToolGroupsLoaded,
} from './exposure.js';
export { FORWARDED_CLIENT_HEADER, retryAfterSeconds, temporarilyUnavailableMessage } from './api-client.js';
export {
  LONGEST_TOOL_DEADLINE_SECONDS,
  TOOL_DEADLINE_MARGIN_SECONDS,
  TOOL_DEADLINE_SECONDS,
  TOOL_DEFAULT_DEADLINE_SECONDS,
  TOOL_PROGRESS_INTERVAL_MS,
  TOOL_RESULT_MAX_BYTES,
  toolDeadlineMs,
} from './tool-deadlines.js';
export type { ResultHandoff } from './tool-call.js';
export { CHAT_CONFIRMATION_TIMEOUT_MS, Elicitor, type ChatConfirmationOptions } from './elicitation.js';
export type { ApprovalDetail, ChatDecision } from './elicitation.js';
export {
  ElicitationConfirmer,
  type ConfirmationSession,
  type ConfirmerFactory,
  type ToolCallConfirmer,
} from './governance-confirm.js';
