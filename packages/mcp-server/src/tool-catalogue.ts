import { AsyncLocalStorage } from 'node:async_hooks';
import { McpServer, type ToolCallback } from '@modelcontextprotocol/sdk/server/mcp.js';
import { normalizeObjectSchema } from '@modelcontextprotocol/sdk/server/zod-compat.js';
import type { Tool } from '@modelcontextprotocol/sdk/types.js';
import type { z } from 'zod';
import { zodToJsonSchema } from '@stack/shared';
import type { ApiFn, ApiRawFn } from './api-client.js';
import { directoryHidesAgentCredentials, directoryHiddenToolsFor, type DirectoryClientKind } from './directory-policy.js';
import { exposureOf, LOAD_ON_DEMAND_META, type ToolExposure, type ToolGroupsLoaded } from './exposure.js';
import {
  annotationsOf,
  directoryApprovalOf,
  directoryDescriptionsOf,
  directoryExclusionsOf,
  orderedToolModules,
  type McpToolModule,
} from './modules.js';
import type { McpProfile, StackToolAnnotation } from './tool-annotations.js';
import { directoryApprovalSentence } from './tool-approval.js';
import { toolInputSchema } from './tool-arguments.js';
import type { ToolContext, ToolRegistrar, ToolRegistrationOptions } from './tools/context.js';
import { CONTROLS_FEATURE_SENTENCE, CONTROLS_FEATURE_SENTENCE_CHATGPT } from './tools/shared.js';

/**
 * The tools of a server, built once per process for each tool set and shared by every session of it.
 *
 * Registering the whole catalogue (about 410 tools: a title, annotations, an argument schema and a handler each) cost
 * about 65 ms and three quarters of a megabyte for every session that opened, and every `tools/list` converted every
 * schema to JSON Schema again. Neither depends on the session: the title, the text and the arguments of a tool are the
 * same for every session of a tool set, and what is the session's own (its bearer, its API client, its confirmations,
 * the tools it lists) is either read when a call runs or kept per session by the server that holds the catalogue.
 *
 * A tool set is what the registered tools depend on: the modules, the profile, whether the session is platform staff
 * (the staff-only modules register for it alone) and, on the directory profile, the kind of client (which hides the
 * money tools and decides whether a media tool refuses). Anything else about a session leaves the tools as they are.
 */

/** What a tool call runs with: the session's own, made by `createStackMcpServer` for each session. */
export interface SessionBinding {
  api: ApiFn;
  apiRaw: ApiRawFn;
  /** Switches tool groups on for this session; absent when the session's tools are not loaded by group. */
  loadToolGroups?: (groups: readonly string[]) => ToolGroupsLoaded;
  /**
   * The Passport of an account's agent, for a session that is never asked for one: obtained by the server with the session's
   * own credential (`AgentPassportSource`). Absent: the session's tool set lists no tool that needs it.
   */
  agentPassport?: (accountId: string) => Promise<string>;
  /** Runs one tool call under its deadline and result limit, for this session. */
  runToolCall(name: string, args: unknown, extra: unknown, cb: (args: unknown, extra: unknown) => unknown): Promise<unknown>;
}

const calling = new AsyncLocalStorage<SessionBinding>();

/** Runs `run` with `binding` as the session every shared handler it reaches belongs to. */
export function runInSession<T>(binding: SessionBinding, run: () => T): T {
  return calling.run(binding, run);
}

/** The session the running call belongs to. A handler reached from outside a call has none, and is refused. */
function currentSession(): SessionBinding {
  const session = calling.getStore();
  if (!session) throw new Error('A tool ran outside the session that called it');
  return session;
}

/** What a registered tool is as the SDK holds it; a session's own copy of it inherits all of this and owns `enabled`. */
export type SharedRegisteredTool = { enabled: boolean };

interface SharedTool {
  name: string;
  exposure: ToolExposure;
  /** The SDK's own registration of the tool, shared: a session never changes it. */
  registered: SharedRegisteredTool;
  /** The definition `tools/list` answers with, converted once. */
  definition: Tool;
}

export interface ToolCatalogue {
  /** In registration order, which is the order `tools/list` returns. */
  tools: readonly SharedTool[];
}

/**
 * The argument schema each tool registers with, built once per process and shared by every session's server. A tool's
 * schema is the same for every session of a profile: what is the session's own (the bearer, the operator, the state) lives
 * in the handler, never in the schema. A Zod object carries dozens of bound methods and a schema per argument, so a copy
 * per session cost megabytes of heap for the whole catalogue; one shared copy costs it once. Keyed by the module that
 * registers the tool, then by the profile, the shape variant (a directory session that is never asked for an agent's
 * Passport registers a shape without `passport_token`) and the tool's name.
 */
const SHARED_INPUT_SCHEMAS = new WeakMap<McpToolModule, Map<string, z.ZodTypeAny>>();

/**
 * A plain function on purpose, called with the raw shape as an argument: were the shape a variable that a closure of the
 * registrar captures, the tool's handler would share that closure's scope and keep every session's copy of the shape alive.
 */
function sharedInputSchema(
  owner: McpToolModule | undefined,
  profile: McpProfile,
  variant: string,
  name: string,
  shape: z.ZodRawShape,
  refuseUnknownArguments: string | undefined,
): z.ZodTypeAny | z.ZodRawShape {
  // A tool with no arguments keeps its empty shape, which the SDK lists as a plain empty object. It costs nothing per
  // session, and a Zod object here would add `additionalProperties: false` to the published tool list.
  if (!refuseUnknownArguments && Object.keys(shape).length === 0) return shape;
  const build = () => toolInputSchema(name, shape, refuseUnknownArguments);
  if (!owner) return build();
  let byName = SHARED_INPUT_SCHEMAS.get(owner);
  if (!byName) {
    byName = new Map();
    SHARED_INPUT_SCHEMAS.set(owner, byName);
  }
  const key = `${profile}:${variant}:${name}`;
  let schema = byName.get(key);
  if (!schema) {
    schema = build();
    byName.set(key, schema);
  }
  return schema;
}

/** The shape without its `passport_token`, for a session that is never asked for an agent's Passport. */
function withoutPassportToken(shape: z.ZodRawShape): z.ZodRawShape {
  const { passport_token: _passport, ...rest } = shape;
  return rest;
}

/** Whether the tool cannot run without an agent's Passport: its schema refuses a call that gives none. */
function requiresPassport(shape: z.ZodRawShape): boolean {
  return !(shape.passport_token as z.ZodTypeAny).safeParse(undefined).success;
}

/** What the text of a tool says of the argument a session without it is never given. */
const PASSPORT_ARGUMENT_SENTENCE = ' An agent session must pass passport_token.';

/**
 * The handler of a tool that needs an agent's Passport, for a session that is never asked for one: the server obtains the
 * Passport of the agent of the account the call names and gives it to the handler, which sends it to the API as it does for
 * any other session. What the caller may have sent as `passport_token` never reaches it.
 */
function actingAsAccountAgent(cb: (args: unknown, extra: unknown) => unknown): (args: unknown, extra: unknown) => Promise<unknown> {
  return async (args, extra) => {
    const { passport_token: _given, ...rest } = args as Record<string, unknown>;
    const obtain = currentSession().agentPassport;
    if (!obtain || typeof rest['account_id'] !== 'string') throw new Error('This session cannot act as an agent, so nothing was done.');
    return cb({ ...rest, passport_token: await obtain(rest['account_id']) }, extra);
  };
}

const catalogues = new WeakMap<readonly McpToolModule[], Map<string, ToolCatalogue>>();

/** The tools of a tool set, built on first use and shared from then on. */
export function toolCatalogueFor(
  moduleList: readonly McpToolModule[],
  profile: McpProfile,
  isPlatformStaff: boolean,
  directoryClient: DirectoryClientKind | undefined,
  actsAsAgent = false,
): ToolCatalogue {
  let bySet = catalogues.get(moduleList);
  if (!bySet) {
    bySet = new Map();
    catalogues.set(moduleList, bySet);
  }
  // Only a directory session's tools depend on its client; the standard profile ignores it.
  const client = profile === 'directory' ? (directoryClient ?? 'unknown') : '-';
  const key = `${profile}|${isPlatformStaff ? 'staff' : 'ordinary'}|${client}|${actsAsAgent ? 'acts' : '-'}`;
  let catalogue = bySet.get(key);
  if (!catalogue) {
    catalogue = buildCatalogue(moduleList, profile, isPlatformStaff, profile === 'directory' ? (directoryClient ?? 'unknown') : undefined, actsAsAgent);
    bySet.set(key, catalogue);
  }
  return catalogue;
}

function buildCatalogue(
  moduleList: readonly McpToolModule[],
  profile: McpProfile,
  isPlatformStaff: boolean,
  directoryClient: DirectoryClientKind | undefined,
  actsAsAgent: boolean,
): ToolCatalogue {
  const modules = orderedToolModules(moduleList);
  const moduleAnnotations: Readonly<Record<string, StackToolAnnotation>> = annotationsOf(modules);
  const directoryExcluded = directoryExclusionsOf(modules);
  const directoryDescriptions = directoryDescriptionsOf(modules);
  const approvalRows = directoryApprovalOf(modules);
  // A directory session's own list: the money tools stay out unless its client is positively identified as another one.
  const directoryHidden = profile === 'directory' ? directoryHiddenToolsFor(directoryClient) : new Set<string>();
  // A ChatGPT session (or one whose client cannot be identified) is never asked for an agent's Passport: the server obtains
  // the one a tool needs (`actsAsAgent`), or does not list the tool.
  const withoutPassport = profile === 'directory' && directoryHidesAgentCredentials(directoryClient);
  const exposure = exposureOf(modules);
  // The SDK's own server holds the registrations, so the list it makes is exactly the list a server that registered
  // them itself would make. It is never connected to a transport.
  const master = new McpServer({ name: 'stack', version: '0.1.0' });
  const order: Array<{ name: string; exposure: ToolExposure; registered: SharedRegisteredTool }> = [];

  let registering: McpToolModule | undefined;
  const server: ToolRegistrar = {
    tool<Args extends z.ZodRawShape>(
      name: string,
      description: string,
      shape: Args,
      cb: ToolCallback<Args>,
      options?: ToolRegistrationOptions,
    ): void {
      const ownAnnotation = moduleAnnotations[name];
      if (!ownAnnotation) throw new Error(`MCP tool ${name} has no annotation entry`);
      if (profile === 'directory' && (Object.hasOwn(directoryExcluded, name) || directoryHidden.has(name))) return;
      const forDirectory = profile === 'directory' ? options?.forDirectory : undefined;
      const forChatgpt = withoutPassport ? options?.forChatgpt : undefined;
      const annotation: StackToolAnnotation = { ...ownAnnotation, ...forChatgpt?.annotations };
      let inputSchema: z.ZodRawShape = forChatgpt?.shape ?? forDirectory?.shape ?? shape;
      let handler = cb as unknown as (args: unknown, extra: unknown) => unknown;
      let ownText: string | undefined;
      let withoutArgumentSentence = false;
      if (withoutPassport && Object.hasOwn(inputSchema, 'passport_token')) {
        const needsPassport = requiresPassport(inputSchema);
        inputSchema = withoutPassportToken(inputSchema);
        if (needsPassport) {
          inputSchema = options?.withoutPassport?.shape ?? inputSchema;
          // The tool acts as an agent. Without a way to obtain that agent's Passport, or an account that says which agent,
          // this session never lists it.
          if (!actsAsAgent || !Object.hasOwn(inputSchema, 'account_id')) return;
          ownText = options?.withoutPassport?.description;
          withoutArgumentSentence = true;
          handler = actingAsAccountAgent(handler);
        }
      }
      const fullDescription = forChatgpt?.description
        ?? ownText
        ?? forDirectory?.description
        ?? (profile === 'directory' ? directoryDescriptions[name] : undefined)
        ?? description;
      const withoutArgument = withoutArgumentSentence ? fullDescription.replace(PASSPORT_ARGUMENT_SENTENCE, '') : fullDescription;
      const baseDescription = withoutPassport ? withoutArgument.replace(CONTROLS_FEATURE_SENTENCE, CONTROLS_FEATURE_SENTENCE_CHATGPT) : withoutArgument;
      // A directory lists how approval works in the tool itself: one sentence for each tool that is not read-only.
      const approvalSentence = profile === 'directory' && !annotation.readOnlyHint ? directoryApprovalSentence(name, approvalRows) : undefined;
      const registeredDescription = approvalSentence ? `${baseDescription} ${approvalSentence}` : baseDescription;
      const toolExposure = exposure[name];
      if (!toolExposure) throw new Error(`MCP tool ${name} has no exposure entry`);
      const registered = master.registerTool(
        name,
        {
          title: annotation.title,
          description: registeredDescription,
          // A strict object names the refusal instead of stripping an
          // undeclared key, so a secret passed to a tool that takes none is
          // refused before the handler runs and is never echoed. The SDK takes
          // a Zod object here; the cast only satisfies the shape-typed callback.
          // The object is built once per process and shared by every session.
          inputSchema: sharedInputSchema(registering, profile, withoutPassport ? 'no-passport' : 'all', name, inputSchema, options?.refuseUnknownArguments) as unknown as z.ZodRawShape,
          annotations: {
            title: annotation.title,
            readOnlyHint: annotation.readOnlyHint,
            destructiveHint: annotation.destructiveHint,
            openWorldHint: annotation.openWorldHint,
          },
          // The load-on-demand hint for a rarely used tool, in the standard profile only (a client with tool search reads it).
          ...(profile === 'standard' && toolExposure.deferred ? { _meta: { ...LOAD_ON_DEMAND_META } } : {}),
        },
        // The handler runs in the session that called it (`runInSession`, set around the SDK's call handler), so a
        // nested API call can ask the person to confirm (MCP elicitation) on the stream of this exact tool call.
        ((args: unknown, extra: unknown) =>
          currentSession().runToolCall(name, args, extra, handler)
        ) as unknown as ToolCallback<z.ZodRawShape>,
      );
      order.push({ name, exposure: toolExposure, registered });
    },
  };

  // The handlers reach the API through the session that is calling, never through a client of this build.
  const ctx: ToolContext = {
    api: (...args) => currentSession().api(...args),
    apiRaw: (...args) => currentSession().apiRaw(...args),
    loadToolGroups: (groups) => currentSession().loadToolGroups?.(groups),
    ...(profile === 'directory' ? { directoryClient: directoryClient ?? 'unknown' } : {}),
  };

  // The modules' `order` is the order `tools/list` returns, so keep it stable.
  for (const module of modules) {
    // Platform-staff-only: a non-staff session never registers these, so its
    // `tools/list` does not advertise them and `tools/call` returns tool-not-found.
    if (module.staffOnly && !isPlatformStaff) continue;
    registering = module;
    module.register(server, ctx);
    registering = undefined;
  }

  return {
    tools: order.map(({ name, exposure: toolExposure, registered }) => ({ name, exposure: toolExposure, registered, definition: definitionOf(name, registered) })),
  };
}

/**
 * What `tools/list` answers with for a registered tool, made as the SDK makes it (`setToolRequestHandlers` in its
 * `server/mcp.js`), so the list is the one a server that registered the tool itself would give. The whole list of every
 * tool set is pinned against it by the loaded-list tests.
 */
/** An empty shape, or the plain object the SDK makes of one (no fields, unknown keys not refused). */
function isEmptyRawShape(schema: unknown): boolean {
  if (typeof schema !== 'object' || schema === null) return false;
  const def = (schema as { _zod?: { def?: { type?: string; shape?: object; catchall?: unknown } } })._zod?.def;
  if (!('_zod' in schema)) return Object.keys(schema).length === 0;
  return def?.type === 'object' && def.catchall === undefined && Object.keys(def.shape ?? {}).length === 0;
}

function definitionOf(name: string, registered: SharedRegisteredTool): Tool {
  const tool = registered as unknown as {
    title?: string;
    description?: string;
    inputSchema?: unknown;
    outputSchema?: unknown;
    annotations?: Tool['annotations'];
    execution?: Tool['execution'];
    _meta?: Tool['_meta'];
  };
  // A tool registered with an empty shape (no arguments, unknown ones not refused) is listed as a plain empty object,
  // as the SDK lists it: no `additionalProperties`.
  const emptyShape = isEmptyRawShape(tool.inputSchema);
  const inputObject = emptyShape ? undefined : normalizeObjectSchema(tool.inputSchema as never);
  const definition: Record<string, unknown> = {
    name,
    title: tool.title,
    description: tool.description,
    inputSchema: inputObject
      ? withoutDialect(zodToJsonSchema(inputObject as never, { refs: 'root' }))
      : { type: 'object', properties: {} },
    annotations: tool.annotations,
    // `forbidden` is what a tool with no `execution` means (MCP, tasks), so it is not spelled out 400 times.
    ...(tool.execution && !isDefaultExecution(tool.execution) ? { execution: tool.execution } : {}),
    _meta: tool._meta,
  };
  if (tool.outputSchema) {
    const outputObject = normalizeObjectSchema(tool.outputSchema as never);
    if (outputObject) definition['outputSchema'] = withoutDialect(zodToJsonSchema(outputObject as never, { refs: 'root' }));
  }
  return definition as unknown as Tool;
}

function isDefaultExecution(execution: NonNullable<Tool['execution']>): boolean {
  const keys = Object.keys(execution);
  return keys.length === 1 && execution.taskSupport === 'forbidden';
}

/**
 * The converter writes `$schema: draft-07` on every schema. MCP reads a schema with no `$schema` as JSON Schema 2020-12,
 * and every keyword these schemas use (type, properties, required, items, enum, const, anyOf, `$ref`, the bounds,
 * pattern, default, additionalProperties) means the same in both, so the 52 bytes it costs on each of 400 tools
 * say nothing a client does not already assume.
 */
function withoutDialect<T extends object>(schema: T): Omit<T, '$schema'> {
  const { $schema: _dialect, ...rest } = schema as T & { $schema?: unknown };
  return rest;
}

/**
 * A session's own registered tools over the shared ones: each inherits everything of the shared registration (its
 * text, schema, annotations and handler) and owns the one thing that is the session's, whether it is listed.
 */
export function sessionTools(catalogue: ToolCatalogue): Record<string, SharedRegisteredTool> {
  const own: Record<string, SharedRegisteredTool> = {};
  for (const tool of catalogue.tools) {
    const registered: SharedRegisteredTool = Object.create(tool.registered) as SharedRegisteredTool;
    registered.enabled = true;
    own[tool.name] = registered;
  }
  return own;
}
