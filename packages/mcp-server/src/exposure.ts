import type { McpServer, RegisteredTool } from '@modelcontextprotocol/sdk/server/mcp.js';
import { isToolListed, type McpAudience, type McpToolListing, type McpToolSession } from '@stack/shared';
import type { McpToolModule } from './modules.js';

// Which tools a session lists (the MCP tool list design).
//
// Every module says, for its tools, who they are for (`audience`), which account
// pieces they belong to (`piece`; none is the core, always listed) and which are
// rarely used (`deferred`). The server registers every tool of its modules, as
// ever, and a `ToolSetController` decides which of them the session lists. A tool
// that is not listed is disabled in the SDK: `tools/list` leaves it out and
// `tools/call` refuses it, so what a session never listed it cannot call either.
// Listing is visibility only. Every tool still checks its scope, the Passport, the
// Mission and the customer's controls on the server.

/** What a module says about the listing of its tools. A tool's own entry, if any, overrides the module's. */
export interface ToolExposureRule {
  audience?: McpAudience;
  /** The piece the tool belongs to (any of a list); `null` makes a tool of a piece module part of the core. */
  piece?: string | readonly string[] | null;
  /** Rarely used: the tool carries the load-on-demand hint clients with tool search honour. */
  deferred?: boolean;
  /** The group of tools the session switches on to list the tool, when its tool set loads groups on demand. */
  loadGroup?: string;
}

export interface ModuleExposure extends ToolExposureRule {
  audience: McpAudience;
  loadGroup: string;
  /** Exceptions to the module's rule, by tool name. */
  tools?: Readonly<Record<string, ToolExposureRule>>;
}

/** What a tool is, resolved from its module's rules. */
export interface ToolExposure extends McpToolListing {
  group: string;
  /** Carries the load-on-demand hint. */
  deferred: boolean;
  /** The group of tools a session switches on to list this tool when its tool set loads groups (`tool-groups.ts`). */
  loadGroup: string;
}

/**
 * The hint a client with tool search reads. MCP has no field for it: the spec leaves `_meta` to the implementer,
 * and Claude Code reads `anthropic/alwaysLoad` there (`false` keeps the tool behind tool search even when the
 * person's own configuration loads the server's tools upfront). Other clients ignore the key. No tool is marked
 * `true`: a client with tool search defers a server's tools by default (https://code.claude.com/docs/en/mcp).
 */
export const LOAD_ON_DEMAND_META = { 'anthropic/alwaysLoad': false } as const;

function piecesOf(piece: ToolExposureRule['piece']): readonly string[] {
  if (piece === undefined || piece === null) return [];
  return typeof piece === 'string' ? [piece] : [...piece];
}

/** Every tool's exposure across the modules. A module that names a tool it does not annotate is a wiring mistake. */
export function exposureOf(modules: readonly McpToolModule[]): Readonly<Record<string, ToolExposure>> {
  const resolved: Record<string, ToolExposure> = {};
  for (const module of modules) {
    const rule = module.exposure;
    for (const name of Object.keys(rule.tools ?? {})) {
      if (!Object.hasOwn(module.annotations, name)) throw new Error(`MCP module ${module.id} sets the exposure of ${name}, which it does not annotate`);
    }
    for (const name of Object.keys(module.annotations)) {
      if (Object.hasOwn(resolved, name)) throw new Error(`MCP tool ${name} has its exposure set twice`);
      const own = rule.tools?.[name];
      const piece = own && own.piece !== undefined ? own.piece : rule.piece;
      resolved[name] = {
        group: module.id,
        audience: own?.audience ?? rule.audience,
        pieces: piecesOf(piece),
        deferred: own?.deferred ?? rule.deferred ?? false,
        loadGroup: own?.loadGroup ?? rule.loadGroup,
      };
    }
  }
  return resolved;
}

/**
 * How a session lists its tools when they are loaded on demand: it starts with the core of its audience and lists a group's
 * tools once the session has switched the group on. Which tools are the core, and the groups,
 * are a deployment's own (its extension passes them in); the controller only applies them.
 */
export interface ToolGroupPolicy {
  /** The tools a session of each audience lists before it loads anything: one constant per audience. */
  core: Readonly<Record<McpToolSession['audience'], ReadonlySet<string>>>;
  /**
   * Reads the `groups` a client put in the URL it connected with: the groups to start with, or `'all'` for every tool the
   * rules list, or a refusal in words that name the valid ones.
   */
  parseConnect(raw: string | readonly string[] | null | undefined): { ok: true; groups: readonly string[] | 'all' } | { ok: false; message: string };
  /** The groups a URL may name, in the order the loader lists them (the staff's group is not one). */
  connectOrder: readonly string[];
}

/** The group of the one tool that switches groups on: it is listed to a session that loads groups and to no other. */
export const LOADER_GROUP = 'loader';

/** The tool that switches groups on. */
export const LOAD_TOOLS_TOOL = 'stack_load_tools';

/** What loading groups did: by group, the tools it added to the list, and what was not a group or was on already. */
export interface ToolGroupsLoaded {
  /** Groups switched on now, each with the tools it added to this session's list, in listing order. */
  loaded: Array<{ group: string; added: string[]; unavailable?: string }>;
  /** Groups that were on already. */
  alreadyLoaded: string[];
  /** Names that are no group of this session. */
  unknown: string[];
  /** Every group this session can switch on, loaded or not. */
  groups: string[];
  /** Every group that is on now, those the client asked for when it connected included, in the order a URL names them. */
  on: string[];
  /** The URL the client connected with, without its query, when the transport said so. */
  connectUrl?: string;
  /** Whether the list changed (one list-changed notice was sent). */
  changed: boolean;
}

/** The account pieces that exist only once asked for, at open or later with stack_add_account_piece. */
const ON_REQUEST_PIECES: readonly string[] = ['inbox', 'phone', 'card', 'wallet'];

/**
 * Decides which of a session's tools are listed, and tells the client when that changes.
 *
 * Built by the transport with what it knows of the session (whose it is, which pieces
 * are on) and handed to `createStackMcpServer`, which registers every tool with it. The
 * transport calls `update` when the pieces change; the controller disables or enables
 * the tools and sends `notifications/tools/list_changed` once, so a client that acts on
 * it refreshes its list and one that does not sees the change on its next connection.
 *
 * With `groups`, the session lists its core and the loader at first, and `loadGroups` switches a group's tools on.
 * A group never lists a tool the rules above leave out (the audience, the pieces): it can only show what the session could
 * already list, and it grants nothing, because every call is authorised by the API whether or not it is listed.
 */
export class ToolSetController {
  private readonly tools = new Map<string, { registered: Pick<RegisteredTool, 'enabled'>; exposure: ToolExposure }>();
  private mcp: McpServer | null = null;
  private pieces: ReadonlySet<string>;
  private readonly loadedGroups = new Set<string>();

  /**
   * `agentToolsToOwner`: an owner's session also lists the tools for an agent (the person gives the agent's Passport to the
   * call), as before for the directory profile, whose sessions are always a person's and have always been offered them.
   * It narrows by pieces and by the owner-only tools like any session, and never lists more than the profile registers.
   *
   * `everyPiece`: a tool of a piece that is not switched on is listed too. For a ChatGPT session: ChatGPT offers people only the
   * tools its scan of the server saw and passed, and the scan signs in to one account, so a tool of a piece that account does
   * not have would be missing for everybody. Listing is not permission: the API still refuses a call the account cannot make.
   *
   * `groups`: list the core and load the rest by group (`ToolGroupPolicy`). Absent: every tool the rules list is listed,
   * and the loader is not. `initialGroups` are on from the start (the groups in the URL the client connected with);
   * `connectUrl` is that URL without its query, which the loader's answer uses to say how to keep the tools.
   * `onGroupsLoaded` is told every group that is on, each time switching groups on added one, so the transport can
   * remember them for the principal's next session.
   */
  constructor(
    private readonly audience: McpToolSession['audience'],
    pieces: Iterable<string>,
    private readonly options: { agentToolsToOwner?: boolean; everyPiece?: boolean; groups?: ToolGroupPolicy; initialGroups?: Iterable<string>; connectUrl?: string; onGroupsLoaded?: (groups: readonly string[]) => void } = {},
  ) {
    this.pieces = new Set(pieces);
    // Groups the client asked for when it connected: on from the first list, and still subject to every rule.
    for (const group of options.initialGroups ?? []) this.loadedGroups.add(group);
  }

  /** Whether a tool is listed for the session by who is connected and which pieces are on, whatever groups are loaded. */
  listed(exposure: McpToolListing): boolean {
    const view = {
      ...exposure,
      ...(this.options.agentToolsToOwner && exposure.audience === 'agent' && this.audience === 'owner' ? { audience: 'both' as const } : {}),
      ...(this.options.everyPiece ? { pieces: [] } : {}),
    };
    return isToolListed(view, { audience: this.audience, pieces: this.pieces });
  }

  /** Whether the session loads groups on demand. */
  get loadsGroups(): boolean {
    return this.options.groups !== undefined;
  }

  /** Whether a tool is listed now: the rules list it and, where groups are loaded on demand, it is core or its group is on. */
  private isListedNow(name: string, exposure: ToolExposure): boolean {
    if (!this.listed(exposure)) return false;
    const policy = this.options.groups;
    if (exposure.loadGroup === LOADER_GROUP) return policy !== undefined;
    return !policy || policy.core[this.audience].has(name) || this.loadedGroups.has(exposure.loadGroup);
  }

  /** Called by the server as it registers a tool. */
  attach(name: string, registered: Pick<RegisteredTool, 'enabled'>, exposure: ToolExposure): void {
    this.tools.set(name, { registered, exposure });
    registered.enabled = this.isListedNow(name, exposure);
  }

  /** Whether the rules (who is connected, which pieces are on) list a tool, whichever groups are loaded. False for an unknown tool. */
  listedByRules(name: string): boolean {
    const tool = this.tools.get(name);
    return tool !== undefined && this.listed(tool.exposure);
  }

  /**
   * Why a tool this session registered is not listed, in words for the caller: whose tool it is, which piece of the
   * account it needs, or which group to switch on. Null for a tool the session lists or does not know.
   */
  unlistedReason(name: string): string | null {
    const tool = this.tools.get(name);
    if (!tool || this.isListedNow(name, tool.exposure)) return null;
    const { audience, pieces, loadGroup } = tool.exposure;
    if (!this.listed(tool.exposure)) {
      if (audience === 'agent' && this.audience !== 'agent' && !this.options.agentToolsToOwner) {
        return `${name} is an agent tool, so an owner's session does not list it. Run it from the agent's own session: connect with the agent's Passport as the bearer token, and the call runs under that Passport.`;
      }
      if (audience === 'owner' && this.audience !== 'owner') {
        return `${name} is an owner tool: it makes a decision only a person makes (a review, team access, a key or a secret), so an agent session does not list it. A change an agent needs on its own account or settings it asks STACK for with the tools its session lists, and STACK sends the owner what only they can finish.`;
      }
      return `${name} belongs to the ${pieces.join(' or ')} piece of the account, which is not switched on. The owner switches the piece on first; the tool is listed once it is.`;
    }
    if (loadGroup === LOADER_GROUP) return `${name} is not available in this session: every tool it could list is listed already.`;
    return `${name} is in the "${loadGroup}" tool group, which is not switched on in this session. Call ${LOAD_TOOLS_TOOL} with groups ["${loadGroup}"] to list it, then call ${name} again.`;
  }

  bind(mcp: McpServer): void {
    this.mcp = mcp;
    // The SDK sends the list-changed notice without awaiting it (`McpServer.sendToolListChanged`, and inside enable, disable and
    // register), so a reset stream rejected a promise nobody held and ended the process. The notice is best effort: a client that is
    // gone lists the tools again when it next connects.
    const server = mcp.server;
    const send = server.sendToolListChanged.bind(server);
    server.sendToolListChanged = () => send().catch(() => undefined);
  }

  get currentPieces(): ReadonlySet<string> {
    return this.pieces;
  }

  /** The tools the session lists now, in registration order. */
  listedNames(): string[] {
    return [...this.tools].filter(([, tool]) => tool.registered.enabled).map(([name]) => name);
  }

  /** The groups the session has switched on. */
  get loadedGroupNames(): ReadonlySet<string> {
    return this.loadedGroups;
  }

  /**
   * The pieces are now these. Returns true, and sends one list-changed notice, when a tool was
   * listed or unlisted by it. Groups already loaded stay loaded.
   */
  update(pieces: Iterable<string>): boolean {
    this.pieces = new Set(pieces);
    const { listed, unlisted } = this.refresh();
    const changed = listed.length + unlisted.length > 0;
    if (changed) this.mcp?.sendToolListChanged();
    return changed;
  }

  /**
   * Switch groups on. A name that is not a group of this session, and a group already on, is reported and changes nothing.
   * One list-changed notice is sent when the list changed, however many groups were switched on, and also when a group asked
   * for is already on: a caller that asks again did not find its tools, because the notice that listed them was lost (sent as
   * the connection reset) or never came (a reconnect started the group on from memory, and the client kept its old list).
   */
  loadGroups(requested: readonly string[]): ToolGroupsLoaded {
    const known = new Set<string>();
    for (const { exposure } of this.tools.values()) if (exposure.loadGroup !== LOADER_GROUP) known.add(exposure.loadGroup);
    const alreadyLoaded: string[] = [];
    const unknown: string[] = [];
    const switchedOn: string[] = [];
    for (const group of new Set(requested)) {
      if (!known.has(group)) unknown.push(group);
      else if (this.loadedGroups.has(group)) alreadyLoaded.push(group);
      else {
        this.loadedGroups.add(group);
        switchedOn.push(group);
      }
    }
    const { listed, unlisted } = this.refresh();
    const loaded = switchedOn.map((group) => {
      const added = listed.filter((name) => this.tools.get(name)!.exposure.loadGroup === group);
      return added.length > 0 ? { group, added } : { group, added, unavailable: this.whyNothingAdded(group) };
    });
    const changed = listed.length + unlisted.length > 0;
    if (changed || alreadyLoaded.length > 0) this.mcp?.sendToolListChanged();
    const order = this.options.groups?.connectOrder ?? [];
    const on = [...this.loadedGroups].filter((group) => known.has(group) && order.includes(group)).sort((a, b) => order.indexOf(a) - order.indexOf(b));
    if (switchedOn.length > 0) this.options.onGroupsLoaded?.(on);
    return { loaded, alreadyLoaded, unknown, groups: [...known].sort(), on, ...(this.options.connectUrl ? { connectUrl: this.options.connectUrl } : {}), changed };
  }

  /**
   * A call names a tool whose group is off: switch the group on, so the call can run. Groups only decide what is listed
   * (every call is authorised by the API), so a client that lost its loaded groups when its session dropped need not
   * load them again before calling. Only a tool the rules list is switched on this way: a tool that does not exist, or
   * that the audience or the pieces leave out, is refused as before. Returns whether the tool is listed now.
   */
  switchOnForCall(name: string): boolean {
    const tool = this.tools.get(name);
    if (!tool || !this.listedByRules(name)) return false;
    if (tool.registered.enabled) return true;
    const { loadGroup } = tool.exposure;
    if (!this.options.groups || loadGroup === LOADER_GROUP) return false;
    this.loadGroups([loadGroup]);
    return tool.registered.enabled;
  }

  /** Why switching a group on listed nothing for this session, in words: its audience, the core, or the pieces it needs. */
  private whyNothingAdded(group: string): string {
    const members = [...this.tools.values()].filter((tool) => tool.exposure.loadGroup === group);
    const forThisAudience = members.filter((tool) => this.listed({ ...tool.exposure, pieces: [] }));
    if (forThisAudience.length === 0) return `no tool of this group is for ${this.audience === 'agent' ? "an agent's" : "an owner's"} session`;
    if (members.some((tool) => tool.registered.enabled)) return 'the tools of this group that this session can list are listed already';
    const pieces = new Set(forThisAudience.flatMap((tool) => [...tool.exposure.pieces]));
    const needed = [...pieces].sort();
    // An inbox, a phone number, a card and a wallet are made only when asked for, so tell the agent how to ask.
    const askable = needed.filter((piece) => ON_REQUEST_PIECES.includes(piece));
    const how = askable.length > 0 ? ` This account has none yet: stack_add_account_piece makes ${askable.join(', ')}.` : '';
    return `its tools need one of these account pieces switched on, and none is: ${needed.join(', ')}.${how}`;
  }

  /** Lists and unlists the tools as the rules and the groups now say, and returns the names whose listing changed. */
  private refresh(): { listed: string[]; unlisted: string[] } {
    const listed: string[] = [];
    const unlisted: string[] = [];
    for (const [name, { registered, exposure }] of this.tools) {
      const now = this.isListedNow(name, exposure);
      if (registered.enabled === now) continue;
      registered.enabled = now;
      (now ? listed : unlisted).push(name);
    }
    return { listed, unlisted };
  }
}
