// Which agent and model a run of `stack runner` starts, by the run's role, and when a run is tried again on Gemini.
//
// The split: Claude writes code and does the security review; Gemini (gemini-helium) takes the high-volume,
// lower-stakes roles (triage, first reads, summaries), and is the backup when Claude is down or the month's budget is
// spent. The map from role to agent and model is the machine's, in the runner's env file, never in the repository:
//
//   RUNNER_ROLES=default=claude:claude-sonnet-5-5,triage=gemini:gemini-helium,summary=gemini:gemini-helium,code=claude-only:claude-opus-5-5,security-review=claude-only:claude-opus-5-5
//   RUNNER_FALLBACK_MODEL=gemini-helium
//
// Each entry is `role=agent[:model]`, the agent one of `claude`, `claude-only` (Claude, never Gemini, no fallback) or
// `gemini`; no model means the agent's own default. The roles `code`, `code-review` and `security-review` are Claude's
// whatever the map says: an entry that gives one to Gemini is refused when the runner starts, and a `claude` entry for
// them is read as `claude-only`.
//
// Effort and a dollar cap per role are two more settings beside the map, each `role=value` (`default=` for a role not
// listed): RUNNER_ROLE_EFFORT (low, medium, high, xhigh or max; Claude Code's --effort) and RUNNER_ROLE_BUDGET_USD
// (Claude Code's --max-budget-usd). A role with neither, and no `default`, runs at Claude Code's own effort and with no
// cap of its own: STACK's server-side budget is the hard stop either way, the cap is Claude Code's own estimate.
//
// A run names its role with a tag at the start of its text, `[role:triage]`: the unit's brief first, then the wake's
// task, then the runner's own `--role` (the role of its unit set), else `default`. A map that names any Claude-only
// role needs `--role`: the runner refuses to start without it, rather than guess the role of an untagged unit. A run any of whose named roles is
// Claude's only is Claude's only, whatever the role picked; a role the map does not have takes the `default` entry, and
// with no map (or no `default`) the run is RUNNER_AGENT / RUNNER_MODEL from the env file, as before roles, with no
// fallback.
//
// Fallback: a Claude run that did not end done, and whose model calls STACK or Anthropic refused as "not there now"
// (`modelUnavailable`), is run once more on Gemini (RUNNER_FALLBACK_MODEL), unless the run is Claude's only. A run that
// is Claude's only is run once more on Claude through Amazon Bedrock when the machine names a Bedrock model
// (RUNNER_BEDROCK_MODEL; never on Gemini), and when Bedrock refuses it too, or none is named, the unit is given back as
// returned and waits for Claude:
//
//   code, security-review:  Anthropic, then Bedrock, then stop
//   every other Claude role: Anthropic, then Gemini, then stop

export type RunnerAgent = 'claude' | 'gemini';

export interface RoleEntry {
  agent: RunnerAgent;
  model: string | null;
  /** Claude, and never Gemini: no fallback for it. */
  claudeOnly: boolean;
}

export type RoleMap = ReadonlyMap<string, RoleEntry>;

/** The roles that are Claude's only whatever the map says: writing code and the two reviews. */
export const CLAUDE_ONLY_ROLES: readonly string[] = ['code', 'code-review', 'security-review'];
/** Claude Code's effort levels. */
export const EFFORT_LEVELS: readonly string[] = ['low', 'medium', 'high', 'xhigh', 'max'];
/** The most one run's dollar cap may be: a typing slip is refused rather than read as a cap. */
export const RUN_BUDGET_MAX_USD = 500;
export const DEFAULT_ROLE = 'default';
export const DEFAULT_FALLBACK_MODEL = 'gemini-helium';
export const ROLE_NAME = /^[a-z][a-z0-9-]{0,39}$/;
/** A model name as run-boxed.sh takes it. */
export const MODEL_NAME = /^[A-Za-z0-9._:/@-]{1,128}$/;
const ROLE_TAG = /^\s*\[role:([a-z][a-z0-9-]{0,39})\]/;

/** RUNNER_ROLES, read. An empty or missing one is an empty map; anything malformed throws, so a runner never starts on half a map. */
export function parseRoleMap(text: string | undefined): RoleMap {
  const map = new Map<string, RoleEntry>();
  if (text === undefined || text.trim() === '') return map;
  for (const raw of text.split(/[,;\s]+/)) {
    const entry = raw.trim();
    if (entry === '') continue;
    const match = /^([^=]+)=([^:]+)(?::(.+))?$/.exec(entry);
    if (!match) throw new Error(`Invalid input: RUNNER_ROLES entry "${entry.slice(0, 80)}" is not role=agent[:model]`);
    const [, role, agentWord, model] = match as unknown as [string, string, string, string | undefined];
    if (!ROLE_NAME.test(role)) throw new Error(`Invalid input: RUNNER_ROLES role "${role.slice(0, 40)}" is not 1 to 40 lowercase letters, digits or "-", starting with a letter`);
    if (map.has(role)) throw new Error(`Invalid input: RUNNER_ROLES names the role ${role} twice`);
    if (agentWord !== 'claude' && agentWord !== 'claude-only' && agentWord !== 'gemini') {
      throw new Error(`Invalid input: RUNNER_ROLES gives ${role} the agent "${agentWord.slice(0, 40)}"; it is claude, claude-only or gemini`);
    }
    if (model !== undefined && !MODEL_NAME.test(model)) throw new Error(`Invalid input: RUNNER_ROLES gives ${role} a model that is not a model name`);
    const reserved = CLAUDE_ONLY_ROLES.includes(role);
    if (reserved && agentWord === 'gemini') throw new Error(`Invalid input: RUNNER_ROLES gives ${role} to Gemini; ${role} is Claude's only`);
    map.set(role, {
      agent: agentWord === 'gemini' ? 'gemini' : 'claude',
      model: model ?? null,
      claudeOnly: agentWord === 'claude-only' || reserved,
    });
  }
  return map;
}

/**
 * A Claude-only role the map names, or null. A runner whose map has one must be told its own role (`--role`): an
 * untagged unit of a set of code or security work would otherwise run as `default`, which the map may give to Gemini.
 */
export function claudeOnlyRoleIn(map: RoleMap): string | null {
  for (const [role, entry] of map) if (entry.claudeOnly) return role;
  return null;
}

/** The role a text names with a leading `[role:name]` tag, or null. */
export function roleTag(text: string | null | undefined): string | null {
  if (typeof text !== 'string') return null;
  return ROLE_TAG.exec(text)?.[1] ?? null;
}

export interface RunChoice {
  /** The role the run is, for the log. */
  role: string;
  agent: RunnerAgent;
  /** Null: the agent's own default. */
  model: string | null;
  /** Claude's only: never Gemini, never a fallback. */
  claudeOnly: boolean;
  /** Tried once more on Gemini when Claude was not there. */
  fallback: boolean;
  /** Claude's only, tried once more on Claude through Amazon Bedrock when Anthropic was not there. */
  bedrockFallback: boolean;
  /** This run is Claude through Amazon Bedrock (the Bedrock fallback's own run). */
  bedrock: boolean;
  /** The role whose map entry the run took: a Claude-only role's when the run's own would have given it to Gemini. */
  entryRole?: string;
  /** Claude Code's --effort for the run, or null for its own. */
  effort?: string | null;
  /** Claude Code's --max-budget-usd for the run, or null for none. */
  budgetUsd?: number | null;
}

/** A setting of the form `role=value,role=value`, read: each role once, each value checked by `read`. Empty: an empty map. */
function parseRoleValues<T>(name: string, text: string | undefined, read: (value: string) => T | null, what: string): ReadonlyMap<string, T> {
  const map = new Map<string, T>();
  if (text === undefined || text.trim() === '') return map;
  for (const raw of text.split(/[,;\s]+/)) {
    const entry = raw.trim();
    if (entry === '') continue;
    const match = /^([^=]+)=(.+)$/.exec(entry);
    if (!match) throw new Error(`Invalid input: ${name} entry "${entry.slice(0, 80)}" is not role=value`);
    const [, role, value] = match as unknown as [string, string, string];
    if (!ROLE_NAME.test(role)) throw new Error(`Invalid input: ${name} role "${role.slice(0, 40)}" is not 1 to 40 lowercase letters, digits or "-", starting with a letter`);
    if (map.has(role)) throw new Error(`Invalid input: ${name} names the role ${role} twice`);
    const read_ = read(value);
    if (read_ === null) throw new Error(`Invalid input: ${name} gives ${role} "${value.slice(0, 40)}"; it is ${what}`);
    map.set(role, read_);
  }
  return map;
}

/** RUNNER_ROLE_EFFORT, read. */
export function parseRoleEfforts(text: string | undefined): ReadonlyMap<string, string> {
  return parseRoleValues('RUNNER_ROLE_EFFORT', text, (value) => (EFFORT_LEVELS.includes(value) ? value : null), EFFORT_LEVELS.join(', '));
}

/** RUNNER_ROLE_BUDGET_USD, read: dollars with at most two decimals, above 0 and at most RUN_BUDGET_MAX_USD. */
export function parseRoleBudgets(text: string | undefined): ReadonlyMap<string, number> {
  return parseRoleValues(
    'RUNNER_ROLE_BUDGET_USD',
    text,
    (value) => {
      if (!/^\d{1,3}(?:\.\d{1,2})?$/.test(value)) return null;
      const dollars = Number(value);
      return dollars > 0 && dollars <= RUN_BUDGET_MAX_USD ? dollars : null;
    },
    `dollars above 0 and at most ${RUN_BUDGET_MAX_USD}, such as 8 or 2.50`,
  );
}

/** A role setting's value for a run: the role whose entry it took, then its own role, then `default`, else null. */
export function roleValue<T>(values: ReadonlyMap<string, T>, choice: Pick<RunChoice, 'role' | 'entryRole'>): T | null {
  for (const role of [choice.entryRole, choice.role, DEFAULT_ROLE]) {
    if (role !== undefined && values.has(role)) return values.get(role)!;
  }
  return null;
}

/** Whether a role is Claude's only: by name, or by the map. */
function isClaudeOnly(map: RoleMap, role: string): boolean {
  return CLAUDE_ONLY_ROLES.includes(role) || map.get(role)?.claudeOnly === true;
}

/**
 * The agent and model of one run. `unitTask` and `wakeTask` may name a role with a tag; `configRole` is the runner's own
 * `--role`; `envAgent` and `envModel` are RUNNER_AGENT and RUNNER_MODEL, what a run is without a map.
 */
export function chooseRun(input: {
  map: RoleMap;
  configRole: string | null;
  wakeTask: string | null | undefined;
  unitTask: string | null | undefined;
  envAgent: RunnerAgent;
  envModel: string | null;
  /** The machine names a Bedrock model (RUNNER_BEDROCK_MODEL): a Claude-only run may fall back to it. */
  bedrock?: boolean;
}): RunChoice {
  const { map } = input;
  const named = [roleTag(input.unitTask), roleTag(input.wakeTask), input.configRole].filter((role): role is string => role !== null);
  const role = named[0] ?? DEFAULT_ROLE;
  const claudeOnlyBy = named.find((name) => isClaudeOnly(map, name)) ?? null;
  // A run any of whose roles is Claude's only takes that role's entry when its own would give it to Gemini.
  let entry = map.get(role) ?? map.get(DEFAULT_ROLE) ?? null;
  let entryRole = map.has(role) ? role : DEFAULT_ROLE;
  if (claudeOnlyBy !== null && entry?.agent !== 'claude') {
    entry = map.get(claudeOnlyBy) ?? null;
    entryRole = claudeOnlyBy;
  }
  const bedrock = input.bedrock === true;
  if (entry === null) {
    const agent = claudeOnlyBy !== null ? 'claude' : input.envAgent;
    const claudeOnly = claudeOnlyBy !== null;
    return { role, agent, model: agent === input.envAgent ? input.envModel : null, claudeOnly, fallback: false, bedrockFallback: claudeOnly && bedrock, bedrock: false, ...(claudeOnlyBy !== null ? { entryRole: claudeOnlyBy } : {}) };
  }
  const claudeOnly = claudeOnlyBy !== null || entry.claudeOnly;
  return {
    role,
    agent: entry.agent,
    model: entry.model,
    claudeOnly,
    fallback: entry.agent === 'claude' && !claudeOnly,
    bedrockFallback: entry.agent === 'claude' && claudeOnly && bedrock,
    bedrock: false,
    entryRole,
  };
}

/** The model provider each agent calls through the box's proxy (Claude through Bedrock: `bedrock`, `RunChoice.bedrock`). */
export const AGENT_PROVIDER: Readonly<Record<RunnerAgent, string>> = { claude: 'anthropic', gemini: 'google' };

/** Every model provider a run's agent can call through the box's proxy. */
export const MODEL_PROVIDERS: readonly string[] = ['anthropic', 'google', 'bedrock'];

/** The model provider one run calls. */
export function runProvider(choice: Pick<RunChoice, 'agent' | 'bedrock'>): string {
  return choice.agent === 'claude' && choice.bedrock ? 'bedrock' : AGENT_PROVIDER[choice.agent];
}

/** The model providers a run and the fallback it may have (run under the same Passport) call. */
export function runProviders(choice: Pick<RunChoice, 'agent' | 'fallback' | 'bedrockFallback' | 'bedrock'>): string[] {
  const providers = [runProvider(choice)];
  if (choice.agent === 'claude' && choice.fallback) providers.push('google');
  if (choice.agent === 'claude' && choice.bedrockFallback) providers.push('bedrock');
  return providers;
}

/**
 * The Bedrock id of the same Claude model a run was named, among the ones the machine lists (RUNNER_BEDROCK_MODEL), or
 * null: `claude-sonnet-5-6` falls back to `global.anthropic.claude-sonnet-5-6` or `eu.anthropic.claude-sonnet-5-6`, never to
 * another model. A run whose model is not named (the agent's own default) has no match: a fallback is never a silent
 * switch to a model the map does not name.
 */
export function sameModelOnBedrock(model: string | null, listed: readonly string[]): string | null {
  if (model === null) return null;
  const base = (id: string) => id.replace(/^(?:(?:global|eu|us|apac|jp|au|ca|in)\.)?anthropic\./, '').replace(/(?:-v\d+)?(?::\d{1,3})?$/, '');
  return listed.find((id) => base(id) === model) ?? null;
}

/**
 * The connections a run's Passport is narrowed to: every connection the runner's own Passport carries but those of the
 * model providers the run does not use (`runProviders`: its own, and its fallback's, which runs under the same Passport),
 * or null to leave the Passport unnarrowed. So a Claude-only run never holds a Google connection, and a run with no
 * Bedrock fallback never holds the Bedrock one. `token` is the runner's own Passport, read and never verified: STACK
 * checks again that a Passport only narrows what is granted, so a wrong reading can only take away. A Passport that
 * cannot be read, that carries no connection of a provider to leave out, or a connection with no id, is not narrowed.
 * A model call on an agent account's own models piece is not a connection and is not narrowed here: the box's proxy,
 * which serves only the run's provider, is the bound there.
 */
export function runScopes(
  token: string | null,
  choice: Pick<RunChoice, 'agent' | 'fallback'> & Partial<Pick<RunChoice, 'bedrockFallback' | 'bedrock'>>,
): Array<{ service_connection_id: string; scopes: string[] }> | null {
  if (token === null) return null;
  const used = runProviders({ bedrockFallback: false, bedrock: false, ...choice });
  const left = MODEL_PROVIDERS.filter((provider) => !used.includes(provider));
  const services = passportServices(token);
  if (services === null || !services.some((service) => left.includes(service.service_name))) return null;
  const kept: Array<{ service_connection_id: string; scopes: string[] }> = [];
  for (const service of services) {
    if (left.includes(service.service_name)) continue;
    if (service.connection_id === null) return null;
    kept.push({ service_connection_id: service.connection_id, scopes: service.scopes });
  }
  return kept;
}

/** The services of a Passport's claims (`stk.services`), or null when the token cannot be read as one. */
function passportServices(token: string): Array<{ service_name: string; connection_id: string | null; scopes: string[] }> | null {
  const part = token.split('.')[1];
  if (!part) return null;
  let claims: unknown;
  try {
    claims = JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));
  } catch {
    return null;
  }
  const services = (claims as { stk?: { services?: unknown } } | null)?.stk?.services;
  if (!Array.isArray(services)) return null;
  const out: Array<{ service_name: string; connection_id: string | null; scopes: string[] }> = [];
  for (const service of services) {
    const { service_name: name, connection_id: id, scopes } = (service ?? {}) as Record<string, unknown>;
    if (typeof name !== 'string' || !Array.isArray(scopes) || !scopes.every((scope) => typeof scope === 'string')) return null;
    out.push({ service_name: name, connection_id: typeof id === 'string' && id !== '' ? id : null, scopes: scopes as string[] });
  }
  return out;
}

/** A refused model call, as the box's entrypoint wrote it in result.json (`gateway_refusals`). */
export interface GatewayRefusalFact {
  provider: string;
  status: number;
  code: string;
}

/** The refusals in a result.json, checked: what is not one is left out. At most the last 20. */
export function readGatewayRefusals(raw: unknown): GatewayRefusalFact[] {
  if (!Array.isArray(raw)) return [];
  const out: GatewayRefusalFact[] = [];
  for (const item of raw.slice(-20)) {
    if (!item || typeof item !== 'object') continue;
    const { provider, status, code } = item as Record<string, unknown>;
    if (typeof provider !== 'string' || !/^[a-z]{1,20}$/.test(provider)) continue;
    if (typeof status !== 'number' || !Number.isInteger(status) || status < 100 || status > 599) continue;
    if (typeof code !== 'string' || !/^[A-Za-z0-9_.-]{1,80}$/.test(code)) continue;
    out.push({ provider, status, code });
  }
  return out;
}

/** 402s that a model does not fix: a feature the account has not got, not money it has run out of. */
const NOT_SPEND_402 = new Set(['CONTROLS_REQUIRED', 'LICENCE_REQUIRED']);

/**
 * The refusal that says the run's model was not there, or null: STACK's 503 PROVIDER_CAPACITY_UNAVAILABLE, a 402 that
 * is a budget or spend refusal (the Bedrock key's spend cap, `PROVIDER_SPEND_CAP_REACHED`, is one), or a 429 (STACK's
 * rate limit or the provider's), on a call to `provider` (anthropic for Claude, bedrock for Claude through Bedrock). The
 * last such refusal is the one that ended the run. Anthropic's own 529 (overloaded) is not one: Claude Code retries it
 * itself, and a run that still failed on it waits for Claude rather than moving to another model. Neither is Anthropic's
 * 400 for an organization's spend limit (an `invalid_request_error` like any bad request, told apart only by its words,
 * which the refusal line does not carry).
 */
export function modelUnavailable(refusals: readonly GatewayRefusalFact[], provider = 'anthropic'): GatewayRefusalFact | null {
  for (let i = refusals.length - 1; i >= 0; i--) {
    const refusal = refusals[i]!;
    if (refusal.provider !== provider) continue;
    if (refusal.status === 503 && refusal.code === 'PROVIDER_CAPACITY_UNAVAILABLE') return refusal;
    if (refusal.status === 402 && !NOT_SPEND_402.has(refusal.code)) return refusal;
    if (refusal.status === 429) return refusal;
  }
  return null;
}
