import { describe, expect, it } from 'vitest';
import {
  chooseRun,
  claudeOnlyRoleIn,
  CLAUDE_ONLY_ROLES,
  parseRoleBudgets,
  parseRoleEfforts,
  roleValue,
  runProvider,
  runProviders,
  runScopes,
  modelUnavailable,
  parseRoleMap,
  readGatewayRefusals,
  roleTag,
  sameModelOnBedrock,
} from './runner-roles.js';

const MAP = parseRoleMap('default=claude:claude-test, triage=gemini:gemini-helium; summary=gemini code=claude-only:claude-big,review=claude-only');
const choose = (input: { configRole?: string | null; wakeTask?: string | null; unitTask?: string | null; map?: ReturnType<typeof parseRoleMap>; bedrock?: boolean }) =>
  chooseRun({ map: input.map ?? MAP, configRole: input.configRole ?? null, wakeTask: input.wakeTask ?? null, unitTask: input.unitTask ?? null, envAgent: 'claude', envModel: 'claude-env', bedrock: input.bedrock });

describe('the role map', () => {
  it('reads role=agent[:model] entries, separated by commas, semicolons or spaces', () => {
    expect(MAP.get('default')).toEqual({ agent: 'claude', model: 'claude-test', claudeOnly: false });
    expect(MAP.get('triage')).toEqual({ agent: 'gemini', model: 'gemini-helium', claudeOnly: false });
    expect(MAP.get('summary')).toEqual({ agent: 'gemini', model: null, claudeOnly: false });
    expect(MAP.get('review')).toEqual({ agent: 'claude', model: null, claudeOnly: true });
    expect(parseRoleMap(undefined).size).toBe(0);
    expect(parseRoleMap('  ').size).toBe(0);
  });

  it('keeps code and both reviews on Claude whatever the map says', () => {
    expect(CLAUDE_ONLY_ROLES).toEqual(['code', 'code-review', 'security-review']);
    expect(parseRoleMap('code=claude').get('code')?.claudeOnly).toBe(true);
    expect(parseRoleMap('code-review=claude').get('code-review')?.claudeOnly).toBe(true);
    expect(() => parseRoleMap('code=gemini')).toThrow(/Claude's only/);
    expect(() => parseRoleMap('code-review=gemini')).toThrow(/Claude's only/);
    expect(() => parseRoleMap('security-review=gemini:gemini-helium')).toThrow(/Claude's only/);
  });

  it('refuses a malformed map rather than run on part of it', () => {
    for (const text of ['triage', 'triage=', 'triage=codex', 'Triage=gemini', '1x=gemini', 'a=gemini,a=claude', 'a=gemini:bad model', `${'a'.repeat(41)}=gemini`]) {
      expect(() => parseRoleMap(text), text).toThrow(/RUNNER_ROLES/);
    }
  });
});

describe('the run Passport\'s connections', () => {
  const jwt = (services: unknown): string => `h.${Buffer.from(JSON.stringify({ stk: { services } })).toString('base64url')}.s`;
  const anthropic = { service_name: 'anthropic', connection_id: 'scon_a', scopes: ['*'] };
  const google = { service_name: 'google', connection_id: 'scon_g', scopes: ['*'] };
  const github = { service_name: 'github', connection_id: 'scon_h', scopes: ['repo'] };

  it('leaves out the provider the run does not use, and keeps every other connection', () => {
    const token = jwt([anthropic, google, github]);
    expect(runScopes(token, { agent: 'claude', fallback: false })).toEqual([
      { service_connection_id: 'scon_a', scopes: ['*'] },
      { service_connection_id: 'scon_h', scopes: ['repo'] },
    ]);
    expect(runScopes(token, { agent: 'gemini', fallback: false })).toEqual([
      { service_connection_id: 'scon_g', scopes: ['*'] },
      { service_connection_id: 'scon_h', scopes: ['repo'] },
    ]);
  });

  it('keeps Bedrock only for a run that may fall back on it, and never Google for a Claude-only run', () => {
    const bedrock = { service_name: 'bedrock', connection_id: 'scon_b', scopes: ['*'] };
    const token = jwt([anthropic, google, bedrock, github]);
    expect(runScopes(token, { agent: 'claude', fallback: false, bedrockFallback: true })?.map((s) => s.service_connection_id)).toEqual(['scon_a', 'scon_b', 'scon_h']);
    expect(runScopes(token, { agent: 'claude', fallback: false, bedrock: true })?.map((s) => s.service_connection_id)).toEqual(['scon_b', 'scon_h']);
    expect(runScopes(token, { agent: 'claude', fallback: true })?.map((s) => s.service_connection_id)).toEqual(['scon_a', 'scon_g', 'scon_h']);
    expect(runScopes(token, { agent: 'claude', fallback: false })?.map((s) => s.service_connection_id)).toEqual(['scon_a', 'scon_h']);
  });

  it('does not narrow a run that may fall back, a Passport with nothing to leave out, or one it cannot read', () => {
    expect(runScopes(jwt([anthropic, google]), { agent: 'claude', fallback: true })).toBeNull();
    expect(runScopes(jwt([anthropic, github]), { agent: 'claude', fallback: false })).toBeNull();
    expect(runScopes('ppt_not_a_jwt', { agent: 'claude', fallback: false })).toBeNull();
    expect(runScopes(null, { agent: 'claude', fallback: false })).toBeNull();
    expect(runScopes(jwt([anthropic, google, { ...github, connection_id: undefined }]), { agent: 'claude', fallback: false })).toBeNull();
  });
});

describe('a map that needs --role', () => {
  it('is one that names a Claude-only role, by name or by agent', () => {
    expect(claudeOnlyRoleIn(parseRoleMap('default=claude,code=claude'))).toBe('code');
    expect(claudeOnlyRoleIn(parseRoleMap('default=claude,review=claude-only'))).toBe('review');
    expect(claudeOnlyRoleIn(parseRoleMap('default=claude,triage=gemini'))).toBeNull();
    expect(claudeOnlyRoleIn(parseRoleMap(undefined))).toBeNull();
  });
});

describe('a run\'s role', () => {
  it('is read from a [role:name] tag at the start of the text only', () => {
    expect(roleTag('[role:triage] Sort the issues.')).toBe('triage');
    expect(roleTag('  [role:code]Fix it')).toBe('code');
    expect(roleTag('Sort the issues. [role:triage]')).toBeNull();
    expect(roleTag('[role:Triage] x')).toBeNull();
    expect(roleTag(null)).toBeNull();
  });

  it('comes from the unit, then the wake, then the runner, else default', () => {
    expect(choose({ unitTask: '[role:triage] x', wakeTask: '[role:summary] y', configRole: 'default' })).toMatchObject({ role: 'triage', agent: 'gemini' });
    expect(choose({ wakeTask: '[role:summary] y', configRole: 'triage' })).toMatchObject({ role: 'summary', agent: 'gemini', model: null });
    expect(choose({ configRole: 'triage' })).toMatchObject({ role: 'triage', agent: 'gemini', model: 'gemini-helium', fallback: false });
    expect(choose({})).toMatchObject({ role: 'default', agent: 'claude', model: 'claude-test', claudeOnly: false, fallback: true });
  });

  it('takes the default entry for a role the map does not have', () => {
    expect(choose({ wakeTask: '[role:unheard-of] x' })).toMatchObject({ role: 'unheard-of', agent: 'claude', model: 'claude-test', fallback: true });
  });

  it('is Claude\'s only when any role it names is, and then never falls back', () => {
    expect(choose({ unitTask: '[role:code] x' })).toEqual({ role: 'code', agent: 'claude', model: 'claude-big', claudeOnly: true, fallback: false, bedrockFallback: false, bedrock: false, entryRole: 'code' });
    // A Gemini tag on the unit cannot take a security review or code away from Claude.
    expect(choose({ unitTask: '[role:triage] x', configRole: 'code' })).toMatchObject({ agent: 'claude', model: 'claude-big', claudeOnly: true, fallback: false });
    expect(choose({ unitTask: '[role:triage] x', wakeTask: '[role:security-review] y' })).toMatchObject({ agent: 'claude', claudeOnly: true, fallback: false });
    expect(choose({ unitTask: '[role:review] x' })).toMatchObject({ agent: 'claude', model: null, claudeOnly: true, fallback: false });
  });

  it('without a map is RUNNER_AGENT and RUNNER_MODEL, with no fallback; Claude still for a Claude-only role', () => {
    const empty = parseRoleMap('');
    expect(choose({ map: empty })).toEqual({ role: 'default', agent: 'claude', model: 'claude-env', claudeOnly: false, fallback: false, bedrockFallback: false, bedrock: false });
    expect(chooseRun({ map: empty, configRole: 'code', wakeTask: null, unitTask: null, envAgent: 'gemini', envModel: 'gemini-helium' })).toEqual({
      role: 'code',
      agent: 'claude',
      model: null,
      claudeOnly: true,
      fallback: false,
      bedrockFallback: false,
      bedrock: false,
      entryRole: 'code',
    });
  });

  it('falls back on Claude through Bedrock, never Gemini, for a Claude-only role when the machine names a Bedrock model', () => {
    expect(choose({ unitTask: '[role:code] x', bedrock: true })).toMatchObject({ agent: 'claude', claudeOnly: true, fallback: false, bedrockFallback: true, bedrock: false });
    expect(choose({ configRole: 'security-review', map: parseRoleMap(''), bedrock: true })).toMatchObject({ claudeOnly: true, fallback: false, bedrockFallback: true });
    // Every other Claude role keeps Gemini as its fallback, Bedrock named or not; a Gemini role has neither.
    expect(choose({ wakeTask: '[role:unheard-of] x', bedrock: true })).toMatchObject({ fallback: true, bedrockFallback: false });
    expect(choose({ unitTask: '[role:triage] x', bedrock: true })).toMatchObject({ agent: 'gemini', fallback: false, bedrockFallback: false });
  });
});

describe('effort and the dollar cap by role', () => {
  it('read role=value, each role once, each value checked', () => {
    expect([...parseRoleEfforts('code=high, triage=low;default=medium')]).toEqual([['code', 'high'], ['triage', 'low'], ['default', 'medium']]);
    expect([...parseRoleBudgets('code=8,code-review=2.50')]).toEqual([['code', 8], ['code-review', 2.5]]);
    expect(parseRoleEfforts(undefined).size).toBe(0);
    expect(parseRoleBudgets('').size).toBe(0);
    for (const text of ['code=ultra', 'code', 'code=high,code=low', 'Code=high']) {
      expect(() => parseRoleEfforts(text), text).toThrow(/RUNNER_ROLE_EFFORT/);
    }
    for (const text of ['code=0', 'code=-1', 'code=1.234', 'code=501', 'code=ten', 'code=1e2']) {
      expect(() => parseRoleBudgets(text), text).toThrow(/RUNNER_ROLE_BUDGET_USD/);
    }
  });

  it('come from the entry the run took, then its own role, then default', () => {
    const budgets = parseRoleBudgets('code=8,default=3');
    expect(roleValue(budgets, { role: 'triage', entryRole: 'code' })).toBe(8);
    expect(roleValue(budgets, { role: 'code' })).toBe(8);
    expect(roleValue(budgets, { role: 'summary', entryRole: 'default' })).toBe(3);
    expect(roleValue(parseRoleBudgets('code=8'), { role: 'summary' })).toBeNull();
  });
});

describe('the Bedrock fallback\'s model', () => {
  const LISTED = ['global.anthropic.claude-sonnet-5-6', 'eu.anthropic.claude-haiku-5-5'];
  it('is the same model as the run\'s, never another', () => {
    expect(sameModelOnBedrock('claude-sonnet-5-6', LISTED)).toBe('global.anthropic.claude-sonnet-5-6');
    expect(sameModelOnBedrock('claude-haiku-5-5', LISTED)).toBe('eu.anthropic.claude-haiku-5-5');
    // Sonnet never falls back to Opus, and a run on the agent's own default has nothing named to match.
    expect(sameModelOnBedrock('claude-opus-5-6', LISTED)).toBeNull();
    expect(sameModelOnBedrock('claude-sonnet-5', LISTED)).toBeNull();
    expect(sameModelOnBedrock(null, LISTED)).toBeNull();
  });
});

describe('the model providers of a run', () => {
  const claudeOnly = { agent: 'claude' as const, fallback: false, bedrockFallback: true, bedrock: false };
  it('are its own and its fallback\'s', () => {
    expect(runProviders(claudeOnly)).toEqual(['anthropic', 'bedrock']);
    expect(runProviders({ ...claudeOnly, bedrockFallback: false })).toEqual(['anthropic']);
    expect(runProviders({ agent: 'claude', fallback: true, bedrockFallback: false, bedrock: false })).toEqual(['anthropic', 'google']);
    expect(runProviders({ agent: 'gemini', fallback: false, bedrockFallback: false, bedrock: false })).toEqual(['google']);
    expect(runProvider({ agent: 'claude', bedrock: true })).toBe('bedrock');
    expect(runProviders({ agent: 'claude', fallback: false, bedrockFallback: false, bedrock: true })).toEqual(['bedrock']);
  });
});

describe('when the model was not there', () => {
  const at = (status: number, code: string, provider = 'anthropic') => ({ provider, status, code });

  it('is a 503 PROVIDER_CAPACITY_UNAVAILABLE, a budget or spend 402 or a 429 on the run\'s provider', () => {
    expect(modelUnavailable([at(503, 'PROVIDER_CAPACITY_UNAVAILABLE')])).toEqual(at(503, 'PROVIDER_CAPACITY_UNAVAILABLE'));
    expect(modelUnavailable([at(402, 'BUDGET_EXCEEDED')])).not.toBeNull();
    expect(modelUnavailable([at(402, 'INSUFFICIENT_BALANCE')])).not.toBeNull();
    expect(modelUnavailable([at(429, 'RATE_LIMITED')])).not.toBeNull();
    expect(modelUnavailable([at(429, 'RATE_LIMITED', 'google')])).toBeNull();
    expect(modelUnavailable([at(429, 'RATE_LIMITED', 'google')], 'google')).not.toBeNull();
    // The Bedrock key's lifetime spend cap is a spend 402 on its own provider.
    expect(modelUnavailable([at(402, 'PROVIDER_SPEND_CAP_REACHED', 'bedrock')], 'bedrock')).not.toBeNull();
    expect(modelUnavailable([at(402, 'PROVIDER_SPEND_CAP_REACHED', 'bedrock')])).toBeNull();
  });

  it('is not a refusal a model does not fix, nor another 503', () => {
    for (const refusal of [at(529, 'overloaded_error'), at(402, 'CONTROLS_REQUIRED'), at(402, 'LICENCE_REQUIRED'), at(503, 'PASSPORT_FILE'), at(403, 'MISSION_DENIED'), at(400, 'INVALID_REQUEST'), at(502, 'GATEWAY_UNREACHABLE')]) {
      expect(modelUnavailable([refusal]), refusal.code).toBeNull();
    }
    expect(modelUnavailable([])).toBeNull();
  });

  it('reads only well-formed refusals from result.json, the last 20', () => {
    expect(readGatewayRefusals('x')).toEqual([]);
    expect(readGatewayRefusals([at(503, 'X'), { provider: 'anthropic', status: '503', code: 'X' }, { provider: 'Anthropic', status: 503, code: 'X' }, at(503, 'has space'), null])).toEqual([at(503, 'X')]);
    const many = Array.from({ length: 30 }, (_, i) => at(429, `R${i}`));
    expect(readGatewayRefusals(many)).toHaveLength(20);
    expect(readGatewayRefusals(many)[0]?.code).toBe('R10');
  });
});
