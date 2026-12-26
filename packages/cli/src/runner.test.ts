import { spawnSync } from 'node:child_process';
import { createPublicKey, generateKeyPairSync, verify } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, utimesSync, writeFileSync } from 'node:fs';
import { hostname, tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { afterAll, describe, expect, it } from 'vitest';
import {
  budgetDigest,
  childEnvironment,
  cmdRunner,
  overBudgetTag,
  NEXT_WAKE_NAME,
  parseRunnerArgs,
  processStartTime,
  readRunResult,
  Runner,
  takeRunnerLock,
  WAKE_BILLED_ATTEMPTS_MAX,
  WAKE_FAILURES_BEFORE_PERSON,
  workLeft,
  type RunnerConfig,
  type RunnerDeps,
} from './runner.js';
import {
  agentApi,
  agentJwt,
  agentKeyPath,
  HeldPassport,
  loadAgentKey,
  refuseOtherCredentials,
  RunnerApiError,
  RunnerAuthError,
  RunnerHaltError,
  type RunnerApi,
  type RunnerCallOptions,
  type RunnerMethod,
} from './runner-auth.js';

/** A Mission as GET /v1/missions/:id sends it (apps/api/src/routes/missions-wire-fixture.test.ts keeps the file true to the route). */
const MISSION_FIXTURE = JSON.parse(readFileSync(new URL('./runner-mission.fixture.json', import.meta.url), 'utf8')) as Record<string, unknown>;
function missionAs(change: Record<string, unknown>): Record<string, unknown> {
  return { ...MISSION_FIXTURE, ...change };
}

const AGENT = 'agt_runner_test';
const SET = 'wst_abcdefgh1234';
const SESSION = 'wsn_abcdefgh1234';
const WORK = 'wrk_abcdefgh1234';
const HOUR_AHEAD = () => new Date(Date.now() + 3600_000).toISOString();
const TWO_HOURS_AHEAD = () => new Date(Date.now() + 2 * 3600_000).toISOString();
const DAY_AHEAD = () => new Date(Date.now() + 86_400_000).toISOString();

const root = mkdtempSync(join(tmpdir(), 'stack-runner-test-'));
afterAll(() => rmSync(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 }));

// ─── A STACK that answers in memory ────────────────────────────────

interface Call {
  method: RunnerMethod;
  path: string;
  options: RunnerCallOptions;
}

type Handler = (path: string, options: RunnerCallOptions) => unknown;

class FakeStack implements RunnerApi {
  readonly calls: Call[] = [];
  readonly syncCalls: Call[] = [];
  private readonly routes: Array<{ method: RunnerMethod; pattern: RegExp; handler: Handler }> = [];
  private missions = 0;
  private wakesServed = false;

  constructor(wakes: unknown[] = [{ id: 'wke_one', source: 'schedule', task: 'Check the open invoices.', event: { schedule_id: 'wsc_9' }, occurred_at: '2026-12-20T09:00:00Z' }]) {
    this.on('GET', /^\/v1\/accounts$/, () => []);
    this.on('POST', /^\/v1\/missions\/start$/, () => {
      this.missions += 1;
      return { mission_id: `ms_${this.missions}`, expires_at: DAY_AHEAD(), passport: { token: `ppt_${this.missions}`, jti: `jti_${this.missions}`, expires_at: HOUR_AHEAD() } };
    });
    this.on('POST', /^\/v1\/missions\/[^/]+\/complete$/, () => ({}));
    this.on('GET', /^\/v1\/agents\/[^/]+\/wakes$/, () => {
      const served = this.wakesServed ? [] : wakes;
      this.wakesServed = true;
      return { wakes: served, next_cursor: null };
    });
    this.on('GET', /^\/v1\/agents\/[^/]+\/wakes\/[^/]+$/, (path) => ({ id: path.split('/').at(-1), status: 'delivered' }));
    this.on('POST', /\/acknowledge$/, () => ({}));
    this.on('PUT', /^\/v1\/work\/sessions\/other\/[^/]+\/state$/, () => ({ session_id: SESSION, work_id: WORK, lost_units: [] }));
    this.on('POST', /\/unit-sets\/[^/]+\/next$/, () => ({ status: 'unit', unit: unitWith(null), earlier_attempts: [] }));
    this.on('POST', /^\/v1\/ship\/work\/next$/, () => ({ status: 'unit', unit: unitWith(null), earlier_attempts: [] }));
    this.on('POST', /\/hand-in$/, () => ({ unit: { state: 'input_required' } }));
    this.on('POST', /\/release$/, () => ({}));
    this.on('PUT', /^\/v1\/work\/[^/]+\/notes$/, () => ({}));
    this.on('POST', /\/wake\/schedules$/, () => ({ id: 'wsc_next' }));
    this.on('GET', /^\/v1\/work\/todos\?/, () => ({ todos: [] }));
  }

  /** A later route wins over an earlier one. */
  on(method: RunnerMethod, pattern: RegExp, handler: Handler): this {
    this.routes.unshift({ method, pattern, handler });
    return this;
  }

  async call<T>(method: RunnerMethod, path: string, options: RunnerCallOptions = {}): Promise<T> {
    this.calls.push({ method, path, options });
    const route = this.routes.find((candidate) => candidate.method === method && candidate.pattern.test(path));
    if (!route) throw new Error(`no route for ${method} ${path}`);
    return route.handler(path, options) as T;
  }

  callSync(method: RunnerMethod, path: string, options: RunnerCallOptions): boolean {
    this.syncCalls.push({ method, path, options });
    return true;
  }

  find(method: RunnerMethod, pattern: RegExp): Call[] {
    return this.calls.filter((call) => call.method === method && pattern.test(call.path));
  }
}

const unitWith = (check: string | null) => ({
  id: 'wun_abcdefgh1234',
  set_id: SET,
  key: 'I1',
  task: { text: 'Fix the invoice total.', flag: null },
  paths: ['src/invoice.ts'],
  check,
  check_sha256: check ? 'a'.repeat(64) : null,
});

// ─── Commands the runner runs ──────────────────────────────────────

let scripts = 0;
/** A node script as the command: what it does is written as JavaScript, so no shell quoting is involved. */
function command(body: string): string {
  scripts += 1;
  const path = join(root, `child-${scripts}.cjs`);
  writeFileSync(path, `const fs = require('fs');\n${body}\n`);
  return `node "${path}"`;
}
const dumpEnv = "fs.writeFileSync('env.json', JSON.stringify(process.env));";
const result = (value: unknown): string => `fs.writeFileSync('result.json', ${JSON.stringify(JSON.stringify(value))});`;

function setup(
  exec: string,
  options: { unitSet?: boolean; timings?: RunnerDeps['timings']; env?: Record<string, string>; stack?: FakeStack; workDir?: string; role?: string; shipSource?: { url: string } } = {},
) {
  const workDir = options.workDir ?? mkdtempSync(join(root, 'work-'));
  const stack = options.stack ?? new FakeStack();
  const lines: string[] = [];
  const config: RunnerConfig = {
    agentId: AGENT,
    exec,
    unitSetId: options.unitSet === false || options.shipSource ? null : SET,
    sweepSeconds: 60,
    maxMinutes: 60,
    workDir,
    once: true,
    instanceId: 'runner-test',
    role: options.role ?? (options.env?.['RUNNER_ROLES'] ? 'default' : null),
    shipSource: options.shipSource !== undefined,
  };
  const runner = new Runner(config, {
    api: stack,
    baseUrl: 'https://api.example.test',
    repository: { key: 'folder:runs', label: 'runs', branch: null, onDefaultBranch: false, linkedWorktree: false },
    log: (line) => lines.push(line),
    env: { PATH: process.env['PATH'] ?? '', SystemRoot: process.env['SystemRoot'] ?? '', STACK_API_KEY: 'sk_live_must_not_pass', STACK_AGENT_KEY: 'must-not-pass', ...options.env },
    timings: { renewEveryMs: 60_000, renewRetryMs: 60_000, passportEveryMs: 60_000, killGraceMs: 2_000, handInRetryMs: 10, ...options.timings },
    ...(options.shipSource ? { shipSourceRemote: { url: options.shipSource.url, protocol: 'file' as const } } : {}),
  });
  const runDir = (): string => {
    const names = readdirSync(workDir).filter((name) => name.includes('wke_'));
    expect(names).toHaveLength(1);
    return join(workDir, names[0] as string);
  };
  return { stack, lines, runner, workDir, runDir };
}

const SLOW = 60_000;

// ─── Sign-in ───────────────────────────────────────────────────────

describe('the runner signs in with the agent key only', () => {
  const home = mkdtempSync(join(root, 'home-'));
  const keyDir = join(home, '.stack', 'agents');
  mkdirSync(keyDir, { recursive: true });
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const jwk = privateKey.export({ format: 'jwk' }) as { x: string; d: string };
  const writeKey = (agentId: string, stored: unknown): string => {
    const path = agentKeyPath(agentId, home);
    writeFileSync(path, JSON.stringify(stored));
    chmodSync(path, 0o600);
    return path;
  };
  writeKey(AGENT, { agent_id: AGENT, publicKey: { kty: 'OKP', crv: 'Ed25519', x: jwk.x }, privateKey: { kty: 'OKP', crv: 'Ed25519', x: jwk.x, d: jwk.d }, enrolled_at: 1 });

  it('refuses to start beside an operator API key, and with a credential on its command line', async () => {
    expect(() => refuseOtherCredentials({ STACK_API_KEY: 'sk_live_x' }, [])).toThrow(RunnerAuthError);
    expect(() => refuseOtherCredentials({}, ['--agent', AGENT, '--api-key', 'sk_live_x'])).toThrow(/no credential on its command line/);
    expect(() => refuseOtherCredentials({}, ['--passport-token=ppt_x'])).toThrow(/--passport-token/);
    expect(() => refuseOtherCredentials({}, ['--agent', AGENT, '--exec', 'run'])).not.toThrow();

    const saved = process.env['STACK_API_KEY'];
    process.env['STACK_API_KEY'] = 'sk_live_x';
    try {
      await expect(cmdRunner(['--agent', AGENT, '--exec', 'true', '--once'])).rejects.toThrow(/STACK_API_KEY is set/);
    } finally {
      if (saved === undefined) delete process.env['STACK_API_KEY'];
      else process.env['STACK_API_KEY'] = saved;
    }
  });

  it('refuses a missing key file instead of enrolling, a key of another agent and a file others can read', () => {
    expect(() => loadAgentKey('agt_nobody_here', { home })).toThrow(/no key for agt_nobody_here.*agent enroll agt_nobody_here/);
    writeKey('agt_other', { agent_id: 'agt_someone_else', privateKey: { kty: 'OKP', crv: 'Ed25519', x: jwk.x, d: jwk.d } });
    expect(() => loadAgentKey('agt_other', { home })).toThrow(/key of another agent/);
    writeKey('agt_nokey', { agent_id: 'agt_nokey', privateKey: { kty: 'RSA' } });
    expect(() => loadAgentKey('agt_nokey', { home })).toThrow(/no Ed25519 private key/);
    expect(() => loadAgentKey('operator-name', { home })).toThrow(/agent id/);
    // Windows keeps no Unix mode, so a file there reads as open to everyone: outside Windows that is refused.
    if (process.platform === 'win32') expect(() => loadAgentKey(AGENT, { home, platform: 'linux' })).toThrow(/chmod 600/);
  });

  it('signs a 60-second agent JWT with the key and sends it, with the Passport, on every call', async () => {
    const key = loadAgentKey(AGENT, { home });
    const token = agentJwt(key, 1_000_000);
    const [header, payload, signature] = token.split('.') as [string, string, string];
    expect(JSON.parse(Buffer.from(header, 'base64url').toString())).toEqual({ alg: 'EdDSA' });
    const claims = JSON.parse(Buffer.from(payload, 'base64url').toString()) as Record<string, unknown>;
    expect(claims).toMatchObject({ iss: 'stack-sdk', sub: AGENT, aud: 'stack:agent', iat: 1_000_000, exp: 1_000_060 });
    expect(String(claims['jti'])).toMatch(/^aj_/);
    expect(verify(null, Buffer.from(`${header}.${payload}`), createPublicKey(publicKey.export({ format: 'pem', type: 'spki' })), Buffer.from(signature, 'base64url'))).toBe(true);

    const seen: Array<{ url: string; headers: Record<string, string> }> = [];
    const fakeFetch = (async (url: string, init: { headers: Record<string, string> }) => {
      seen.push({ url, headers: init.headers });
      return new Response(JSON.stringify({ error: { code: 'NOT_FOUND', message: 'no such wake' } }), { status: 404 });
    }) as unknown as typeof fetch;
    const api = agentApi(key, 'https://api.example.test/', fakeFetch);
    await expect(api.call('GET', `/v1/agents/${AGENT}/wakes`, { query: { status: 'open' }, passport: 'ppt_run' })).rejects.toMatchObject({ status: 404, code: 'NOT_FOUND' });
    expect(seen[0]?.url).toBe(`https://api.example.test/v1/agents/${AGENT}/wakes?status=open`);
    expect(seen[0]?.headers['Authorization']).toMatch(/^Bearer [\w-]+\.[\w-]+\.[\w-]+$/);
    expect(seen[0]?.headers['Authorization']).not.toContain('sk_live');
    expect(seen[0]?.headers['X-Passport-Token']).toBe('ppt_run');
  });

  it("issues Passports on the account's own Mission for an agent with an account, and revokes them when done", async () => {
    const stack = new FakeStack()
      .on('GET', /^\/v1\/accounts$/, () => [{ id: 'acct_1', agent_id: AGENT, status: 'open', mission_id: 'ms_account' }])
      .on('POST', /^\/v1\/passports\/issue$/, () => ({ token: 'ppt_account', jti: 'jti_account', expires_at: HOUR_AHEAD() }))
      .on('POST', /^\/v1\/passports\/revoke$/, () => ({ success: true }));
    const { runner } = setup(command(result({ status: 'failed', summary: 'nothing to do' })), { stack, unitSet: false });
    await runner.run();
    const issued = stack.find('POST', /passports\/issue$/);
    expect(issued).toHaveLength(2);
    expect(issued[0]?.options.body).toMatchObject({ agent_id: AGENT, mission_ids: ['ms_account'], ttl_seconds: 3600 });
    expect(stack.find('POST', /missions\/start$/)).toHaveLength(0);
    expect(stack.find('POST', /passports\/revoke$/).map((call) => (call.options.body as { jti: string }).jti)).toEqual(['jti_account', 'jti_account']);
  }, SLOW);

  it('refreshes a Passport before it expires', async () => {
    let clock = Date.parse('2026-12-20T10:00:00Z');
    const stack = new FakeStack()
      .on('POST', /^\/v1\/missions\/start$/, () => ({ mission_id: 'ms_1', expires_at: '2026-12-21T10:00:00Z', passport: { token: 'ppt_a', jti: 'jti_a', expires_at: '2026-12-20T11:00:00Z' } }))
      .on('POST', /^\/v1\/passports\/refresh$/, () => ({ token: 'ppt_b', jti: 'jti_b', expires_at: '2026-12-20T12:00:00Z' }));
    const held = await HeldPassport.open(stack, AGENT, { kind: 'own_mission' }, { summary: 'test', missionSeconds: 86_400 }, () => clock);
    expect(await held.token()).toBe('ppt_a');
    clock = Date.parse('2026-12-20T10:59:00Z');
    expect(await held.token()).toBe('ppt_b');
    expect(stack.find('POST', /refresh$/)[0]?.options.body).toEqual({ token: 'ppt_a', ttl_seconds: 3600 });
    await held.close();
    expect(stack.find('POST', /missions\/ms_1\/complete$/)).toHaveLength(1);
  });

  it('refreshes a short Passport a quarter of its life before its end, and never in a loop when its clock runs ahead', async () => {
    const start = Date.parse('2026-12-20T10:00:00Z');
    let clock = start;
    let refreshes = 0;
    const stack = new FakeStack()
      .on('POST', /^\/v1\/missions\/start$/, () => ({ mission_id: 'ms_1', expires_at: '2026-12-21T10:00:00Z', passport: { token: 'ppt_a', jti: 'jti_a', expires_at: new Date(start + 60_000).toISOString() } }))
      // STACK's clock is behind this one: what it issues already looks expired here.
      .on('POST', /^\/v1\/passports\/refresh$/, () => {
        refreshes += 1;
        return { token: `ppt_r${refreshes}`, jti: `jti_r${refreshes}`, expires_at: new Date(clock - 5_000).toISOString() };
      });
    const held = await HeldPassport.open(stack, AGENT, { kind: 'own_mission' }, { summary: 'test', missionSeconds: 86_400 }, () => clock);
    clock = start + 40_000;
    expect(await held.token()).toBe('ppt_a');
    clock = start + 46_000;
    expect(await held.token()).toBe('ppt_r1');
    for (let i = 0; i < 10; i += 1) expect(await held.token()).toBe('ppt_r1');
    expect(refreshes).toBe(1);
    clock += 1_000;
    expect(await held.token()).toBe('ppt_r2');
    expect(refreshes).toBe(2);
  });

  it('keeps a valid Passport when its refresh fails, and issues no new one for an expired Passport whose revocation it cannot check', async () => {
    const start = Date.parse('2026-12-20T10:00:00Z');
    let clock = start;
    let answer: () => unknown = () => {
      throw new RunnerApiError(503, 'SERVICE_UNAVAILABLE', 'try again');
    };
    const stack = new FakeStack().on('POST', /^\/v1\/passports\/refresh$/, () => answer());
    let started = 0;
    stack.on('POST', /^\/v1\/missions\/start$/, () => {
      started += 1;
      return { mission_id: `ms_${started}`, expires_at: '2026-12-21T10:00:00Z', passport: { token: `ppt_${started}`, jti: `jti_${started}`, expires_at: new Date(clock + 3600_000).toISOString() } };
    });
    const halts: RunnerHaltError[] = [];
    const held = await HeldPassport.open(stack, AGENT, { kind: 'own_mission' }, { summary: 'test', missionSeconds: 86_400 }, () => clock, (error) => halts.push(error));
    clock = start + 3599_000 - 60_000;
    expect(await held.token()).toBe('ppt_1');
    expect(stack.find('POST', /refresh$/)).toHaveLength(1);
    expect(await held.token()).toBe('ppt_1');
    expect(stack.find('POST', /refresh$/)).toHaveLength(1);

    // Expired, and STACK cannot be reached: tried again later, and nothing is issued meanwhile.
    clock = start + 3600_000 + 300_000;
    await expect(held.token()).rejects.toMatchObject({ code: 'SERVICE_UNAVAILABLE' });
    expect(started).toBe(1);

    // Expired past STACK's refresh window: STACK no longer says whether it was revoked, so the runner halts.
    clock += 60_000;
    answer = () => {
      throw new RunnerApiError(401, 'PASSPORT_EXPIRED', 'Passport has expired');
    };
    await expect(held.token()).rejects.toBeInstanceOf(RunnerHaltError);
    expect(started).toBe(1);
    expect(halts.map((halt) => halt.reason)).toEqual(['unchecked']);
  });

  it('halts on a revoked Passport, and replaces a Mission only after STACK verified the Passport', async () => {
    const start = Date.parse('2026-12-20T10:00:00Z');
    let clock = start;
    let verify: () => unknown = () => ({ valid: true });
    const stack = new FakeStack().on('POST', /^\/v1\/passports\/verify$/, () => verify());
    let started = 0;
    stack.on('POST', /^\/v1\/missions\/start$/, () => {
      started += 1;
      return { mission_id: `ms_${started}`, expires_at: new Date(clock + 3600_000).toISOString(), passport: { token: `ppt_${started}`, jti: `jti_${started}`, expires_at: new Date(clock + 3600_000).toISOString() } };
    });
    const halts: RunnerHaltError[] = [];
    const held = await HeldPassport.open(stack, AGENT, { kind: 'own_mission' }, { summary: 'test', missionSeconds: 3600 }, () => clock, (error) => halts.push(error));
    clock = start + 3600_000 - 4 * 60_000;
    stack.on('POST', /^\/v1\/passports\/refresh$/, () => ({ token: 'ppt_r', jti: 'jti_r', expires_at: new Date(clock + 3600_000).toISOString() }));
    expect(await held.token()).toBe('ppt_2');
    expect(stack.find('POST', /passports\/verify$/)[0]?.options.body).toEqual({ token: 'ppt_1' });

    clock += 3600_000 - 4 * 60_000;
    verify = () => {
      throw new RunnerApiError(401, 'PASSPORT_REVOKED', 'Passport has been revoked');
    };
    await expect(held.token()).rejects.toMatchObject({ reason: 'revoked' });
    expect(started).toBe(2);
    expect(halts.map((halt) => halt.reason)).toEqual(['revoked']);
  });

  it('replaces a Passport whose own Mission was completed (by the run\'s command, say), and halts on any other revoked one', async () => {
    let clock = Date.parse('2026-12-20T10:00:00Z');
    let mission = missionAs({});
    const stack = new FakeStack()
      .on('POST', /^\/v1\/passports\/refresh$/, () => {
        throw new RunnerApiError(401, 'PASSPORT_REVOKED', 'Passport has been revoked');
      })
      .on('GET', /^\/v1\/missions\/[^/]+$/, () => mission);
    let started = 0;
    stack.on('POST', /^\/v1\/missions\/start$/, () => {
      started += 1;
      return { mission_id: `ms_${started}`, expires_at: new Date(clock + 86_400_000).toISOString(), passport: { token: `ppt_${started}`, jti: `jti_${started}`, expires_at: new Date(clock + 3600_000).toISOString() } };
    });
    const halts: RunnerHaltError[] = [];
    const held = await HeldPassport.open(stack, AGENT, { kind: 'own_mission' }, { summary: 'test', missionSeconds: 86_400 }, () => clock, (error) => halts.push(error));
    clock += 59 * 60_000;
    expect(await held.token()).toBe('ppt_2');
    expect(stack.find('GET', /missions\/ms_1$/)).toHaveLength(1);
    expect(halts).toEqual([]);
    // The runner's own call answered revoked, and the Mission was revoked by a person: a halt.
    mission = missionAs({ terminal_state: 'revoked_operator_clean', completed_at: null, revoked_at: '2026-12-20T10:30:00.000Z', revoked_reason: 'stop' });
    await expect(held.afterRevoked('ppt_2')).rejects.toBeInstanceOf(RunnerHaltError);
    expect(halts.map((halt) => halt.reason)).toEqual(['revoked']);
  });

  it.each([
    ['ended by a cap', { terminal_state: 'completed_cap_breached' }],
    ['completed, then revoked', { revoked_at: '2026-12-20T10:30:00.000Z' }],
    ['still active', { terminal_state: null, completed_at: null }],
    ['answered with no terminal state at all', { terminal_state: undefined }],
  ])('halts when the Mission was %s', async (_name, change) => {
    const clock = Date.parse('2026-12-20T10:00:00Z');
    const stack = new FakeStack().on('GET', /^\/v1\/missions\/[^/]+$/, () => missionAs(change));
    const halts: RunnerHaltError[] = [];
    const held = await HeldPassport.open(stack, AGENT, { kind: 'own_mission' }, { summary: 'test', missionSeconds: 86_400 }, () => clock, (error) => halts.push(error));
    await expect(held.afterRevoked(await held.token())).rejects.toBeInstanceOf(RunnerHaltError);
    expect(halts.map((halt) => halt.reason)).toEqual(['revoked']);
  });

  it('keeps running when the runner\'s own Mission was completed under it', async () => {
    let revokedOnce = false;
    const stack = new FakeStack([])
      .on('GET', /^\/v1\/agents\/[^/]+\/wakes$/, (_path, options) => {
        if (options.passport === 'ppt_1' && !revokedOnce) {
          revokedOnce = true;
          throw new RunnerApiError(401, 'PASSPORT_REVOKED', 'Passport has been revoked');
        }
        return { wakes: [], next_cursor: null };
      })
      .on('GET', /^\/v1\/missions\/[^/]+$/, () => missionAs({}));
    const { runner, workDir } = setup(command('// nothing'), { stack, unitSet: false });
    await runner.run();
    expect(existsSync(join(workDir, `.runner-${AGENT}.stopped.json`))).toBe(false);
    expect(stack.find('POST', /missions\/start$/)).toHaveLength(2);
    await runner.run();
    expect(stack.find('GET', /\/wakes$/).at(-1)?.options.passport).toBe('ppt_3');
  });
});

// ─── Runs ──────────────────────────────────────────────────────────

describe('a run for each wake', () => {
  it('runs a wake with a unit that has no check and hands the unit in', async () => {
    const { stack, lines, runner, runDir } = setup(command(`${dumpEnv}${result({ status: 'done', summary: 'Fixed the total.' })}`));
    await runner.run();

    expect(stack.calls.map((call) => `${call.method} ${call.path}`)).toEqual([
      'GET /v1/accounts',
      'POST /v1/missions/start',
      `GET /v1/agents/${AGENT}/wakes`,
      'PUT /v1/work/sessions/other/runner-wke_one/state',
      `POST /v1/work/unit-sets/${SET}/next`,
      `GET /v1/agents/${AGENT}/wakes/wke_one`,
      'POST /v1/missions/start',
      `POST /v1/agents/${AGENT}/wakes/wke_one/acknowledge`,
      'POST /v1/work/units/wun_abcdefgh1234/hand-in',
      'PUT /v1/work/sessions/other/runner-wke_one/state',
      'POST /v1/missions/ms_2/complete',
      `GET /v1/agents/${AGENT}/wakes`,
      'POST /v1/missions/ms_1/complete',
    ]);
    expect(stack.find('POST', /acknowledge$/)[0]?.options.body).toEqual({ exclusive: true });
    expect(stack.find('POST', /next$/)[0]?.options.body).toEqual({ session_id: SESSION, without_check: true });
    expect(stack.find('POST', /hand-in$/)[0]?.options).toMatchObject({ body: { session_id: SESSION, notes: 'Fixed the total.' }, passport: 'ppt_1' });
    expect(stack.find('POST', /release$/)).toHaveLength(0);
    expect(stack.find('PUT', /state$/)[1]?.options.body).toMatchObject({ ended: true, state: { reported: ['Fixed the total.'] } });

    const brief = JSON.parse(readFileSync(join(runDir(), 'brief.json'), 'utf8')) as Record<string, unknown>;
    expect(brief).toMatchObject({
      agent_id: AGENT,
      wake_id: 'wke_one',
      source: 'schedule',
      task: 'Check the open invoices.',
      event: { schedule_id: 'wsc_9' },
      unit: { id: 'wun_abcdefgh1234', title: 'I1', brief: 'Fix the invoice total.', has_check: false },
    });

    const env = JSON.parse(readFileSync(join(runDir(), 'env.json'), 'utf8')) as Record<string, string>;
    expect(env).toMatchObject({ STACK_WAKE_ID: 'wke_one', STACK_UNIT_ID: 'wun_abcdefgh1234', STACK_AGENT_ID: AGENT, STACK_PASSPORT: 'ppt_2', STACK_API_URL: 'https://api.example.test' });
    expect(env['STACK_RUN_DIR']).toBe(runDir());
    expect(env['STACK_PASSPORT_FILE']).toBeTruthy();
    expect(existsSync(env['STACK_PASSPORT_FILE'] as string)).toBe(false);

    expect(lines.join('\n')).toMatch(/wake wke_one taken \(source schedule\)/);
    expect(lines.join('\n')).toMatch(/unit wun_abcdefgh1234 taken/);
    expect(lines.join('\n')).toMatch(/run for wake wke_one ended: done \(exit 0\)/);
    expect(lines.join('\n')).toMatch(/unit wun_abcdefgh1234 handed in \(now input_required\)/);
    expect(lines.join('\n')).not.toMatch(/ppt_|Fixed the total|Check the open invoices/);
  }, SLOW);

  it("gives the command no STACK credential and never the key file's path", async () => {
    const { runner, runDir } = setup(command(dumpEnv), { unitSet: false, env: { HOME: '/home/runner', STACK_AGENT_KEY_FILE: '/home/runner/.stack/agents/agt_x.json' } });
    await runner.run();
    const env = JSON.parse(readFileSync(join(runDir(), 'env.json'), 'utf8')) as Record<string, string>;
    const stackNames = Object.keys(env).filter((name) => /^STACK_/i.test(name)).sort();
    expect(stackNames).toEqual(['STACK_AGENT_ID', 'STACK_API_URL', 'STACK_PASSPORT', 'STACK_PASSPORT_FILE', 'STACK_RUN_DIR', 'STACK_UNIT_ID', 'STACK_WAKE_ID']);
    expect(env['STACK_UNIT_ID']).toBe('');
    for (const value of Object.values(env)) {
      expect(value).not.toMatch(/\.stack[\\/]agents/);
      expect(value).not.toContain('sk_live');
    }
    expect(childEnvironment({ STACK_API_KEY: 'sk_live_x', stack_other: 'y', PATH: '/bin' }, { STACK_RUN_DIR: '/r' })).toEqual({ PATH: '/bin', STACK_RUN_DIR: '/r' });
  }, SLOW);

  it('never runs a unit with a check: one a STACK hands out all the same is returned untried, and the wake runs alone', async () => {
    const stack = new FakeStack().on('POST', /\/unit-sets\/[^/]+\/next$/, () => ({ status: 'unit', unit: unitWith('pnpm test') }));
    const { lines, runner, runDir } = setup(command(`${dumpEnv}${result({ status: 'done', summary: 'ok' })}`), { stack });
    await runner.run();
    const releases = stack.find('POST', /release$/);
    expect(releases).toHaveLength(1);
    expect(releases[0]?.options.body).toMatchObject({ kind: 'returned', reason: expect.stringMatching(/does not run a unit that has a check/) });
    const order = stack.calls.map((call) => call.path);
    expect(order.indexOf('/v1/work/units/wun_abcdefgh1234/release')).toBeLessThan(order.findIndex((path) => path.endsWith('/acknowledge')));
    expect(JSON.parse(readFileSync(join(runDir(), 'env.json'), 'utf8'))).toMatchObject({ STACK_UNIT_ID: '' });
    expect(stack.find('POST', /hand-in$/)).toHaveLength(0);
    expect(lines.join('\n')).toMatch(/no unit to take from wst_abcdefgh1234 \(only a unit with a check\)/);
  }, SLOW);

  it('releases the unit when the run fails, with the summary as the note', async () => {
    const { stack, lines, runner } = setup(command(result({ status: 'failed', summary: 'The tests do not build.' })));
    await runner.run();
    expect(stack.find('POST', /hand-in$/)).toHaveLength(0);
    expect(stack.find('POST', /release$/)[0]?.options.body).toEqual({ session_id: SESSION, reason: "The runner's run on wake wke_one failed. Summary: The tests do not build.", kind: 'failed' });
    expect(lines.join('\n')).toMatch(/unit wun_abcdefgh1234 released \(failed\)/);
  }, SLOW);

  it('counts a done result as failed when the command exits non-zero, and a missing result.json as no result', async () => {
    const first = setup(command(`${result({ status: 'done', summary: 'ok' })}process.exit(3);`));
    await first.runner.run();
    expect(first.stack.find('POST', /hand-in$/)).toHaveLength(0);
    expect(first.lines.join('\n')).toMatch(/ended: failed \(exit 3, though result.json says done\)/);

    const second = setup(command('// writes nothing'));
    await second.runner.run();
    // A command that leaves no result.json counts as a failure too: the unit rests instead of costing a run on every wake.
    expect(second.stack.find('POST', /release$/)[0]?.options.body).toMatchObject({ reason: expect.stringMatching(/ended without a result\.json/), kind: 'failed' });
  }, SLOW);

  it('stops a command that runs past its limit and releases the unit', async () => {
    const started = Date.now();
    const { stack, lines, runner } = setup(command(`setTimeout(() => { ${result({ status: 'done', summary: 'too late' })} }, 30000);`), {
      timings: { runLimitMs: 500, killGraceMs: 1_000 },
    });
    await runner.run();
    expect(Date.now() - started).toBeLessThan(20_000);
    expect(stack.find('POST', /hand-in$/)).toHaveLength(0);
    expect(stack.find('POST', /release$/)[0]?.options.body).toMatchObject({ reason: expect.stringMatching(/timed out/), kind: 'failed' });
    expect(lines.join('\n')).toMatch(/passed its 60-minute limit; stopping it/);
    expect(lines.join('\n')).toMatch(/ended: timed out/);
  }, SLOW);

  it('renews the unit lease with a state write while the command runs', async () => {
    const { stack, lines, runner } = setup(command(`setTimeout(() => { ${result({ status: 'done', summary: 'ok' })} }, 1500);`), { timings: { renewEveryMs: 200 } });
    await runner.run();
    const renewals = stack.find('PUT', /state$/).filter((call) => (call.options.body as { state: { in_flight: string | null } }).state.in_flight === 'working on unit I1');
    expect(renewals.length).toBeGreaterThanOrEqual(2);
    expect(renewals[0]?.options.body).toMatchObject({ repository_key: 'folder:runs', ended: false });
    expect(lines.filter((line) => line === 'lease renewed for unit wun_abcdefgh1234').length).toBeGreaterThanOrEqual(2);
    expect(stack.find('POST', /hand-in$/)).toHaveLength(1);
  }, SLOW);

  it('sets the next wake the result names as a one-time wake-up', async () => {
    const at = TWO_HOURS_AHEAD();
    const first = setup(command(result({ status: 'done', summary: 'ok', next_wake: { at, task: 'Look at the build again.' } })), { unitSet: false });
    await first.runner.run();
    expect(first.stack.find('POST', /wake\/schedules$/)[0]?.options.body).toEqual({ name: NEXT_WAKE_NAME, at, task: 'Look at the build again.' });
    expect(first.lines.join('\n')).toMatch(`next wake set for ${at} (schedule wsc_next)`);
    expect(JSON.parse(readFileSync(join(first.workDir, `.runner-${AGENT}.state.json`), 'utf8'))).toMatchObject({ own_schedules: ['wsc_next'] });
  }, SLOW);

  it("moves the agent's own waiting wake-up to the new next wake when STACK says one already waits, and never the owner's", async () => {
    const at = TWO_HOURS_AHEAD();
    const own = new FakeStack()
      .on('POST', /\/wake\/schedules$/, () => {
        throw new RunnerApiError(400, 'INVALID_REQUEST', 'An agent without a STACK account may have 1 one-time wake-up of its own waiting.', { reason: 'own_wake_waiting' });
      })
      .on('GET', /\/wake\/schedules$/, () => ({
        schedules: [
          { id: 'wsc_owners', once: true, set_by_agent: false },
          { id: 'wsc_repeat', once: false, set_by_agent: false },
          { id: 'wsc_mine', once: true, set_by_agent: true },
        ],
      }))
      .on('PUT', /\/wake\/schedules\/[^/]+$/, () => ({ id: 'wsc_mine' }));
    const moved = setup(command(result({ status: 'done', summary: 'ok', next_wake: { at, task: 'Look again.' } })), { unitSet: false, stack: own });
    await moved.runner.run();
    const puts = own.find('PUT', /wake\/schedules\/[^/]+$/);
    expect(puts).toHaveLength(1);
    expect(puts[0]?.path).toMatch(/\/wake\/schedules\/wsc_mine$/);
    expect(puts[0]?.options.body).toEqual({ name: NEXT_WAKE_NAME, at, task: 'Look again.' });
    expect(own.find('GET', /wake\/schedules$/)[0]?.options.passport).toBeTruthy();
    expect(moved.lines.join('\n')).toMatch(`next wake moved to ${at} (schedule wsc_mine, the one the agent had waiting)`);
    expect(JSON.parse(readFileSync(join(moved.workDir, `.runner-${AGENT}.state.json`), 'utf8'))).toMatchObject({ own_schedules: ['wsc_mine'] });

    // Only the owner's are listed: nothing is moved.
    const owners = new FakeStack()
      .on('POST', /\/wake\/schedules$/, () => {
        throw new RunnerApiError(400, 'INVALID_REQUEST', 'one waiting', { reason: 'own_wake_waiting' });
      })
      .on('GET', /\/wake\/schedules$/, () => ({ schedules: [{ id: 'wsc_owners', once: true, set_by_agent: false }] }));
    const none = setup(command(result({ status: 'done', summary: 'ok', next_wake: { at, task: 'Look again.' } })), { unitSet: false, stack: owners });
    await none.runner.run();
    expect(owners.find('PUT', /wake\/schedules\/[^/]+$/)).toHaveLength(0);
    expect(none.lines.join('\n')).toMatch(/not set: one of the agent's own is said to wait, but none was found/);
  }, SLOW);

  it('keeps a next wake that waits for approval and sends it again only once STACK says it was approved', async () => {
    const at = TWO_HOURS_AHEAD();
    let approval = 'pending';
    const stack = new FakeStack()
      .on('POST', /\/wake\/schedules$/, (_path, options) => {
        if (!options.approval) throw new RunnerApiError(403, 'GOVERNANCE_APPROVAL_REQUIRED', 'A person approves this first.', { approval_id: 'gvr_next1', approval_url: 'https://x' });
        return { id: 'wsc_approved' };
      })
      .on('GET', /\/approvals\/[^/]+$/, () => ({ id: 'gvr_next1', status: approval, expires_at: DAY_AHEAD() }));
    const first = setup(command(result({ status: 'done', summary: 'ok', next_wake: { at, task: 'Again.' } })), { unitSet: false, stack });
    await first.runner.run();
    const pendingFile = join(first.workDir, `.next-wake-${AGENT}.json`);
    expect(JSON.parse(readFileSync(pendingFile, 'utf8'))).toEqual({ approval_id: 'gvr_next1', body: { name: NEXT_WAKE_NAME, at, task: 'Again.' } });
    expect(first.lines.join('\n')).toMatch(/waits for a person to approve request gvr_next1/);

    // Pending: the request is not sent again.
    const again = setup(command('// no wake comes'), { unitSet: false, stack, workDir: first.workDir });
    await again.runner.run();
    expect(existsSync(pendingFile)).toBe(true);
    expect(stack.find('POST', /wake\/schedules$/)).toHaveLength(1);
    expect(stack.find('GET', /approvals\/gvr_next1$/)[0]?.options.passport).toBeTruthy();

    // Approved: sent once, with the approval, and remembered as the runner's own.
    approval = 'approved';
    await again.runner.run();
    expect(existsSync(pendingFile)).toBe(false);
    const sent = stack.find('POST', /wake\/schedules$/);
    expect(sent).toHaveLength(2);
    expect(sent[1]?.options).toMatchObject({ approval: 'gvr_next1', body: { name: NEXT_WAKE_NAME, at, task: 'Again.' } });
    expect(again.lines.join('\n')).toMatch(/next wake for .* approved and set \(schedule wsc_approved\)/);
    expect(JSON.parse(readFileSync(join(first.workDir, `.runner-${AGENT}.state.json`), 'utf8'))).toMatchObject({ own_schedules: ['wsc_approved'] });
  }, SLOW);

  it('drops a waiting next wake without spending its approval when it was refused or its time has passed', async () => {
    const workDir = mkdtempSync(join(root, 'work-'));
    const pendingFile = join(workDir, `.next-wake-${AGENT}.json`);
    let status = 'rejected';
    const stack = new FakeStack([]).on('GET', /\/approvals\/[^/]+$/, () => ({ id: 'gvr_next2', status, expires_at: DAY_AHEAD() }));
    writeFileSync(pendingFile, JSON.stringify({ approval_id: 'gvr_next2', body: { name: NEXT_WAKE_NAME, at: TWO_HOURS_AHEAD(), task: 'Again.' } }));
    const refused = setup(command('// nothing'), { unitSet: false, stack, workDir });
    await refused.runner.run();
    expect(existsSync(pendingFile)).toBe(false);
    expect(refused.lines.join('\n')).toMatch(/given up: a person refused it/);

    status = 'approved';
    writeFileSync(pendingFile, JSON.stringify({ approval_id: 'gvr_next2', body: { name: NEXT_WAKE_NAME, at: new Date(Date.now() - 3600_000).toISOString(), task: 'Again.' } }));
    const late = setup(command('// nothing'), { unitSet: false, stack, workDir });
    await late.runner.run();
    expect(existsSync(pendingFile)).toBe(false);
    expect(late.lines.join('\n')).toMatch(/given up: its time passed before it was approved/);
    expect(stack.find('POST', /wake\/schedules$/)).toHaveLength(0);
  });

  it('sets a next wake only from a run that ended done', async () => {
    const failed = setup(command(result({ status: 'failed', summary: 'no', next_wake: { at: TWO_HOURS_AHEAD(), task: 'Again.' } })), { unitSet: false });
    await failed.runner.run();
    expect(failed.stack.find('POST', /wake\/schedules$/)).toHaveLength(0);
    expect(failed.lines.join('\n')).toMatch(/the run's next_wake is not set: only a run that ended done sets one \(this one failed\)/);
    const done = setup(command(result({ status: 'done', summary: 'ok', next_wake: { at: TWO_HOURS_AHEAD(), task: 'Again.' } })), { unitSet: false });
    await done.runner.run();
    expect(done.stack.find('POST', /wake\/schedules$/)).toHaveLength(1);
  });

  it('says that an earlier request for approval stays open when a new next wake replaces it', async () => {
    const workDir = mkdtempSync(join(root, 'work-'));
    writeFileSync(join(workDir, `.next-wake-${AGENT}.json`), JSON.stringify({ approval_id: 'gvr_old1', body: { name: NEXT_WAKE_NAME, at: TWO_HOURS_AHEAD(), task: 'Old.' } }));
    const stack = new FakeStack()
      .on('GET', /\/approvals\/[^/]+$/, () => ({ id: 'gvr_old1', status: 'pending', expires_at: DAY_AHEAD() }))
      .on('POST', /\/wake\/schedules$/, () => {
        throw new RunnerApiError(403, 'GOVERNANCE_APPROVAL_REQUIRED', 'A person approves this first.', { approval_id: 'gvr_new1' });
      });
    const { lines, runner } = setup(command(result({ status: 'done', summary: 'ok', next_wake: { at: TWO_HOURS_AHEAD(), task: 'New.' } })), { unitSet: false, stack, workDir });
    await runner.run();
    expect(JSON.parse(readFileSync(join(workDir, `.next-wake-${AGENT}.json`), 'utf8'))).toMatchObject({ approval_id: 'gvr_new1' });
    expect(lines.join('\n')).toMatch(/request gvr_old1\) is replaced by this one; that request stays open for a person until it expires/);
    // An approval id longer than the server takes is never used.
    writeFileSync(join(workDir, `.next-wake-${AGENT}.json`), JSON.stringify({ approval_id: `gvr_${'a'.repeat(65)}`, body: { name: NEXT_WAKE_NAME, at: TWO_HOURS_AHEAD(), task: 'x' } }));
    const long = setup(command('// nothing'), { unitSet: false, stack: new FakeStack([]), workDir });
    await long.runner.run();
    expect(existsSync(join(workDir, `.next-wake-${AGENT}.json`))).toBe(false);
    expect(long.stack.find('GET', /approvals/)).toHaveLength(0);
  }, SLOW);

  it('runs with the wake alone when the set has no unit to take', async () => {
    const stack = new FakeStack().on('POST', /\/unit-sets\/[^/]+\/next$/, () => ({ status: 'held', held: 2 }));
    const { lines, runner, runDir } = setup(command(`${dumpEnv}${result({ status: 'done', summary: 'ok' })}`), { stack });
    await runner.run();
    expect(JSON.parse(readFileSync(join(runDir(), 'brief.json'), 'utf8'))).toMatchObject({ unit: null });
    expect(stack.find('POST', /hand-in$|release$/)).toHaveLength(0);
    expect(lines.join('\n')).toMatch(/no unit to take from wst_abcdefgh1234 \(held\); running with the wake alone/);
  }, SLOW);

  it('skips a wake another caller acknowledged first, giving back the unit and the run Passport it took', async () => {
    const stack = new FakeStack().on('POST', /\/acknowledge$/, () => {
      throw new RunnerApiError(409, 'CONFLICT', 'This wake was already acknowledged: another caller has it.');
    });
    const { lines, runner, workDir } = setup(command(result({ status: 'done', summary: 'ok' })), { stack });
    await runner.run();
    expect(readdirSync(workDir).filter((name) => name.includes('wke_'))).toEqual([]);
    expect((stack.find('POST', /release$/)[0]?.options.body as { reason: string }).reason).toMatch(/gave the unit back without running it/);
    expect(stack.find('POST', /missions\/ms_2\/complete$/)).toHaveLength(1);
    expect(lines.join('\n')).toMatch(/wake wke_one skipped: another caller already acknowledged it/);
  });

  it('leaves the wake open when the unit set cannot be read, runs nothing and opens no billed Mission for it', async () => {
    const stack = new FakeStack().on('POST', /\/unit-sets\/[^/]+\/next$/, () => {
      throw new RunnerApiError(503, 'SERVICE_UNAVAILABLE', 'try again');
    });
    const { lines, runner, workDir } = setup(command(result({ status: 'done', summary: 'ok' })), { stack });
    await runner.run();
    expect(stack.find('POST', /acknowledge$/)).toHaveLength(0);
    expect(readdirSync(workDir).filter((name) => name.includes('wke_'))).toEqual([]);
    expect(stack.find('POST', /missions\/start$/)).toHaveLength(1);
    expect(lines.join('\n')).toMatch(/wake wke_one left for the next sweep, not counted \(STACK may answer later\): no unit could be taken/);
  });

  it('never gives a wake up over an outage: network errors, 5xx and 429 are tried again and not counted', async () => {
    const workDir = mkdtempSync(join(root, 'work-'));
    const answers = [
      () => new RunnerApiError(503, 'SERVICE_UNAVAILABLE', 'try again'),
      () => new RunnerApiError(429, 'RATE_LIMITED', 'slow down'),
      () => new Error('fetch failed'),
      () => new RunnerApiError(502, undefined, 'HTTP 502'),
    ];
    const stack = new FakeStack()
      .on('GET', /^\/v1\/agents\/[^/]+\/wakes$/, () => ({ wakes: [{ id: 'wke_outage', source: 'schedule', task: 'x', event: {} }], next_cursor: null }))
      .on('POST', /\/unit-sets\/[^/]+\/next$/, () => {
        throw (answers.shift() as () => Error)();
      });
    for (let sweep = 0; sweep < 4; sweep += 1) await setup(command('// never runs'), { stack, workDir }).runner.run();
    expect(stack.find('POST', /acknowledge$/)).toHaveLength(0);
    expect(stack.find('POST', /^\/v1\/work\/todos$/)).toHaveLength(0);
    expect(stack.find('POST', /missions\/start$/)).toHaveLength(4);
  });

  it('opens no Passport for a wake while the state file cannot be written', async () => {
    const workDir = mkdtempSync(join(root, 'work-'));
    mkdirSync(join(workDir, `.runner-${AGENT}.state.json`));
    const { stack, lines, runner } = setup(command(result({ status: 'done', summary: 'ok' })), { workDir });
    await runner.run();
    expect(stack.find('POST', /missions\/start$/)).toHaveLength(1);
    expect(stack.find('POST', /acknowledge$/)).toHaveLength(0);
    expect(lines.join('\n')).toMatch(/wake wke_one left for the next sweep: the state file cannot be written, so no Passport is opened for it/);
    expect(stack.find('POST', /release$/)[0]?.options.body).toMatchObject({ kind: 'returned' });
  });

  it('gives a wake up after its third failure: acknowledged plainly, a to-do item for a person, and never a billed Mission', async () => {
    const workDir = mkdtempSync(join(root, 'work-'));
    let acknowledged = false;
    const stack = new FakeStack()
      .on('GET', /^\/v1\/agents\/[^/]+\/wakes$/, () => ({ wakes: acknowledged ? [] : [{ id: 'wke_stuck', source: 'schedule', task: 'x', event: {} }], next_cursor: null }))
      .on('POST', /\/acknowledge$/, () => {
        acknowledged = true;
        return {};
      })
      .on('POST', /^\/v1\/work\/todos$/, () => ({ id: 'wow_1' }))
      .on('POST', /\/unit-sets\/[^/]+\/next$/, () => {
        throw new RunnerApiError(404, 'NOT_FOUND', 'No such unit set.');
      });
    const runs: Array<ReturnType<typeof setup>> = [];
    for (let sweep = 0; sweep < WAKE_FAILURES_BEFORE_PERSON + 1; sweep += 1) {
      const one = setup(command(result({ status: 'done', summary: 'ok' })), { stack, workDir });
      await one.runner.run();
      runs.push(one);
    }
    // One Mission per runner start (its own, for reading the queue); none for the stuck wake.
    expect(stack.find('POST', /missions\/start$/)).toHaveLength(WAKE_FAILURES_BEFORE_PERSON + 1);
    expect(stack.find('POST', /acknowledge$/).map((call) => call.options.body)).toEqual([{}]);
    const todos = stack.find('POST', /^\/v1\/work\/todos$/);
    expect(todos).toHaveLength(1);
    expect(todos[0]?.options.body).toMatchObject({ owner_kind: 'person', repository_key: 'folder:runs', text: expect.stringMatching(/gave up on wake wke_stuck .* after 3 refusals: no unit could be taken from wst_abcdefgh1234 \(404 NOT_FOUND/) });
    // The to-do item comes first, the acknowledgement after it.
    const order = stack.calls.map((call) => call.path);
    expect(order.indexOf('/v1/work/todos')).toBeLessThan(order.findIndex((path) => path.endsWith('/acknowledge')));
    expect(runs[2]?.lines.join('\n')).toMatch(/wake wke_stuck given up after 3 refusals/);
    expect(JSON.parse(readFileSync(join(workDir, `.runner-${AGENT}.state.json`), 'utf8'))).toMatchObject({ failures: {}, todos: {} });
  });

  it('caps the billed openings of a wake whose acknowledgement keeps failing, then gives it up', async () => {
    const workDir = mkdtempSync(join(root, 'work-'));
    let acknowledged = false;
    const stack = new FakeStack()
      .on('GET', /^\/v1\/agents\/[^/]+\/wakes$/, () => ({ wakes: acknowledged ? [] : [{ id: 'wke_ack', source: 'schedule', task: 'x', event: {} }], next_cursor: null }))
      .on('POST', /^\/v1\/work\/todos$/, () => ({ id: 'wow_9' }))
      .on('POST', /\/acknowledge$/, (_path, options) => {
        // The exclusive acknowledgement fails for good with a 5xx; the plain one of a give-up goes through.
        if ((options.body as { exclusive?: boolean }).exclusive) throw new RunnerApiError(503, 'SERVICE_UNAVAILABLE', 'down');
        acknowledged = true;
        return {};
      });
    for (let sweep = 0; sweep < WAKE_BILLED_ATTEMPTS_MAX + 2; sweep += 1) await setup(command('// never runs'), { stack, workDir, unitSet: false }).runner.run();
    // Each start opens the runner's own Mission; the wake's run was opened three times, never a fourth.
    const starts = stack.find('POST', /missions\/start$/);
    expect(starts.filter((call) => /run for wake wke_ack/.test(JSON.stringify(call.options.body)))).toHaveLength(WAKE_BILLED_ATTEMPTS_MAX);
    const todos = stack.find('POST', /^\/v1\/work\/todos$/);
    expect(todos).toHaveLength(1);
    expect(todos[0]?.options.body).toMatchObject({ text: expect.stringMatching(/gave up on wake wke_ack .* after its run was opened 3 times/) });
    expect(acknowledged).toBe(true);
    expect(JSON.parse(readFileSync(join(workDir, `.runner-${AGENT}.state.json`), 'utf8'))).toMatchObject({ billed: {}, todos: {} });
  });

  it('does not open a second give-up item when one for the wake is already open', async () => {
    const workDir = mkdtempSync(join(root, 'work-'));
    writeFileSync(join(workDir, `.runner-${AGENT}.state.json`), JSON.stringify({ failures: { wke_stuck: 3 }, own_schedules: [], todos: {} }));
    const stack = new FakeStack([{ id: 'wke_stuck', source: 'schedule', task: 'x', event: {} }]).on('GET', /^\/v1\/work\/todos\?/, () => ({
      todos: [
        { id: 'wow_other', text: { text: `The runner for ${AGENT} gave up on wake wke_else (source schedule) after 3 refusals.`, flag: null } },
        { id: 'wow_first', text: { text: `The runner for ${AGENT} gave up on wake wke_stuck (source schedule) after 3 refusals.`, flag: null } },
      ],
    }));
    await setup(command('// never runs'), { stack, workDir }).runner.run();
    expect(stack.find('GET', /^\/v1\/work\/todos\?/)[0]?.path).toMatch(/state=open.*owner_kind=person.*repository_key=folder%3Aruns/);
    expect(stack.find('POST', /^\/v1\/work\/todos$/)).toHaveLength(0);
    expect(stack.find('POST', /acknowledge$/).map((call) => call.options.body)).toEqual([{}]);
  });

  it('releases the unit as failed when the run breaks after the wake was taken', async () => {
    const workDir = mkdtempSync(join(root, 'work-'));
    const stack = new FakeStack().on('POST', /\/acknowledge$/, () => {
      // The work folder is gone once the wake is taken: the run folder cannot be made.
      rmSync(workDir, { recursive: true, force: true });
      writeFileSync(workDir, 'not a folder');
      return {};
    });
    const { lines, runner } = setup(command(result({ status: 'done', summary: 'ok' })), { stack, workDir });
    await runner.run();
    expect(stack.find('POST', /release$/).map((call) => call.options.body)).toEqual([expect.objectContaining({ kind: 'failed' })]);
    expect(lines.join('\n')).toMatch(/wake wke_one: the runner failed while handling it/);
    rmSync(workDir, { force: true });
  });

  it('acknowledges a given-up wake only once its to-do item exists, and never opens the item twice', async () => {
    const workDir = mkdtempSync(join(root, 'work-'));
    writeFileSync(join(workDir, `.runner-${AGENT}.state.json`), JSON.stringify({ failures: { wke_stuck: 3 }, own_schedules: [], todos: {} }));
    let acknowledged = false;
    let todoAnswer: () => unknown = () => {
      throw new RunnerApiError(503, 'SERVICE_UNAVAILABLE', 'try again');
    };
    let ackAnswer: () => unknown = () => {
      throw new RunnerApiError(503, 'SERVICE_UNAVAILABLE', 'try again');
    };
    const stack = new FakeStack()
      .on('GET', /^\/v1\/agents\/[^/]+\/wakes$/, () => ({ wakes: acknowledged ? [] : [{ id: 'wke_stuck', source: 'schedule', task: 'x', event: {} }], next_cursor: null }))
      .on('POST', /^\/v1\/work\/todos$/, () => todoAnswer())
      .on('POST', /\/acknowledge$/, () => {
        const answer = ackAnswer();
        acknowledged = true;
        return answer;
      });
    // The to-do item cannot be opened: the wake stays.
    await setup(command('// never runs'), { stack, workDir }).runner.run();
    expect(stack.find('POST', /acknowledge$/)).toHaveLength(0);
    // Opened, but the acknowledgement fails: kept, and the next sweep only acknowledges.
    todoAnswer = () => ({ id: 'wow_7' });
    await setup(command('// never runs'), { stack, workDir }).runner.run();
    expect(JSON.parse(readFileSync(join(workDir, `.runner-${AGENT}.state.json`), 'utf8'))).toMatchObject({ todos: { wke_stuck: 'wow_7' } });
    ackAnswer = () => ({});
    await setup(command('// never runs'), { stack, workDir }).runner.run();
    expect(stack.find('POST', /^\/v1\/work\/todos$/)).toHaveLength(2);
    expect(acknowledged).toBe(true);
    expect(JSON.parse(readFileSync(join(workDir, `.runner-${AGENT}.state.json`), 'utf8'))).toMatchObject({ failures: {}, todos: {} });
  });

  it('reads the queue page by page, so wakes behind a full page are reached', async () => {
    const stack = new FakeStack().on('GET', /^\/v1\/agents\/[^/]+\/wakes$/, (_path, options) => {
      const cursor = options.query?.['cursor'];
      if (cursor === undefined) return { wakes: [{ id: 'wke_page1', source: 'schedule', task: 'a', event: {} }], next_cursor: 'cur_1' };
      if (cursor === 'cur_1') return { wakes: [{ id: 'wke_page2', source: 'schedule', task: 'b', event: {} }], next_cursor: null };
      return { wakes: [], next_cursor: null };
    });
    stack.on('POST', /\/acknowledge$/, () => ({}));
    const { runner } = setup(command(result({ status: 'done', summary: 'ok' })), { stack, unitSet: false });
    await runner.run();
    expect(stack.find('POST', /acknowledge$/).map((call) => call.path.split('/').at(-2))).toEqual(['wke_page1', 'wke_page2']);
    expect(stack.find('GET', /\/wakes$/).map((call) => call.options.query?.['cursor'])).toEqual([undefined, 'cur_1', undefined, 'cur_1']);
  }, SLOW);

  it("acknowledges the runner's own next wake without a run when the set has no unit to take", async () => {
    const workDir = mkdtempSync(join(root, 'work-'));
    writeFileSync(join(workDir, `.runner-${AGENT}.state.json`), JSON.stringify({ failures: {}, own_schedules: ['wsc_own'] }));
    const stack = new FakeStack([{ id: 'wke_own', source: 'schedule', schedule_id: 'wsc_own', task: 'Look again.', event: { schedule_id: 'wsc_own' } }]).on(
      'POST',
      /\/unit-sets\/[^/]+\/next$/,
      () => ({ status: 'done' }),
    );
    const { lines, runner } = setup(command(result({ status: 'done', summary: 'ok' })), { stack, workDir });
    await runner.run();
    expect(readdirSync(workDir).filter((name) => name.includes('wke_'))).toEqual([]);
    expect(stack.find('POST', /acknowledge$/)[0]?.options.body).toEqual({ exclusive: true });
    expect(stack.find('POST', /missions\/start$/)).toHaveLength(1);
    expect(lines.join('\n')).toMatch(/wake wke_own acknowledged without a run: it is the runner's own next wake-up and wst_abcdefgh1234 has no unit to take \(done\)/);

    // Another wake with no unit still runs with the wake alone.
    const other = setup(command(`${dumpEnv}${result({ status: 'done', summary: 'ok' })}`), { stack: new FakeStack().on('POST', /\/unit-sets\/[^/]+\/next$/, () => ({ status: 'done' })), workDir });
    await other.runner.run();
    expect(other.stack.find('POST', /missions\/start$/)).toHaveLength(2);
  }, SLOW);

  it('stops for good when STACK calls a Passport revoked, and refuses to start again until a person deleted the file', async () => {
    const workDir = mkdtempSync(join(root, 'work-'));
    const stack = new FakeStack().on('GET', /^\/v1\/agents\/[^/]+\/wakes$/, () => {
      throw new RunnerApiError(401, 'PASSPORT_REVOKED', 'Passport has been revoked');
    });
    const first = setup(command('// never runs'), { stack, workDir, unitSet: false });
    await expect(first.runner.run()).rejects.toBeInstanceOf(RunnerHaltError);
    const stopped = join(workDir, `.runner-${AGENT}.stopped.json`);
    expect(JSON.parse(readFileSync(stopped, 'utf8'))).toMatchObject({ reason: 'revoked' });
    expect(first.lines.at(-1)).toBe('runner stopped');

    const fresh = new FakeStack();
    const second = setup(command('// never runs'), { stack: fresh, workDir, unitSet: false });
    await expect(second.runner.run()).rejects.toThrow(/issues no new Passport until a person .* deleted .*stopped\.json/);
    expect(fresh.calls).toEqual([]);
    rmSync(stopped);
    await second.runner.run();
    expect(fresh.find('POST', /missions\/start$/).length).toBeGreaterThan(0);
  }, SLOW);

  it('on a second signal kills the command, deletes the run Passport file and releases the unit before it returns', async () => {
    const stack = new FakeStack();
    const { runner, workDir } = setup(command('setTimeout(() => {}, 60000);'), { stack });
    const running = runner.run();
    const passports = join(workDir, '.passports');
    for (let i = 0; i < 200 && !(existsSync(passports) && readdirSync(passports).length > 0); i += 1) await new Promise((done) => setTimeout(done, 50));
    expect(readdirSync(passports)).toHaveLength(1);
    runner.killNow();
    expect(readdirSync(passports)).toEqual([]);
    expect(stack.syncCalls.map((call) => call.path)).toEqual(['/v1/work/units/wun_abcdefgh1234/release']);
    expect(stack.syncCalls[0]?.options.body).toMatchObject({ session_id: SESSION, kind: 'returned' });
    await running;
  }, SLOW);

  it('survives a failure inside a run: the run Passport is given back and the unit released', async () => {
    const stack = new FakeStack();
    const { lines, runner } = setup(command(result({ status: 'done', summary: 'ok' })), { stack });
    // Something inside the run throws after the wake was acknowledged.
    (runner as unknown as { runOnce: () => Promise<void> }).runOnce = async () => {
      throw new Error('disk full');
    };
    await runner.run();
    expect(stack.find('POST', /release$/)).toHaveLength(1);
    expect(stack.find('POST', /missions\/ms_2\/complete$/)).toHaveLength(1);
    expect(lines.join('\n')).toMatch(/the runner failed while handling it \(disk full\)/);
    expect(lines.at(-1)).toBe('runner stopped');
  });

  it('kills what the command started when the command itself exits on SIGTERM', async () => {
    const beat = join(root, `beat-${Date.now()}.txt`);
    const grandchild = `process.on('SIGTERM', () => {}); setInterval(() => require('fs').writeFileSync(${JSON.stringify(beat)}, String(Date.now())), 50);`;
    const exec = command(`require('child_process').spawn(process.execPath, ['-e', ${JSON.stringify(grandchild)}], { stdio: 'ignore' }); setTimeout(() => {}, 60000);`);
    const { runner } = setup(exec, { unitSet: false, timings: { runLimitMs: 1_500, killGraceMs: 1_000 } });
    await runner.run();
    await new Promise((done) => setTimeout(done, 300));
    const last = readFileSync(beat, 'utf8');
    await new Promise((done) => setTimeout(done, 500));
    expect(readFileSync(beat, 'utf8')).toBe(last);
  }, SLOW);

  it('serves one agent from one work folder at a time', () => {
    const dir = mkdtempSync(join(root, 'lock-'));
    const lockFile = join(dir, `.runner-${AGENT}.lock`);
    const host = hostname();
    // Another live process of this machine holds it: refused.
    const other = { host, pid: process.ppid, started: processStartTime(process.ppid) };
    const unlock = takeRunnerLock(dir, AGENT, other);
    expect(JSON.parse(readFileSync(lockFile, 'utf8'))).toEqual(other);
    expect(() => takeRunnerLock(dir, AGENT)).toThrow(/Another runner \(process \d+\) already serves/);
    expect(() => takeRunnerLock(dir, 'agt_another')).not.toThrow();
    unlock();
    takeRunnerLock(dir, AGENT)();

    // A lock of another machine is never taken over.
    writeFileSync(lockFile, JSON.stringify({ host: 'another-machine', pid: 1, started: null }));
    expect(() => takeRunnerLock(dir, AGENT)).toThrow(/instance another-machine, process 1\).*delete .*\.lock.*fixed --instance-id/);
    // Gone: taken over. This very process id (a container started again as PID 1): taken over. An earlier runner's plain id too.
    writeFileSync(lockFile, JSON.stringify({ host, pid: 2147483646, started: null }));
    takeRunnerLock(dir, AGENT)();
    writeFileSync(lockFile, JSON.stringify({ host, pid: process.pid, started: 'an-earlier-start' }));
    takeRunnerLock(dir, AGENT)();
    writeFileSync(lockFile, '2147483646\n');
    takeRunnerLock(dir, AGENT)();
    // A live process id used again by another process (its start time differs): taken over, where the start time can be read.
    if (processStartTime(process.ppid) !== null) {
      writeFileSync(lockFile, JSON.stringify({ host, pid: process.ppid, started: 'not-its-start' }));
      takeRunnerLock(dir, AGENT)();
    }
    // An empty lock may be one another runner is writing this moment: left alone for a minute, then taken over.
    writeFileSync(lockFile, '');
    expect(() => takeRunnerLock(dir, AGENT)).toThrow(/being taken by another runner just now/);
    expect(readFileSync(lockFile, 'utf8')).toBe('');
    const old = new Date(Date.now() - 2 * 60_000);
    utimesSync(lockFile, old, old);
    takeRunnerLock(dir, AGENT)();
    // No draft file is left behind.
    expect(readdirSync(dir).filter((name) => name.endsWith('.tmp'))).toEqual([]);
  });

  it('refuses to start on Windows', async () => {
    await expect(cmdRunner(['--agent', AGENT, '--exec', 'true', '--once'], 'win32')).rejects.toThrow(/does not run on Windows/);
  });
});

// ─── The command line and result.json ──────────────────────────────

describe('what the runner reads', () => {
  it('reads its flags and refuses what is out of range', () => {
    expect(parseRunnerArgs(['--agent', AGENT, '--exec', 'claude -p "$(cat brief.json)"', '--once'], '/srv')).toMatchObject({
      agentId: AGENT,
      unitSetId: null,
      sweepSeconds: 60,
      maxMinutes: 60,
      once: true,
    });
    expect(() => parseRunnerArgs(['--agent', AGENT])).toThrow(/--agent and --exec are required/);
    expect(() => parseRunnerArgs(['--agent', AGENT, '--exec', 'x', '--sweep-seconds', '5'])).toThrow(/at least 15/);
    expect(() => parseRunnerArgs(['--agent', AGENT, '--exec', 'x', '--max-minutes', '0'])).toThrow(/1 to 1440/);
    expect(() => parseRunnerArgs(['--agent', AGENT, '--exec', 'x', '--unit-set', 'wus_1'])).toThrow(/wst_/);
    expect(() => parseRunnerArgs(['--agent', AGENT, '--exec', 'x', 'extra'])).toThrow(/unexpected argument extra/);
    expect(parseRunnerArgs(['--agent', AGENT, '--exec', 'x']).instanceId).toBe(hostname());
    expect(parseRunnerArgs(['--agent', AGENT, '--exec', 'x', '--instance-id', 'runner-1']).instanceId).toBe('runner-1');
    expect(() => parseRunnerArgs(['--agent', AGENT, '--exec', 'x', '--instance-id', 'a b'])).toThrow(/--instance-id/);
    expect(parseRunnerArgs(['--agent', AGENT, '--exec', 'x']).shipSource).toBe(false);
    expect(parseRunnerArgs(['--agent', AGENT, '--exec', 'x', '--ship-source'])).toMatchObject({ shipSource: true, unitSetId: null });
    expect(() => parseRunnerArgs(['--agent', AGENT, '--exec', 'x', '--unit-set', SET, '--ship-source'])).toThrow(/--ship-source takes no --unit-set/);
  });

  it('uses only a well-formed result.json, and leaves out a next wake it cannot read', () => {
    const dir = mkdtempSync(join(root, 'result-'));
    expect(readRunResult(dir)).toMatchObject({ result: null, problem: 'no result.json' });
    writeFileSync(join(dir, 'result.json'), '{"status":"maybe"}');
    expect(readRunResult(dir).problem).toMatch(/no status/);
    writeFileSync(join(dir, 'result.json'), JSON.stringify({ status: 'done', summary: ' ok ', next_wake: { at: 'tomorrow', task: 'x' } }));
    const read = readRunResult(dir);
    expect(read.result).toEqual({ status: 'done', summary: 'ok' });
    expect(read.notes[0]).toMatch(/next_wake.at/);
    writeFileSync(join(dir, 'result.json'), JSON.stringify({ status: 'done', summary: 'ok', next_wake: { at: new Date(Date.now() + 5 * 60_000).toISOString(), task: 'soon' } }));
    expect(readRunResult(dir).notes[0]).toMatch(/at least 10 minutes ahead/);
    writeFileSync(join(dir, 'result.json'), `{"status":"done","summary":"${'x'.repeat(70 * 1024)}"}`);
    expect(readRunResult(dir).problem).toMatch(/over 65536 bytes/);
    rmSync(join(dir, 'result.json'));
    mkdirSync(join(dir, 'result.json'));
    expect(readRunResult(dir).problem).toMatch(/not a plain file/);
  });
});

// ─── Roles and the fallback to Gemini ──────────────────────────────

describe('the runner picks the agent by role and falls back to Gemini once', () => {
  const ROLES = 'default=claude:claude-test,triage=gemini:gemini-helium,code=claude-only:claude-big';
  const refused = (status: number, code: string) => [{ provider: 'anthropic', status, code }];
  /** A box stand-in: Claude's runs end on the refusals given, Gemini's end done. Each run writes its env.json. */
  const box = (refusals: unknown[], gemini: 'done' | 'refused' = 'done', claudeCommits: number | null = 0): string =>
    command(`${dumpEnv}
if (process.env.RUNNER_AGENT === 'gemini') {
  ${gemini === 'done' ? result({ status: 'done', summary: 'Done on Gemini.' }) : result({ status: 'failed', summary: 'Gemini busy.', gateway_refusals: [{ provider: 'google', status: 429, code: 'RATE_LIMITED' }] })}
  process.exit(${gemini === 'done' ? 0 : 1});
}
fs.writeFileSync('result.json', JSON.stringify({ status: 'failed', summary: 'The model was not there.', gateway_refusals: ${JSON.stringify(JSON.stringify(refusals))} === '' ? [] : JSON.parse(${JSON.stringify(JSON.stringify(refusals))})${claudeCommits === null ? '' : `, work_commits: ${claudeCommits}`} }));
process.exit(1);`);
  const runDirs = (workDir: string): string[] => readdirSync(workDir).filter((name) => name.includes('wke_')).sort();
  const envOf = (workDir: string, name: string): Record<string, string> => JSON.parse(readFileSync(join(workDir, name, 'env.json'), 'utf8')) as Record<string, string>;

  it('refuses to start without --role when the map names a Claude-only role', () => {
    const config: RunnerConfig = { agentId: AGENT, exec: 'x', unitSetId: SET, sweepSeconds: 60, maxMinutes: 60, workDir: root, once: true, instanceId: 'runner-test', role: null };
    const deps = (roles: string): RunnerDeps => ({ api: new FakeStack(), baseUrl: 'https://api.example.test', repository: { key: 'folder:runs', label: 'runs', branch: null, onDefaultBranch: false, linkedWorktree: false }, log: () => {}, env: { RUNNER_ROLES: roles } });
    expect(() => new Runner(config, deps(ROLES))).toThrow(/Claude-only role code, so the runner needs --role/);
    expect(() => new Runner(config, deps('default=claude,review=claude-only:claude-big'))).toThrow(/Claude-only role review/);
    expect(() => new Runner(config, deps('default=claude,triage=gemini'))).not.toThrow();
    expect(() => new Runner({ ...config, role: 'default' }, deps(ROLES))).not.toThrow();
  });

  it('runs a Claude run that ended on a refused model call once more on Gemini, under the same Passport', async () => {
    const { stack, lines, runner, workDir } = setup(box(refused(503, 'PROVIDER_CAPACITY_UNAVAILABLE')), { env: { RUNNER_ROLES: ROLES } });
    await runner.run();
    const dirs = runDirs(workDir);
    expect(dirs).toHaveLength(2);
    expect(dirs[1]).toMatch(/-fallback$/);
    expect(envOf(workDir, dirs[0]!)).toMatchObject({ RUNNER_AGENT: 'claude', RUNNER_MODEL: 'claude-test' });
    expect(envOf(workDir, dirs[1]!)).toMatchObject({ RUNNER_AGENT: 'gemini', RUNNER_MODEL: 'gemini-helium' });
    // The runner's own Mission and one for the run: both runs used the one run Passport, a single billed opening.
    expect(stack.find('POST', /^\/v1\/missions\/start$/)).toHaveLength(2);
    const runMissions = stack.find('POST', /^\/v1\/missions\/start$/).filter((call) => JSON.stringify(call.options.body).includes('run for wake'));
    expect(runMissions).toHaveLength(1);
    expect(stack.find('POST', /hand-in$/)).toHaveLength(1);
    expect(stack.find('POST', /release$/)).toHaveLength(0);
    expect(lines.join('\n')).toMatch(/refused model call \(503 PROVIDER_CAPACITY_UNAVAILABLE\); running it once on Gemini \(gemini-helium\)/);
  }, SLOW);

  it('falls back on a budget 402 and a 429, and not on Anthropic\'s 529 or a refusal a model does not fix', async () => {
    for (const [status, code, fallsBack] of [
      [402, 'BUDGET_EXCEEDED', true],
      [429, 'RATE_LIMITED', true],
      [529, 'overloaded_error', false],
      [402, 'CONTROLS_REQUIRED', false],
      [403, 'MISSION_DENIED', false],
    ] as const) {
      const { runner, workDir, stack } = setup(box(refused(status, code)), { env: { RUNNER_ROLES: ROLES } });
      await runner.run();
      expect(runDirs(workDir), `${status} ${code}`).toHaveLength(fallsBack ? 2 : 1);
      if (!fallsBack) expect(stack.find('POST', /release$/)[0]?.options.body, code).toMatchObject({ kind: 'failed' });
    }
  }, SLOW);

  it('does not run on Gemini a Claude run that left commits, or did not say: the unit goes back with a note', async () => {
    for (const [commits, words] of [[2, /left 2 commits/], [null, /did not say whether it left commits/]] as const) {
      const { stack, lines, runner, workDir } = setup(box(refused(503, 'PROVIDER_CAPACITY_UNAVAILABLE'), 'done', commits), { env: { RUNNER_ROLES: ROLES } });
      await runner.run();
      expect(runDirs(workDir), String(commits)).toHaveLength(1);
      const release = stack.find('POST', /release$/)[0]?.options.body as { kind: string; reason: string };
      expect(release.kind).toBe('returned');
      expect(release.reason).toMatch(words);
      expect(release.reason).toMatch(/Not run on Gemini/);
      expect(lines.join('\n')).toMatch(/not running it on Gemini, the unit goes back to wait for Claude/);
    }
  }, SLOW);

  it('reads a work.bundle in the run folder as work left, whatever the count says', () => {
    const dir = mkdtempSync(join(root, 'left-'));
    expect(workLeft(dir, { status: 'failed', summary: '', work_commits: 0 })).toBeNull();
    writeFileSync(join(dir, 'work.bundle'), 'x');
    expect(workLeft(dir, { status: 'failed', summary: '', work_commits: 0 })).toBe('left a work.bundle');
    expect(workLeft(dir, null)).toBe('left a work.bundle');
    rmSync(join(dir, 'work.bundle'));
    expect(workLeft(dir, null)).toBe('did not say whether it left commits');
  });

  it('opens a run that cannot fall back without the other model provider\'s connection', async () => {
    const services = [
      { service_name: 'anthropic', connection_id: 'scon_a', scopes: ['*'] },
      { service_name: 'google', connection_id: 'scon_g', scopes: ['*'] },
      { service_name: 'github', connection_id: 'scon_h', scopes: ['repo'] },
    ];
    const token = `h.${Buffer.from(JSON.stringify({ stk: { services } })).toString('base64url')}.s`;
    const stack = new FakeStack();
    let opened = 0;
    stack.on('POST', /^\/v1\/missions\/start$/, () => {
      opened += 1;
      return { mission_id: `ms_${opened}`, expires_at: '2099-01-01T00:00:00Z', passport: { token, jti: `jti_${opened}`, expires_at: new Date(Date.now() + 3_600_000).toISOString() } };
    });
    const { runner } = setup(box([]), { env: { RUNNER_ROLES: 'default=claude-only:claude-big' }, stack });
    await runner.run();
    const starts = stack.find('POST', /^\/v1\/missions\/start$/);
    expect(starts).toHaveLength(2);
    // The runner's own waiting Passport is not narrowed; the run's leaves out Google.
    expect((starts[0]!.options.body as { passport: Record<string, unknown> }).passport.scopes).toBeUndefined();
    expect((starts[1]!.options.body as { passport: Record<string, unknown> }).passport.scopes).toEqual([
      { service_connection_id: 'scon_a', scopes: ['*'] },
      { service_connection_id: 'scon_h', scopes: ['repo'] },
    ]);
  }, SLOW);

  it('does not fall back for a run that failed on its own', async () => {
    const { stack, runner, workDir } = setup(box([]), { env: { RUNNER_ROLES: ROLES } });
    await runner.run();
    expect(runDirs(workDir)).toHaveLength(1);
    expect(stack.find('POST', /release$/)[0]?.options.body).toMatchObject({ kind: 'failed' });
  }, SLOW);

  it('never sends a Claude-only role to Gemini: the unit is given back to wait for Claude', async () => {
    const stack = new FakeStack();
    stack.on('POST', /\/unit-sets\/[^/]+\/next$/, () => ({ status: 'unit', unit: { ...unitWith(null), task: { text: '[role:code] Fix the invoice total.', flag: null } }, earlier_attempts: [] }));
    const { lines, runner, workDir } = setup(box(refused(503, 'PROVIDER_CAPACITY_UNAVAILABLE')), { env: { RUNNER_ROLES: ROLES }, stack });
    await runner.run();
    const dirs = runDirs(workDir);
    expect(dirs).toHaveLength(1);
    expect(envOf(workDir, dirs[0]!)).toMatchObject({ RUNNER_AGENT: 'claude', RUNNER_MODEL: 'claude-big' });
    expect(stack.find('POST', /release$/)[0]?.options.body).toMatchObject({ kind: 'returned', reason: expect.stringMatching(/model was not available/) });
    expect(lines.join('\n')).toMatch(/role code is Claude's only, so it waits for Claude/);
  }, SLOW);

  it('keeps a security review on Claude even when the runner\'s own role is Gemini\'s', async () => {
    const stack = new FakeStack([{ id: 'wke_one', source: 'schedule', task: '[role:security-review] Review the branch.', event: {} }]);
    const { runner, workDir } = setup(box(refused(429, 'RATE_LIMITED')), { env: { RUNNER_ROLES: ROLES }, stack, unitSet: false, role: 'triage' });
    await runner.run();
    const dirs = runDirs(workDir);
    expect(dirs).toHaveLength(1);
    expect(envOf(workDir, dirs[0]!)['RUNNER_AGENT']).toBe('claude');
  }, SLOW);

  it('gives the unit back when the Gemini retry is refused too', async () => {
    const { stack, runner, workDir } = setup(box(refused(503, 'PROVIDER_CAPACITY_UNAVAILABLE'), 'refused'), { env: { RUNNER_ROLES: ROLES } });
    await runner.run();
    expect(runDirs(workDir)).toHaveLength(2);
    expect(stack.find('POST', /release$/)[0]?.options.body).toMatchObject({ kind: 'returned' });
  }, SLOW);

  it('runs a Gemini role on Gemini from the wake\'s tag, and the runner\'s --role when the run names none', async () => {
    const tagged = new FakeStack([{ id: 'wke_one', source: 'schedule', task: '[role:triage] Sort the new issues.', event: {} }]);
    const first = setup(command(`${dumpEnv}${result({ status: 'done', summary: 'ok' })}`), { env: { RUNNER_ROLES: ROLES }, stack: tagged, unitSet: false });
    await first.runner.run();
    expect(JSON.parse(readFileSync(join(first.runDir(), 'env.json'), 'utf8'))).toMatchObject({ RUNNER_AGENT: 'gemini', RUNNER_MODEL: 'gemini-helium' });

    const second = setup(command(`${dumpEnv}${result({ status: 'done', summary: 'ok' })}`), { env: { RUNNER_ROLES: ROLES }, unitSet: false, role: 'triage' });
    await second.runner.run();
    expect(JSON.parse(readFileSync(join(second.runDir(), 'env.json'), 'utf8'))).toMatchObject({ RUNNER_AGENT: 'gemini' });
  }, SLOW);

  it('without a role map runs RUNNER_AGENT and RUNNER_MODEL as before, with no fallback', async () => {
    const { runner, workDir } = setup(box(refused(503, 'PROVIDER_CAPACITY_UNAVAILABLE')), { env: { RUNNER_MODEL: 'claude-own' } });
    await runner.run();
    const dirs = runDirs(workDir);
    expect(dirs).toHaveLength(1);
    expect(envOf(workDir, dirs[0]!)).toMatchObject({ RUNNER_AGENT: 'claude', RUNNER_MODEL: 'claude-own' });
  }, SLOW);

  it('refuses to start on a role map that gives code or the security review to Gemini, or is malformed', () => {
    for (const roles of ['code=gemini:gemini-helium', 'security-review=gemini', 'triage=codex', 'triage', 'Triage=gemini', 'a=claude,a=gemini']) {
      expect(() => setup('true', { env: { RUNNER_ROLES: roles } }), roles).toThrow(/RUNNER_ROLES/);
    }
    expect(() => setup('true', { env: { RUNNER_AGENT: 'codex' } })).toThrow(/RUNNER_AGENT/);
    expect(() => setup('true', { env: { RUNNER_FALLBACK_MODEL: 'a b' } })).toThrow(/RUNNER_FALLBACK_MODEL/);
    expect(() => setup('true', { env: { RUNNER_BEDROCK_MODEL: 'claude-opus' } })).toThrow(/RUNNER_BEDROCK_MODEL/);
    expect(() => setup('true', { env: { RUNNER_BEDROCK_MODEL: 'global.anthropic.claude-opus-5-6', RUNNER_BEDROCK_SMALL_MODEL: 'meta.llama3' } })).toThrow(/RUNNER_BEDROCK_SMALL_MODEL/);
    expect(() => setup('true', { env: { RUNNER_BEDROCK_MODEL: 'global.anthropic.claude-opus-5-6', RUNNER_BEDROCK_REGION: 'eu north' } })).toThrow(/RUNNER_BEDROCK_REGION/);
    expect(() => setup('true', { env: { RUNNER_BEDROCK_REGION: 'eu-north-1' } })).toThrow(/go with RUNNER_BEDROCK_MODEL/);
    expect(() => parseRunnerArgs(['--agent', AGENT, '--exec', 'x', '--role', 'Not A Role'])).toThrow(/--role/);
    expect(parseRunnerArgs(['--agent', AGENT, '--exec', 'x', '--role', 'triage']).role).toBe('triage');
  });
});

// ─── The Claude-only roles' fallback: Claude through Amazon Bedrock ──────────────────────────────

describe('a Claude-only role falls back on Claude through Bedrock, never on Gemini', () => {
  const ROLES = 'default=claude:claude-test,code=claude-only:claude-sonnet-5-6';
  const BEDROCK = { RUNNER_ROLES: ROLES, RUNNER_BEDROCK_MODEL: 'global.anthropic.claude-sonnet-5-6,global.anthropic.claude-opus-5-6', RUNNER_BEDROCK_SMALL_MODEL: 'eu.anthropic.claude-haiku-5-5' };
  /** Anthropic's runs end refused; a Bedrock run ends done, or refused on its spend cap; a Gemini run ends done. */
  const box = (bedrock: 'done' | 'capped'): string =>
    command(`${dumpEnv}
if (process.env.RUNNER_AGENT === 'gemini') {
  ${result({ status: 'done', summary: 'Done on Gemini.' })}
  process.exit(0);
}
if (process.env.RUNNER_PROVIDER === 'bedrock') {
  ${bedrock === 'done'
    ? result({ status: 'done', summary: 'Done on Bedrock.' })
    : result({ status: 'failed', summary: 'Capped.', gateway_refusals: [{ provider: 'bedrock', status: 402, code: 'PROVIDER_SPEND_CAP_REACHED' }], work_commits: 0 })}
  process.exit(${bedrock === 'done' ? 0 : 1});
}
${result({ status: 'failed', summary: 'The model was not there.', gateway_refusals: [{ provider: 'anthropic', status: 402, code: 'BUDGET_EXCEEDED' }], work_commits: 0 })}
process.exit(1);`);
  const runDirs = (workDir: string): string[] => readdirSync(workDir).filter((name) => name.includes('wke_')).sort();
  const envOf = (workDir: string, name: string): Record<string, string> => JSON.parse(readFileSync(join(workDir, name, 'env.json'), 'utf8')) as Record<string, string>;
  const codeUnit = (): FakeStack => {
    const stack = new FakeStack();
    stack.on('POST', /\/unit-sets\/[^/]+\/next$/, () => ({ status: 'unit', unit: { ...unitWith(null), task: { text: '[role:code] Fix the invoice total.', flag: null } }, earlier_attempts: [] }));
    return stack;
  };

  it('runs a code run Anthropic refused once more on Claude through Bedrock, with the Bedrock pins', async () => {
    const stack = codeUnit();
    const { lines, runner, workDir } = setup(box('done'), { env: BEDROCK, stack });
    await runner.run();
    const dirs = runDirs(workDir);
    expect(dirs).toHaveLength(2);
    expect(dirs[1]).toMatch(/-bedrock$/);
    expect(envOf(workDir, dirs[0]!)).toMatchObject({ RUNNER_AGENT: 'claude', RUNNER_MODEL: 'claude-sonnet-5-6', RUNNER_PROVIDER: '' });
    // Sonnet falls back to Sonnet, never to the Opus the machine also lists.
    expect(envOf(workDir, dirs[1]!)).toMatchObject({
      RUNNER_AGENT: 'claude',
      RUNNER_MODEL: 'global.anthropic.claude-sonnet-5-6',
      RUNNER_PROVIDER: 'bedrock',
      RUNNER_SMALL_MODEL: 'eu.anthropic.claude-haiku-5-5',
      RUNNER_AWS_REGION: 'eu-north-1',
    });
    expect(stack.find('POST', /hand-in$/)).toHaveLength(1);
    expect(lines.join('\n')).toMatch(/role code is Claude's only, running it once on Claude through Bedrock \(global\.anthropic\.claude-sonnet-5-6\)/);
  }, SLOW);

  it('does not run on Bedrock when no model the machine lists is the run\'s own: it waits for Claude', async () => {
    const stack = codeUnit();
    const { lines, runner, workDir } = setup(box('done'), { env: { ...BEDROCK, RUNNER_BEDROCK_MODEL: 'global.anthropic.claude-opus-5-6' }, stack });
    await runner.run();
    expect(runDirs(workDir)).toHaveLength(1);
    expect(stack.find('POST', /release$/)[0]?.options.body).toMatchObject({ kind: 'returned' });
    expect(lines.join('\n')).toMatch(/no Bedrock model the machine lists is the run's own \(claude-sonnet-5-6\)/);
  }, SLOW);

  it('gives the unit back to wait for Claude when Bedrock refuses too, and never tries Gemini', async () => {
    const stack = codeUnit();
    const { lines, runner, workDir } = setup(box('capped'), { env: BEDROCK, stack });
    await runner.run();
    const dirs = runDirs(workDir);
    expect(dirs).toHaveLength(2);
    expect(dirs.map((dir) => envOf(workDir, dir)['RUNNER_AGENT'])).toEqual(['claude', 'claude']);
    expect(stack.find('POST', /release$/)[0]?.options.body).toMatchObject({ kind: 'returned' });
    expect(lines.join('\n')).toMatch(/on Bedrock ended on a refused model call \(402 PROVIDER_SPEND_CAP_REACHED\); it waits for Claude/);
  }, SLOW);

  it('leaves every other Claude role on its Gemini fallback', async () => {
    const { runner, workDir } = setup(box('done'), { env: BEDROCK });
    await runner.run();
    const dirs = runDirs(workDir);
    expect(dirs).toHaveLength(2);
    expect(dirs[1]).toMatch(/-fallback$/);
    expect(envOf(workDir, dirs[1]!)).toMatchObject({ RUNNER_AGENT: 'gemini', RUNNER_PROVIDER: '' });
  }, SLOW);

  it('without RUNNER_BEDROCK_MODEL a Claude-only role waits for Claude as before', async () => {
    const stack = codeUnit();
    const { runner, workDir } = setup(box('done'), { env: { RUNNER_ROLES: ROLES }, stack });
    await runner.run();
    expect(runDirs(workDir)).toHaveLength(1);
    expect(stack.find('POST', /release$/)[0]?.options.body).toMatchObject({ kind: 'returned' });
  }, SLOW);

  it('opens the code run with Anthropic and Bedrock and without Google', async () => {
    const services = [
      { service_name: 'anthropic', connection_id: 'scon_a', scopes: ['*'] },
      { service_name: 'google', connection_id: 'scon_g', scopes: ['*'] },
      { service_name: 'bedrock', connection_id: 'scon_b', scopes: ['*'] },
      { service_name: 'github', connection_id: 'scon_h', scopes: ['repo'] },
    ];
    const token = `h.${Buffer.from(JSON.stringify({ stk: { services } })).toString('base64url')}.s`;
    const stack = codeUnit();
    let opened = 0;
    stack.on('POST', /^\/v1\/missions\/start$/, () => {
      opened += 1;
      return { mission_id: `ms_${opened}`, expires_at: '2099-01-01T00:00:00Z', passport: { token, jti: `jti_${opened}`, expires_at: new Date(Date.now() + 3_600_000).toISOString() } };
    });
    const { runner } = setup(box('done'), { env: BEDROCK, stack, role: 'code' });
    await runner.run();
    const starts = stack.find('POST', /^\/v1\/missions\/start$/);
    expect((starts[1]!.options.body as { passport: { scopes: Array<{ service_connection_id: string }> } }).passport.scopes.map((s) => s.service_connection_id)).toEqual(['scon_a', 'scon_b', 'scon_h']);
  }, SLOW);
});

// ─── Claude Code's own limits: compaction, effort and the dollar cap ─────

describe('each Claude run carries its limits, and a run over its dollar cap goes back to be split', () => {
  const ROLES = 'default=claude:claude-test,triage=gemini:gemini-helium,code=claude-only:claude-sonnet-5-6';
  const LIMITS = { RUNNER_ROLES: ROLES, RUNNER_ROLE_EFFORT: 'code=high,default=low', RUNNER_ROLE_BUDGET_USD: 'code=8,default=2', RUNNER_BEDROCK_MODEL: 'global.anthropic.claude-sonnet-5-6' };
  const runDirs = (workDir: string): string[] => readdirSync(workDir).filter((name) => name.includes('wke_')).sort();
  const envOf = (workDir: string, name: string): Record<string, string> => JSON.parse(readFileSync(join(workDir, name, 'env.json'), 'utf8')) as Record<string, string>;
  const done = command(`${dumpEnv}\n${result({ status: 'done', summary: 'Done.' })}`);
  /** Every run stops at its cap, as the box writes it; the refusal beside it must not count as "the model was not there". */
  const capped = command(`${dumpEnv}
${result({ status: 'failed', summary: 'the agent stopped at its dollar cap of $8', budget_exceeded: true, cost_usd: 8.12, work_commits: 0, gateway_refusals: [{ provider: 'anthropic', status: 402, code: 'BUDGET_EXCEEDED' }] })}
process.exit(1);`);
  const unitStack = (text: string, earlier: unknown[] = []): FakeStack => {
    const stack = new FakeStack();
    stack.on('POST', /\/unit-sets\/[^/]+\/next$/, () => ({ status: 'unit', unit: { ...unitWith(null), task: { text, flag: null } }, earlier_attempts: earlier }));
    return stack;
  };

  it('passes the role\'s effort and dollar cap, and compacts at 100,000 tokens', async () => {
    const stack = unitStack('[role:code] Fix the invoice total.');
    const { runner, workDir } = setup(done, { env: LIMITS, stack });
    await runner.run();
    expect(envOf(workDir, runDirs(workDir)[0]!)).toMatchObject({ RUNNER_AGENT: 'claude', RUNNER_EFFORT: 'high', RUNNER_MAX_BUDGET_USD: '8', RUNNER_AUTO_COMPACT_WINDOW: '100000' });
  }, SLOW);

  it('takes default for a role not listed, more tokens when the machine says so, and gives Gemini none of them', async () => {
    const plain = setup(done, { env: { ...LIMITS, RUNNER_AUTO_COMPACT_WINDOW: '200000' } });
    await plain.runner.run();
    expect(envOf(plain.workDir, runDirs(plain.workDir)[0]!)).toMatchObject({ RUNNER_EFFORT: 'low', RUNNER_MAX_BUDGET_USD: '2', RUNNER_AUTO_COMPACT_WINDOW: '200000' });
    const gemini = setup(done, { env: LIMITS, stack: unitStack('[role:triage] Sort the issues.') });
    await gemini.runner.run();
    expect(envOf(gemini.workDir, runDirs(gemini.workDir)[0]!)).toMatchObject({ RUNNER_AGENT: 'gemini', RUNNER_EFFORT: '', RUNNER_MAX_BUDGET_USD: '', RUNNER_AUTO_COMPACT_WINDOW: '' });
  }, SLOW);

  it('refuses to start on a bad limit', () => {
    for (const env of [
      { RUNNER_AUTO_COMPACT_WINDOW: '99999' },
      { RUNNER_AUTO_COMPACT_WINDOW: 'auto' },
      { RUNNER_ROLE_BUDGET_USD: 'code=0' },
      { RUNNER_ROLE_EFFORT: 'code=ultra' },
    ]) {
      expect(() => setup('true', { env }), JSON.stringify(env)).toThrow(/RUNNER_/);
    }
  });

  it('ends a run at its cap as too big for its budget: no Bedrock, no Gemini, released as failed with its mark', async () => {
    const stack = unitStack('[role:code] Fix the invoice total.');
    const { lines, runner, workDir } = setup(capped, { env: LIMITS, stack });
    await runner.run();
    expect(runDirs(workDir)).toHaveLength(1);
    const release = stack.find('POST', /release$/);
    expect(release).toHaveLength(1);
    const body = release[0]!.options.body as { kind: string; reason: string };
    expect(body.kind).toBe('failed');
    expect(body.reason).toContain(overBudgetTag(budgetDigest('[role:code] Fix the invoice total.', 'claude-sonnet-5-6', 8)));
    expect(body.reason).toMatch(/cap of \$8 \(Claude Code's estimate: \$8\.12\)/);
    expect(stack.find('POST', /hand-in$/)).toHaveLength(0);
    expect(lines.join('\n')).toMatch(/ended: stopped at its dollar cap/);
    expect(lines.join('\n')).not.toMatch(/running it once on/);
  }, SLOW);

  it('never runs a role with a Gemini fallback on Gemini for being over its cap', async () => {
    const { runner, workDir, stack } = setup(capped, { env: LIMITS });
    await runner.run();
    expect(runDirs(workDir)).toHaveLength(1);
    expect((stack.find('POST', /release$/)[0]!.options.body as { kind: string }).kind).toBe('failed');
  }, SLOW);

  it('does not run again a unit too big for its budget until it was split, retagged, or given another model or cap', async () => {
    const text = '[role:code] Fix the invoice total.';
    const earlier = [{ outcome: 'failed', reason: { text: `The runner's run on wake wke_1 stopped at its dollar cap. ${overBudgetTag(budgetDigest(text, 'claude-sonnet-5-6', 8))}: the run stopped at its cap of $8.`, flag: null }, started_at: '2026-12-22T10:00:00Z' }];
    const same = setup(done, { env: LIMITS, stack: unitStack(text, earlier) });
    await same.runner.run();
    expect(runDirs(same.workDir)).toHaveLength(0);
    expect((same.stack.find('POST', /release$/)[0]!.options.body as { kind: string }).kind).toBe('failed');
    expect(same.lines.join('\n')).toMatch(/too big for its budget before and has not changed; not running it again/);
    // Split into a smaller unit (new words), or given a bigger cap: it runs.
    const split = setup(done, { env: LIMITS, stack: unitStack('[role:code] Fix the invoice total rounding only.', earlier) });
    await split.runner.run();
    expect(runDirs(split.workDir)).toHaveLength(1);
    const bigger = setup(done, { env: { ...LIMITS, RUNNER_ROLE_BUDGET_USD: 'code=12,default=2' }, stack: unitStack(text, earlier) });
    await bigger.runner.run();
    expect(runDirs(bigger.workDir)).toHaveLength(1);
  }, SLOW);
});

// ─── STACK's code on the box (--ship-source) ───────────────────────

describe("with --ship-source a run works on STACK's main and hands its commits in as a change", () => {
  /** A token of GitHub's shape that exists nowhere else. */
  const TOKEN = `ghs_${'K3v'.repeat(12)}`;
  const EMPTY = join(root, 'empty-gitconfig');
  writeFileSync(EMPTY, '');
  const gitEnv = { PATH: process.env['PATH'] ?? '', SystemRoot: process.env['SystemRoot'] ?? '', GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: EMPTY, GIT_AUTHOR_NAME: 'Test', GIT_AUTHOR_EMAIL: 'test@example.invalid', GIT_COMMITTER_NAME: 'Test', GIT_COMMITTER_EMAIL: 'test@example.invalid' };
  const gitIn = (cwd: string, args: string[]): string => {
    const done = spawnSync('git', args, { cwd, env: gitEnv });
    if (done.status !== 0) throw new Error(`git ${args.join(' ')}: ${done.stderr.toString()}`);
    return done.stdout.toString().trim();
  };

  /** A stand-in for GitHub's main. */
  function upstream(): { url: string; main: string } {
    const dir = mkdtempSync(join(root, 'upstream-'));
    gitIn(dir, ['init', '--quiet', '--initial-branch', 'main']);
    mkdirSync(join(dir, 'src'));
    writeFileSync(join(dir, 'src', 'invoice.ts'), 'export const total = 1;\n');
    gitIn(dir, ['add', '-A']);
    gitIn(dir, ['commit', '--quiet', '-m', 'start']);
    return { url: pathToFileURL(dir).href, main: gitIn(dir, ['rev-parse', 'HEAD']) };
  }

  /** The box, as a node script: clones RUNNER_REPO at RUNNER_REPO_REF, commits on its branch and bundles as the entrypoint does. */
  function box(options: { commit: boolean; commits?: number | null }): string {
    const commits = options.commits === undefined ? (options.commit ? 1 : 0) : options.commits;
    return command(`
const { execFileSync } = require('child_process');
const env = { ...process.env, GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: ${JSON.stringify(EMPTY)}, GIT_AUTHOR_NAME: 'Box', GIT_AUTHOR_EMAIL: 'box@runner.invalid', GIT_COMMITTER_NAME: 'Box', GIT_COMMITTER_EMAIL: 'box@runner.invalid' };
const run = (args, cwd) => execFileSync('git', args, { cwd, env }).toString().trim();
${dumpEnv}
run(['clone', '--quiet', '--no-local', '--branch', process.env.RUNNER_REPO_REF, process.env.RUNNER_REPO, 'repo'], '.');
const base = run(['rev-parse', 'HEAD'], 'repo');
if (base !== process.env.RUNNER_REPO_COMMIT) throw new Error('the clone is not at the recorded commit');
run(['checkout', '-q', '-b', 'runner/' + process.env.STACK_WAKE_ID], 'repo');
if (${options.commit}) {
  fs.writeFileSync('repo/src/invoice.ts', 'export const total = 2;\\n');
  run(['add', '-A'], 'repo');
  run(['commit', '-q', '-m', 'Fix the total'], 'repo');
  run(['bundle', 'create', '../work.bundle', '--branches', '--not', base], 'repo');
}
fs.writeFileSync('result.json', JSON.stringify(Object.assign({ status: 'done', summary: 'Fixed the total.' }, ${commits === null ? '{}' : `{ work_commits: ${commits} }`})));
`);
  }

  function shipStack(): FakeStack {
    return new FakeStack()
      .on('POST', /^\/v1\/ship\/work\/source-token$/, () => ({ token: TOKEN, expires_at: HOUR_AHEAD(), repository: 'getstack-run/stack-cloud' }))
      .on('POST', /^\/v1\/ship\/work\/units\/[^/]+\/hand-in$/, () => ({ unit: { state: 'input_required' }, attempt: {}, commit: 'c'.repeat(40), branch: 'stack/work/wun_abcdefgh1234-0a1b2c' }));
  }

  const SHIP_HAND_IN = /^\/v1\/ship\/work\/units\/wun_abcdefgh1234\/hand-in$/;
  const PLAIN_HAND_IN = /^\/v1\/work\/units\/wun_abcdefgh1234\/hand-in$/;

  function everyFile(dir: string): Array<{ path: string; bytes: Buffer }> {
    const out: Array<{ path: string; bytes: Buffer }> = [];
    for (const name of readdirSync(dir, { withFileTypes: true })) {
      const path = join(dir, name.name);
      if (name.isDirectory()) out.push(...everyFile(path));
      else if (name.isFile()) out.push({ path, bytes: readFileSync(path) });
    }
    return out;
  }

  it.each(['none', 'off', 'reviews_waiting'])('starts nothing and bills nothing when STACK has no unit for it (%s)', async (status) => {
    const { stack, lines, runner, workDir } = setup(command('// never runs'), { stack: shipStack().on('POST', /^\/v1\/ship\/work\/next$/, () => ({ status })), shipSource: upstream() });
    await runner.run();

    expect(stack.find('POST', /^\/v1\/ship\/work\/next$/)).toHaveLength(1);
    expect(stack.find('POST', /\/unit-sets\//)).toHaveLength(0);
    expect(stack.find('POST', /\/acknowledge$/)).toHaveLength(1);
    expect(stack.find('POST', /^\/v1\/ship\/work\/source-token$/)).toHaveLength(0);
    expect(readdirSync(workDir).filter((name) => name.includes('wke_'))).toHaveLength(0);
    expect(lines.join('\n')).toContain(`STACK has no unit to take (${status})`);
  });

  it('refreshes the mirror before the billed run, clones it at the recorded commit, and sends the files; the token is nowhere but the fetch', async () => {
    const up = upstream();
    const { stack, lines, runner, runDir, workDir } = setup(box({ commit: true }), { stack: shipStack(), shipSource: up });
    await runner.run();

    const order = stack.calls.map((call) => `${call.method} ${call.path}`);
    expect(order.indexOf('POST /v1/ship/work/source-token')).toBeGreaterThan(order.indexOf(`GET /v1/agents/${AGENT}/wakes/wke_one`));
    expect(order.indexOf('POST /v1/ship/work/source-token')).toBeLessThan(order.lastIndexOf('POST /v1/missions/start'));
    expect(stack.find('POST', /source-token$/)[0]?.options).toMatchObject({ body: {}, passport: 'ppt_1' });

    expect(stack.find('POST', SHIP_HAND_IN)).toHaveLength(1);
    expect(stack.find('POST', PLAIN_HAND_IN)).toHaveLength(0);
    expect(stack.find('POST', /release$/)).toHaveLength(0);
    expect(stack.find('POST', SHIP_HAND_IN)[0]?.options).toMatchObject({
      passport: 'ppt_1',
      body: {
        session_id: SESSION,
        base: up.main,
        summary: 'Fixed the total.',
        files: [{ path: 'src/invoice.ts', mode: '100644', content: Buffer.from('export const total = 2;\n').toString('base64') }],
      },
    });

    const env = JSON.parse(readFileSync(join(runDir(), 'env.json'), 'utf8')) as Record<string, string>;
    expect(env['RUNNER_REPO']).toBe(join(workDir, '.ship-source', 'stack-cloud.git'));
    expect(env).toMatchObject({ RUNNER_REPO_REF: 'main', RUNNER_REPO_COMMIT: up.main });
    const basic = Buffer.from(`x-access-token:${TOKEN}`).toString('base64');
    expect(JSON.stringify(env)).not.toContain(TOKEN);
    expect(JSON.stringify(env)).not.toContain(basic);
    expect(lines.join('\n')).not.toContain(TOKEN);
    expect(lines.join('\n')).toMatch(/unit wun_abcdefgh1234 handed in with its change of 1 file as commit c{40} on stack\/work\//);
    for (const file of everyFile(workDir)) {
      expect(file.bytes.includes(TOKEN), file.path).toBe(false);
      expect(file.bytes.includes(basic), file.path).toBe(false);
    }
    // The bundle is kept in the run folder.
    expect(existsSync(join(runDir(), 'work.bundle'))).toBe(true);
  }, SLOW);

  it('gives the unit back untried, opens no billed run and takes no wake when main cannot be fetched', async () => {
    const marker = join(root, `ran-${Date.now()}`);
    const { stack, lines, runner } = setup(command(`fs.writeFileSync(${JSON.stringify(marker)}, 'ran');`), {
      stack: shipStack(),
      shipSource: { url: pathToFileURL(join(root, 'no-such-upstream.git')).href },
    });
    await runner.run();
    expect(existsSync(marker)).toBe(false);
    expect(stack.find('POST', /^\/v1\/missions\/start$/)).toHaveLength(1);
    expect(stack.find('POST', /acknowledge$/)).toHaveLength(0);
    expect(stack.find('POST', /release$/)[0]?.options.body).toMatchObject({ kind: 'returned', reason: expect.stringMatching(/could not be brought up to date .*does not run on old code/) });
    expect(lines.join('\n')).not.toContain(TOKEN);
  }, SLOW);

  it("releases the unit as failed with STACK's words when STACK refuses the change", async () => {
    const up = upstream();
    const stack = shipStack().on('POST', /^\/v1\/ship\/work\/units\/[^/]+\/hand-in$/, () => {
      throw new RunnerApiError(422, 'SHIP_WORK_CHANGE_REFUSED', 'The change changes nothing on main.');
    });
    const { runner } = setup(box({ commit: true }), { stack, shipSource: up });
    await runner.run();
    expect(stack.find('POST', SHIP_HAND_IN)).toHaveLength(1);
    expect(stack.find('POST', /release$/)[0]?.options.body).toMatchObject({ kind: 'failed', reason: expect.stringMatching(/STACK refused its change: The change changes nothing on main\./) });
  }, SLOW);

  it('looks at the unit after a 503 and never hands it in twice', async () => {
    const up = upstream();
    let posts = 0;
    const stack = shipStack()
      .on('POST', /^\/v1\/ship\/work\/units\/[^/]+\/hand-in$/, () => {
        posts += 1;
        throw new RunnerApiError(503, 'SHIP_WORK_GITHUB_UNAVAILABLE', 'Try again later.');
      })
      .on('GET', /^\/v1\/work\/units\/[^/]+$/, () => ({ unit: { state: 'input_required' }, holder: { session_id: SESSION }, attempts: [{ session_id: SESSION, commit: 'c'.repeat(40) }] }));
    const { runner, lines } = setup(box({ commit: true }), { stack, shipSource: up });
    await runner.run();
    expect(posts).toBe(1);
    expect(stack.find('POST', /release$/)).toHaveLength(0);
    expect(lines.join('\n')).toMatch(/handed in with its change \(the earlier answer was lost; STACK holds it\)/);
  }, SLOW);

  it('sends the change again after a 503 only while the unit is still held and not handed in, and gives it back when it never goes', async () => {
    const up = upstream();
    let posts = 0;
    const held = () => ({ unit: { state: 'working' }, holder: { session_id: SESSION }, attempts: [{ session_id: SESSION, commit: null }] });
    const second = shipStack()
      .on('POST', /^\/v1\/ship\/work\/units\/[^/]+\/hand-in$/, () => {
        posts += 1;
        if (posts === 1) throw new RunnerApiError(503, 'SHIP_WORK_GITHUB_UNAVAILABLE', 'Try again later.');
        return { unit: { state: 'input_required' }, commit: 'd'.repeat(40), branch: 'stack/work/x' };
      })
      .on('GET', /^\/v1\/work\/units\/[^/]+$/, held);
    const first = setup(box({ commit: true }), { stack: second, shipSource: up });
    await first.runner.run();
    expect(posts).toBe(2);
    expect(second.find('POST', /release$/)).toHaveLength(0);

    let always = 0;
    const never = shipStack()
      .on('POST', /^\/v1\/ship\/work\/units\/[^/]+\/hand-in$/, () => {
        always += 1;
        throw new Error('fetch failed');
      })
      .on('GET', /^\/v1\/work\/units\/[^/]+$/, held);
    const last = setup(box({ commit: true }), { stack: never, shipSource: up });
    await last.runner.run();
    expect(always).toBe(3);
    expect(never.find('POST', /release$/)[0]?.options.body).toMatchObject({ kind: 'failed', reason: expect.stringMatching(/did not take its change after 3 tries/) });
  }, SLOW);

  it('hands in a done run with no commits as before, and gives back one that did not say whether it left any', async () => {
    const up = upstream();
    const none = setup(box({ commit: false, commits: 0 }), { stack: shipStack(), shipSource: up });
    await none.runner.run();
    expect(none.stack.find('POST', PLAIN_HAND_IN)).toHaveLength(1);
    expect(none.stack.find('POST', SHIP_HAND_IN)).toHaveLength(0);

    const unknown = setup(box({ commit: false, commits: null }), { stack: shipStack(), shipSource: up });
    await unknown.runner.run();
    expect(unknown.stack.find('POST', /hand-in$/)).toHaveLength(0);
    expect(unknown.stack.find('POST', /release$/)[0]?.options.body).toMatchObject({ kind: 'failed', reason: expect.stringMatching(/did not say whether it left commits/) });
  }, SLOW);

  it('releases the unit as failed, without sending anything, when the change is one STACK would refuse', async () => {
    const up = upstream();
    const exec = command(`
const { execFileSync } = require('child_process');
const env = { ...process.env, GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: ${JSON.stringify(EMPTY)}, GIT_AUTHOR_NAME: 'Box', GIT_AUTHOR_EMAIL: 'box@runner.invalid', GIT_COMMITTER_NAME: 'Box', GIT_COMMITTER_EMAIL: 'box@runner.invalid' };
const run = (args, cwd) => execFileSync('git', args, { cwd, env }).toString().trim();
run(['clone', '--quiet', '--no-local', '--branch', process.env.RUNNER_REPO_REF, process.env.RUNNER_REPO, 'repo'], '.');
const base = run(['rev-parse', 'HEAD'], 'repo');
run(['checkout', '-q', '-b', 'runner/' + process.env.STACK_WAKE_ID], 'repo');
fs.mkdirSync('repo/.github/workflows', { recursive: true });
fs.writeFileSync('repo/.github/workflows/ci.yml', 'on: push\\n');
run(['add', '-A'], 'repo');
run(['commit', '-q', '-m', 'ci'], 'repo');
run(['bundle', 'create', '../work.bundle', '--branches', '--not', base], 'repo');
fs.writeFileSync('result.json', JSON.stringify({ status: 'done', summary: 'Added CI.', work_commits: 1 }));
`);
    const { stack, runner } = setup(exec, { stack: shipStack(), shipSource: up });
    await runner.run();
    expect(stack.find('POST', SHIP_HAND_IN)).toHaveLength(0);
    expect(stack.find('POST', /release$/)[0]?.options.body).toMatchObject({ kind: 'failed', reason: expect.stringMatching(/\.github\/workflows\/ci\.yml may not be changed by an agent/) });
  }, SLOW);
});
