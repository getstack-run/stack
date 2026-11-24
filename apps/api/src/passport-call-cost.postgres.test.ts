import { createServer, type Server } from 'node:http';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import Fastify, { type FastifyInstance } from 'fastify';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { randomBytes } from 'node:crypto';
import { isDedicatedStackTestDatabase } from './test/dedicated-test-database.js';
import { createOwnDatabase, type OwnDatabase } from './test/own-database.js';

/**
 * What one passport-verified call costs the database and Redis, counted on the real services and the real routes
 * (the proxy, with only its transport replaced by a local echo server, as in `self-managed.proxy.postgres.test.ts`).
 *
 * A statement is anything sent to Postgres (BEGIN, COMMIT and the advisory lock included), read from the driver's
 * own `debug` hook. A Redis trip is one network round trip: a pipeline is one trip however many commands it holds.
 * The numbers are ceilings: a change that makes a call cost more fails here; one that makes it cheaper lowers the
 * ceiling in the same commit.
 */

const databaseUrl = process.env['DATABASE_URL'];
const redisUrl = process.env['REDIS_URL'] ?? process.env['STACK_TEST_REDIS_URL'];
const enabled = isDedicatedStackTestDatabase(databaseUrl) && Boolean(redisUrl);

const UPSTREAM_HOST = '93.184.216.34';
const SECRET = `sk-echo-${randomBytes(8).toString('hex')}`;

/**
 * The most statements and Redis trips a warm proxy call (GET, one service, one Mission) may take. A call took 30 statements
 * and 5 trips before the operator, agent and fleet reads were made once; the audit write can add a savepoint and an update
 * (the control events outbox) when the customer has a control socket, hence 26 and not 24.
 */
export const PROXY_CALL_MAX_STATEMENTS = Number(process.env['E1_MAX_STATEMENTS'] ?? 26);
export const PROXY_CALL_MAX_REDIS_TRIPS = Number(process.env['E1_MAX_REDIS_TRIPS'] ?? 5);

describe.runIf(enabled)('what a passport-verified call costs', { timeout: 400_000 }, () => {
  let app: FastifyInstance;
  let echo: Server;
  let dir = '';
  const saved: Record<string, string | undefined> = {};
  let apiKey = '';
  let passportToken = '';
  let services: Awaited<ReturnType<typeof import('./config/services.js').createServices>>;
  let ownDatabase: OwnDatabase | undefined;
  const statements: string[] = [];
  const redisTrips: string[] = [];

  const call = () =>
    app.inject({
      method: 'POST',
      url: '/v1/proxy',
      headers: { authorization: `Bearer ${apiKey}`, 'x-passport-token': passportToken },
      payload: { service: 'custom_echo', url: `https://${UPSTREAM_HOST}/v1/things?limit=1`, method: 'GET' },
    });

  beforeAll(async () => {
    ownDatabase = await createOwnDatabase(databaseUrl, 'cost');
    saved['DATABASE_URL'] = process.env['DATABASE_URL'];
    process.env['DATABASE_URL'] = ownDatabase.url;
    dir = mkdtempSync(join(tmpdir(), 'stack-engine-cost-'));
    writeFileSync(join(dir, 'kek'), `${randomBytes(32).toString('hex')}\n`);
    for (const name of ['STACK_DEPLOYMENT', 'STACK_API_BASE_URL', 'STACK_KEY_FILE', 'STACK_ALLOW_INSECURE_DEV_KMS', 'FLY_API_TOKEN', 'RESEND_API_KEY', 'AWS_KMS_KEY_ID']) {
      saved[name] = process.env[name];
      delete process.env[name];
    }
    process.env['STACK_DEPLOYMENT'] = 'self_managed';
    process.env['STACK_API_BASE_URL'] = 'http://127.0.0.1:3999';
    process.env['STACK_KEY_FILE'] = join(dir, 'kek');

    echo = createServer((_req, res) => {
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify({ ok: true }));
    });
    await new Promise<void>((r) => echo.listen(0, '127.0.0.1', r));
    const echoPort = (echo.address() as { port: number }).port;

    const { createServices } = await import('./config/services.js');
    const { createSelfManagedOperator } = await import('./config/self-managed.js');
    const { createErrorHandler } = await import('./middleware/error-handler.js');
    const { registerProxyRoutes } = await import('./routes/proxy.js');
    const { registerPassportRoutes } = await import('./routes/passports.js');
    const { registerMissionsRoutes } = await import('./routes/missions.js');
    const { RegisterAgentInput } = await import('@stack/shared');

    services = await createServices(null);
    const created = await createSelfManagedOperator(services.db, { email: `cost-${Date.now()}@corp.example` });
    apiKey = created.apiKey;
    const operatorId = created.operatorId;
    const agent = await services.agent.register(operatorId, 'enterprise', RegisterAgentInput.parse({ name: 'cost-agent', accountability_mode: 'standard' }));
    const connection = await services.serviceConnection.connectCustom(operatorId, 'enterprise', {
      name: 'echo',
      credential: SECRET,
      scopes: ['read'],
      allowed_hosts: [UPSTREAM_HOST],
    });
    await services.serviceConnection.grantAgentAccess(
      operatorId,
      { agent_id: agent.id, service_connection_id: connection.id, scopes: ['read'] },
      { authorityExpansionApproved: true },
    );
    (services.proxy as unknown as Record<string, unknown>)['forward'] = async (
      input: { method: string; headers?: Record<string, string> },
      authHeaders: Record<string, string>,
      resolvedUrl: string,
    ) => {
      const target = new URL(resolvedUrl);
      const res = await fetch(`http://127.0.0.1:${echoPort}${target.pathname}${target.search}`, {
        method: input.method,
        headers: { ...(input.headers ?? {}), ...authHeaders },
      });
      return { status: res.status, headers: {}, body: await res.json() };
    };

    app = Fastify();
    app.setErrorHandler(createErrorHandler({ cmek: services.cmek }));
    registerPassportRoutes(app, services);
    registerMissionsRoutes(app, services);
    registerProxyRoutes(app, services);
    await app.ready();

    const key = { authorization: `Bearer ${apiKey}` };
    const mission = await app.inject({
      method: 'POST',
      url: '/v1/missions',
      headers: key,
      payload: { intent_summary: 'Read the echo service', intent_services: ['custom_echo'], agent_id: agent.id },
    });
    expect(mission.statusCode, mission.body).toBe(201);
    const passport = await app.inject({
      method: 'POST',
      url: '/v1/passports/issue',
      headers: key,
      payload: {
        agent_id: agent.id,
        mission_ids: [mission.json().mission_id],
        intent: { summary: 'Read the echo service', services: ['custom_echo'] },
        scopes: [{ service_connection_id: connection.id, scopes: ['read'] }],
      },
    });
    expect(passport.statusCode, passport.body).toBe(201);
    passportToken = passport.json().token;

    // The counters: the driver's own debug hook for statements, the client's command sender for Redis.
    const client = (services.db as unknown as { $client: { options: { debug?: unknown } } }).$client;
    client.options.debug = (_id: number, text: string) => {
      statements.push(text.replace(/\s+/g, ' ').slice(0, 140));
    };
    const redis = services.redis as unknown as {
      sendCommand: (command: { name: string; args: unknown[] }, ...rest: unknown[]) => unknown;
      pipeline: () => { exec: (...a: unknown[]) => Promise<unknown> };
    };
    const send = redis.sendCommand.bind(redis);
    let inPipeline = 0;
    redis.sendCommand = (command, ...rest) => {
      if (inPipeline === 0) redisTrips.push(`${command.name} ${String(command.args[0] ?? '').slice(0, 40)}`);
      return send(command, ...rest);
    };
    const makePipeline = redis.pipeline.bind(redis);
    redis.pipeline = () => {
      const pipeline = makePipeline();
      const exec = pipeline.exec.bind(pipeline);
      let first = true;
      pipeline.exec = (...a) => {
        if (first) {
          redisTrips.push('pipeline');
          first = false;
        }
        inPipeline += 1;
        const result = exec(...a);
        void Promise.resolve(result).finally(() => (inPipeline -= 1));
        return result;
      };
      return pipeline;
    };
  }, 400_000);

  afterAll(async () => {
    await app?.close();
    await new Promise((r) => (echo ? echo.close(() => r(undefined)) : r(undefined)));
    services?.redis.disconnect();
    for (const [name, value] of Object.entries(saved)) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
    if (dir) rmSync(dir, { recursive: true, force: true });
    await ownDatabase?.drop();
  });

  const operatorReads = () => statements.filter((s) => /^select "id", "email", "owner_session_revision"/.test(s)).length;
  const lockStatements = () => statements.filter((s) => /pg_advisory_xact_lock/.test(s)).length;

  it('verifying a Passport reads the operator once (not at all when the caller just authenticated it), takes no lock and costs at most ten statements', async () => {
    const { claims } = await services.passport.verifyDetailed(passportToken); // warm
    statements.length = 0;
    redisTrips.length = 0;
    await services.passport.verify(passportToken);
    const withOperatorRead = statements.length;
    expect(operatorReads()).toBe(1);
    expect(lockStatements()).toBe(0);
    expect(redisTrips).toHaveLength(1);
    statements.length = 0;
    await services.passport.verifyDetailed(passportToken, { operator_checked_active: claims.stk.operator_id });
    expect(operatorReads()).toBe(0);
    expect(lockStatements()).toBe(0);
    expect(statements.length).toBe(withOperatorRead - 1);
    expect(statements.length).toBeLessThanOrEqual(10);
  });

  it('a Passport flagged revoked in Redis is refused on the very next verification', async () => {
    const { claims } = await services.passport.verifyDetailed(passportToken);
    await services.redis.set(`revoked:${claims.jti}`, '1', 'EX', 30);
    await expect(services.passport.verify(passportToken)).rejects.toThrow();
    await services.redis.del(`revoked:${claims.jti}`);
    await services.passport.verify(passportToken);
  });

  // The A/B bench (run on the base tree and on the branch, interleaved): CPU a call takes, and its statements.
  it.runIf(process.env['E1_BENCH'] === '1')('bench: CPU per warm proxy call', async () => {
    for (let i = 0; i < 20; i += 1) expect((await call()).statusCode).toBe(200);
    const rounds: Array<{ cpuMsPerCall: number; statementsPerCall: number }> = [];
    for (let round = 0; round < 5; round += 1) {
      await new Promise((r) => setTimeout(r, 500));
      statements.length = 0;
      const before = process.cpuUsage();
      const calls = 100;
      for (let i = 0; i < calls; i += 1) await call();
      const used = process.cpuUsage(before);
      rounds.push({ cpuMsPerCall: (used.user + used.system) / 1000 / calls, statementsPerCall: statements.length / calls });
    }
    if (process.env['E1_BENCH_LOG']) writeFileSync(process.env['E1_BENCH_LOG'], JSON.stringify(rounds));
  });

  it('a warm proxy call stays within its statement and Redis ceilings', async () => {
    for (let i = 0; i < 2; i += 1) expect((await call()).statusCode).toBe(200);
    // Let the fire-and-forget ends of the warm-up calls finish before counting.
    await new Promise((r) => setTimeout(r, 500));
    statements.length = 0;
    redisTrips.length = 0;
    const res = await call();
    expect(res.statusCode, res.body).toBe(200);
    await new Promise((r) => setTimeout(r, 500));
    if (process.env['E1_COST_LOG']) {
      writeFileSync(process.env['E1_COST_LOG'], JSON.stringify({ statements, redisTrips }, null, 1));
    }
    expect(statements.length).toBeLessThanOrEqual(PROXY_CALL_MAX_STATEMENTS);
    expect(redisTrips.length).toBeLessThanOrEqual(PROXY_CALL_MAX_REDIS_TRIPS);
  });

  it('a Passport revoked in the database alone (no Redis flag) is refused on the very next verification, and so is a call', async () => {
    const { claims } = await services.passport.verifyDetailed(passportToken);
    await services.redis.set(`revoked:${claims.jti}`, '1', 'EX', 30); // what a revocation writes with the row
    await services.passport.revoke({ jti: claims.jti, operatorId: claims.stk.operator_id, reason: 'test' });
    await services.redis.del(`revoked:${claims.jti}`); // a missed broadcast, a flushed Redis
    await expect(services.passport.verify(passportToken)).rejects.toThrow();
    expect((await call()).statusCode).toBeGreaterThanOrEqual(400);
  });
});
