import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomBytes, randomUUID } from 'node:crypto';
import Fastify, { type FastifyInstance } from 'fastify';
import { SignJWT, exportJWK, generateKeyPair, type CryptoKey, type JWK } from 'jose';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { isDedicatedStackTestDatabase } from '../test/dedicated-test-database.js';
import { createOwnDatabase, type OwnDatabase } from '../test/own-database.js';

/**
 * Who may hold a platform Passport (`intent.platform_intent`), proved through the real auth middleware, the real
 * passport routes and the real vault on a database of the suite's own.
 *
 * A platform Passport opens STACK's own `/v1/admin` routes. An agent's key sits on a machine, so an agent context (its
 * JWT, a Passport as the bearer) must never mint itself a staff Passport, whichever operator it belongs to, and a
 * monitor one only when the deployment lists the agent (`STACK_PLATFORM_MONITOR_AGENT_IDS`). The platform-staff
 * operator's own key, owner session or OAuth token with the `admin` scope still issues one. Refresh and delegation
 * never produce one for anyone else.
 */

const databaseUrl = process.env['DATABASE_URL'];
const redisUrl = process.env['REDIS_URL'] ?? process.env['STACK_TEST_REDIS_URL'];
const enabled = isDedicatedStackTestDatabase(databaseUrl) && Boolean(redisUrl);

interface Agent {
  id: string;
  key: CryptoKey;
}

describe.runIf(enabled)('platform Passports: who may hold one', { timeout: 300_000 }, () => {
  let app: FastifyInstance;
  let services: Awaited<ReturnType<typeof import('../config/services.js').createServices>>;
  let ownDatabase: OwnDatabase | undefined;
  let dir = '';
  const saved: Record<string, string | undefined> = {};

  const suffix = randomBytes(4).toString('hex');
  const systemOperatorId = `op_pifsys_${suffix}`;
  const staffOperatorId = `op_pifstaff_${suffix}`;
  const systemKey = `sk_live_pifsys${randomBytes(16).toString('hex')}`;
  const staffKey = `sk_live_pifstaff${randomBytes(16).toString('hex')}`;
  const monitorAgentId = `agt_pifmon_${suffix}`;
  let systemAgent: Agent;
  let staffAgent: Agent;
  let monitorAgent: Agent;
  let staffSession = '';

  const platformBody = (agentId: string, platform: 'staff' | 'monitor') => ({
    agent_id: agentId,
    ttl_seconds: 300,
    intent: { summary: 'platform check', services: [], platform_intent: platform },
  });

  async function agentJwt(agent: Agent): Promise<string> {
    const { AGENT_JWT_AUDIENCE, AGENT_JWT_ISSUER } = await import('@stack/shared');
    const now = Math.floor(Date.now() / 1000);
    return new SignJWT({})
      .setProtectedHeader({ alg: 'EdDSA' })
      .setIssuer(AGENT_JWT_ISSUER)
      .setSubject(agent.id)
      .setAudience(AGENT_JWT_AUDIENCE)
      .setIssuedAt(now)
      .setExpirationTime(now + 60)
      .setJti(randomUUID())
      .sign(agent.key);
  }

  async function oauthToken(operatorId: string, scope: string): Promise<string> {
    const { OAUTH_ACCESS_TOKEN_AUDIENCE_API } = await import('@stack/shared');
    return services.signer.signAccessToken({
      operatorId,
      audience: OAUTH_ACCESS_TOKEN_AUDIENCE_API,
      clientId: 'pif-client',
      scope,
      jti: randomUUID(),
      ttlSeconds: 300,
    });
  }

  const bearer = (token: string) => ({ authorization: `Bearer ${token}` });
  const post = (url: string, token: string, payload: unknown) =>
    app.inject({ method: 'POST', url, headers: bearer(token), payload: payload as Record<string, unknown> });
  const issue = (token: string, payload: unknown) => post('/v1/passports/issue', token, payload);

  async function addAgent(operatorId: string, id: string): Promise<Agent> {
    const { agents } = await import('@stack/shared');
    const pair = await generateKeyPair('EdDSA', { crv: 'Ed25519', extractable: true });
    const jwk = await exportJWK(pair.publicKey);
    await services.db.insert(agents).values({
      id,
      operator_id: operatorId,
      name: id,
      accountability_mode: 'standard',
      pubkey: { kty: jwk.kty, crv: jwk.crv, x: jwk.x } as JWK as never,
      enrolled_at: new Date(),
    });
    return { id, key: pair.privateKey };
  }

  /** An ordinary Passport for the agent, issued by the owner's key under a Mission opened for it. */
  async function ordinaryPassport(ownerKey: string, agentId: string): Promise<string> {
    const mission = await post('/v1/missions', ownerKey, {
      intent_summary: 'An ordinary task',
      intent_services: [],
      agent_id: agentId,
    });
    expect(mission.statusCode, mission.body).toBe(201);
    const issued = await issue(ownerKey, {
      agent_id: agentId,
      mission_ids: [mission.json().mission_id],
      intent: { summary: 'An ordinary task', services: [] },
    });
    expect(issued.statusCode, issued.body).toBe(201);
    return issued.json().token;
  }

  beforeAll(async () => {
    ownDatabase = await createOwnDatabase(databaseUrl, 'platformintent');
    const names = [
      'DATABASE_URL', 'REDIS_URL', 'STACK_DEPLOYMENT', 'STACK_API_BASE_URL', 'STACK_KEY_FILE', 'STACK_ALLOW_INSECURE_DEV_KMS',
      'RESEND_API_KEY', 'AWS_KMS_KEY_ID', 'STACK_SYSTEM_OPERATOR_ID', 'STACK_PLATFORM_MONITOR_AGENT_IDS',
    ];
    for (const name of names) saved[name] = process.env[name];
    for (const name of names) delete process.env[name];
    dir = mkdtempSync(join(tmpdir(), 'stack-platform-intent-'));
    writeFileSync(join(dir, 'kek'), `${randomBytes(32).toString('hex')}\n`);
    Object.assign(process.env, {
      DATABASE_URL: ownDatabase.url,
      REDIS_URL: redisUrl,
      STACK_DEPLOYMENT: 'self_managed',
      STACK_API_BASE_URL: 'http://127.0.0.1:3999',
      STACK_KEY_FILE: join(dir, 'kek'),
      STACK_SYSTEM_OPERATOR_ID: systemOperatorId,
      STACK_PLATFORM_MONITOR_AGENT_IDS: monitorAgentId,
    });

    const { resetConfig } = await import('../config/resettable-env.js');
    resetConfig();
    const { createServices } = await import('../config/services.js');
    const { createAuthMiddleware } = await import('../middleware/auth.js');
    const { requirePlatformStaff, requirePlatformMonitorOrStaff } = await import('../middleware/require-platform.js');
    const { createErrorHandler } = await import('../middleware/error-handler.js');
    const { registerPassportRoutes } = await import('./passports.js');
    const { registerMissionsRoutes } = await import('./missions.js');
    const { hashApiKey, operators } = await import('@stack/shared');

    services = await createServices(null);
    for (const [id, key] of [[systemOperatorId, systemKey], [staffOperatorId, staffKey]] as const) {
      await services.db.insert(operators).values({
        id,
        email: `${id}@corp.example`,
        api_key_hash: hashApiKey(key),
        tier: 'enterprise',
        claimed_at: new Date(),
        is_admin: true,
        is_platform_staff: true,
      });
    }
    systemAgent = await addAgent(systemOperatorId, `agt_pifsys_${suffix}`);
    staffAgent = await addAgent(staffOperatorId, `agt_pifstaff_${suffix}`);
    monitorAgent = await addAgent(systemOperatorId, monitorAgentId);

    // An install has no Console, so no browser session is ever live there (NO_BROWSER_SESSIONS). STACK's Console is the
    // deployment's seam; this stands in for it accepting the owner's own session, the way the hosted one does for an
    // owner whose sign-in still holds. Everything else on the path (the signature, the operator's flags) is the engine's.
    (services as unknown as { browserSessions: unknown }).browserSessions = {
      ...services.browserSessions,
      identity: async (_session: unknown, operator: unknown) => ({ operator, member: null }),
      decisionSession: () => ({}),
    };
    staffSession = await services.signer.signDashboardOwnerSession({
      operatorId: staffOperatorId,
      email: `${staffOperatorId}@corp.example`,
      tier: 'enterprise',
      isAdmin: true,
      ownerSessionRevision: '0',
      sessionId: randomUUID(),
      tokenId: randomUUID(),
      authenticatedAt: Math.floor(Date.now() / 1000),
    });

    app = Fastify();
    app.setErrorHandler(createErrorHandler({ cmek: services.cmek }));
    registerPassportRoutes(app, services);
    registerMissionsRoutes(app, services);
    const auth = createAuthMiddleware(services);
    // The two gates as server.ts mounts them: by the URL's scope.
    await app.register(async (scope) => {
      scope.addHook('preHandler', auth);
      scope.addHook('preHandler', requirePlatformStaff);
      scope.get('/probe', async () => ({ ok: true }));
    }, { prefix: '/v1/admin' });
    await app.register(async (scope) => {
      scope.addHook('preHandler', auth);
      scope.addHook('preHandler', requirePlatformMonitorOrStaff);
      scope.get('/probe', async () => ({ ok: true }));
    }, { prefix: '/v1/admin/monitoring' });
    await app.ready();
  }, 300_000);

  afterAll(async () => {
    await app?.close();
    services?.redis.disconnect();
    await (services?.db as unknown as { $client?: { end(o: { timeout: number }): Promise<void> } } | undefined)?.$client?.end({ timeout: 5 });
    for (const [name, value] of Object.entries(saved)) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
    const { resetConfig } = await import('../config/resettable-env.js');
    resetConfig();
    if (dir) rmSync(dir, { recursive: true, force: true });
    await ownDatabase?.drop();
  });

  describe('an agent context never mints itself a staff Passport', () => {
    it("refuses the system operator's own agent, by its JWT, staff and monitor", async () => {
      for (const platform of ['staff', 'monitor'] as const) {
        const res = await issue(await agentJwt(systemAgent), platformBody(systemAgent.id, platform));
        expect(res.statusCode, res.body).toBe(403);
      }
    });

    it("refuses a staff operator's agent, by its JWT, staff and monitor", async () => {
      for (const platform of ['staff', 'monitor'] as const) {
        const res = await issue(await agentJwt(staffAgent), platformBody(staffAgent.id, platform));
        expect(res.statusCode, res.body).toBe(403);
      }
    });

    it('refuses staff to the listed monitor agent, and monitor for any other agent', async () => {
      const staff = await issue(await agentJwt(monitorAgent), platformBody(monitorAgent.id, 'staff'));
      expect(staff.statusCode, staff.body).toBe(403);
      const forAnother = await issue(await agentJwt(monitorAgent), platformBody(systemAgent.id, 'monitor'));
      expect(forAnother.statusCode, forAnother.body).toBe(403);
    });

    it('refuses a Passport as the bearer, an ordinary one and a platform one alike', async () => {
      const ordinary = await ordinaryPassport(staffKey, staffAgent.id);
      for (const platform of ['staff', 'monitor'] as const) {
        const res = await issue(ordinary, platformBody(staffAgent.id, platform));
        expect(res.statusCode, res.body).toBe(403);
      }
      const platformPassport = (await issue(staffKey, platformBody(staffAgent.id, 'staff'))).json().token as string;
      const again = await issue(platformPassport, platformBody(staffAgent.id, 'staff'));
      expect(again.statusCode, again.body).toBe(403);
    });

    it('refuses an OAuth token of a staff operator that lacks the admin scope', async () => {
      const res = await issue(await oauthToken(staffOperatorId, 'passports:write'), platformBody(staffAgent.id, 'staff'));
      expect(res.statusCode, res.body).toBe(403);
    });
  });

  describe('the listed monitor agent', () => {
    it('takes a monitor Passport for itself, which reaches the monitoring routes and no other admin route', async () => {
      const res = await issue(await agentJwt(monitorAgent), platformBody(monitorAgent.id, 'monitor'));
      expect(res.statusCode, res.body).toBe(201);
      const monitor = res.json().token as string;
      const monitoring = await app.inject({ method: 'GET', url: '/v1/admin/monitoring/probe', headers: bearer(monitor) });
      expect(monitoring.statusCode, monitoring.body).toBe(200);
      const admin = await app.inject({ method: 'GET', url: '/v1/admin/probe', headers: bearer(monitor) });
      expect(admin.statusCode, admin.body).toBe(403);

      // It renews its own monitor Passport with its key.
      const renewed = await post('/v1/passports/refresh', await agentJwt(monitorAgent), { token: monitor });
      expect(renewed.statusCode, renewed.body).toBe(201);
      const claims = await services.signer.verify(renewed.json().token);
      expect(claims.stk.platform_intent).toBe('monitor');
    });
  });

  describe("the platform-staff owner's own credential still issues one", () => {
    it('the operator key issues staff, which reaches every admin route', async () => {
      const res = await issue(staffKey, platformBody(staffAgent.id, 'staff'));
      expect(res.statusCode, res.body).toBe(201);
      const staff = res.json().token as string;
      for (const url of ['/v1/admin/probe', '/v1/admin/monitoring/probe']) {
        const probe = await app.inject({ method: 'GET', url, headers: bearer(staff) });
        expect(probe.statusCode, `${url} ${probe.body}`).toBe(200);
      }
    });

    it("the system operator's key issues monitor", async () => {
      const res = await issue(systemKey, platformBody(systemAgent.id, 'monitor'));
      expect(res.statusCode, res.body).toBe(201);
    });

    it("the owner's Console session issues staff", async () => {
      const res = await issue(staffSession, platformBody(staffAgent.id, 'staff'));
      expect(res.statusCode, res.body).toBe(201);
    });

    it('an OAuth token with the admin scope issues staff', async () => {
      const res = await issue(await oauthToken(staffOperatorId, 'admin passports:write'), platformBody(staffAgent.id, 'staff'));
      expect(res.statusCode, res.body).toBe(201);
    });
  });

  describe('refresh and delegation never produce one for an agent context', () => {
    let staffPassport = '';
    beforeAll(async () => {
      const res = await issue(staffKey, platformBody(staffAgent.id, 'staff'));
      expect(res.statusCode, res.body).toBe(201);
      staffPassport = res.json().token;
    });

    it("refuses to renew a staff Passport with the agent's own key", async () => {
      const res = await post('/v1/passports/refresh', await agentJwt(staffAgent), { token: staffPassport });
      expect(res.statusCode, res.body).toBe(403);
    });

    it('refuses to renew a staff Passport with the Passport itself as the bearer', async () => {
      const res = await post('/v1/passports/refresh', staffPassport, { token: staffPassport });
      expect(res.statusCode, res.body).toBe(403);
    });

    it('refuses to renew a staff Passport with an OAuth token that lacks the admin scope', async () => {
      const res = await post('/v1/passports/refresh', await oauthToken(staffOperatorId, 'passports:write'), { token: staffPassport });
      expect(res.statusCode, res.body).toBe(403);
    });

    it('renews it with the owner key, and the renewed one is still staff', async () => {
      const res = await post('/v1/passports/refresh', staffKey, { token: staffPassport });
      expect(res.statusCode, res.body).toBe(201);
      const claims = await services.signer.verify(res.json().token);
      expect(claims.stk.platform_intent).toBe('staff');
    });

    it('refuses to delegate a platform Passport, whoever asks', async () => {
      const fresh = (await issue(staffKey, platformBody(staffAgent.id, 'staff'))).json().token as string;
      const body = { parent_passport_token: fresh, child_agent_id: staffAgent.id, scopes: [] };
      for (const token of [staffKey, await agentJwt(staffAgent), fresh]) {
        const res = await post('/v1/passports/delegate', token, body);
        expect(res.statusCode, res.body).toBe(403);
      }
    });

    it('an ordinary Passport renewed by its agent carries no platform intent', async () => {
      const ordinary = await ordinaryPassport(staffKey, staffAgent.id);
      const res = await post('/v1/passports/refresh', await agentJwt(staffAgent), { token: ordinary });
      expect(res.statusCode, res.body).toBe(201);
      const claims = await services.signer.verify(res.json().token);
      expect(claims.stk.platform_intent).toBeUndefined();
    });
  });
});
