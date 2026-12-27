import { Redis } from 'ioredis';
import postgres from 'postgres';
import { afterAll, beforeAll, describe, it } from 'vitest';
import { bootInstall, conforms, identityConformanceEnabled, kit, redisUrl, stopInstall, type Install } from './test/identity-conformance-support.js';

/**
 * The engine's own HTTP surface against the conformance kit (`spec/conformance`): the built self-managed server is
 * booted the way the engine image boots it, and every suite that tests a server runs against it. A person's
 * approval is given with the install's command line (`stack-engine approvals approve`), as an install's owner does.
 *
 * The suites are the specifications' own tests (agent sign-in, fleet enrollment, the workload exchange, the OAuth server
 * profile, Passport verification, revocation and delegation). They are slow on purpose: the server rate-limits enrollment,
 * issue and verify, and the kit waits for each window. Agent key enrollment, the longest, is in
 * `identity-conformance.enrollment.postgres.test.ts` so that the two can run on different machines.
 *
 * Needs `pnpm --filter @stack/api build`, a dedicated test database (DATABASE_URL, migrated) and Redis (REDIS_URL).
 * The install runs on a database of its own, made and dropped here: a booted install moves every operator of its
 * database to the contract plan.
 */

describe.runIf(identityConformanceEnabled)('the engine against the conformance kit', { timeout: 900_000 }, () => {
  let install: Install;

  beforeAll(async () => {
    install = await bootInstall('identity');
  }, 240_000);

  afterAll(() => stopInstall(install));

  it('verifies agent JWTs as the specification says, over HTTP, including a single use of every token', async () => {
    const { baseUrl } = install.engine;
    const { headers, approve } = install;
    const { registerAgent, enrollAgent, enrollmentClient, presenterFromServer } = kit as unknown as {
      registerAgent: (client: unknown) => Promise<string>;
      enrollAgent: (client: unknown, agentId: string) => Promise<{ privateJwk: object }>;
      enrollmentClient: (options: unknown) => unknown;
      presenterFromServer: (options: unknown) => unknown;
    };
    const client = enrollmentClient({ baseUrl, headers, approve });
    const agentId = await registerAgent(client);
    const enrolled = await enrollAgent(client, agentId);
    conforms(await kit['runAgentJwtVerifierSuite']!(presenterFromServer({ baseUrl, agentId, privateJwk: enrolled.privateJwk })));
  });

  it('enrolls fleet workers through a provisioner agent', async () => {
    conforms(await kit['runFleetEnrollmentSuite']!({ baseUrl: install.engine.baseUrl, headers: install.headers, approve: install.approve }));
  });

  it('refuses workload exchanges that need no trust configuration, with the codes of the specification', async () => {
    conforms(await kit['runWorkloadExchangeSuite']!({ baseUrl: install.engine.baseUrl }));
  });

  it('serves the OAuth server profile', async () => {
    conforms(await kit['runOAuthSuite']!({ baseUrl: install.engine.baseUrl }));
  });

  describe('Passports', () => {
    let sql: ReturnType<typeof postgres>;
    let subscriber: Redis;
    beforeAll(() => {
      sql = postgres(install.own.url, { max: 2 });
      subscriber = new Redis(redisUrl!, { enableReadyCheck: false }); // a ready check can lose the race with the subscribe, and the event with it
    });
    afterAll(async () => {
      await sql?.end({ timeout: 5 });
      subscriber?.disconnect();
    });

    it('verifies online, revokes, publishes on stack:revoked and narrows delegation', async () => {
      const { baseUrl } = install.engine;
      const { headers, approve } = install;
      const me = await fetch(`${baseUrl}/v1/operators/me`, { headers });
      const operatorId = ((await me.json()) as { id: string }).id;
      const suffix = Date.now().toString(36);
      const serviceId = `svc_conf_${suffix}`;
      const connectionId = `scon_conf_${suffix}`;
      await sql`INSERT INTO services(id, provider, name, description, oauth_auth_url, oauth_token_url, scopes_available)
        VALUES (${serviceId}, ${`conformance_${suffix}`}, 'Conformance', 'Conformance', 'https://conformance.example/oauth', 'https://conformance.example/token', '["read","write"]')`;
      await sql`INSERT INTO service_connections(id, operator_id, service_id, provider, scopes, credential_ref, credential_encrypted, allowed_hosts)
        VALUES (${connectionId}, ${operatorId}, ${serviceId}, ${`conformance_${suffix}`}, '["read","write"]', 'conformance', ${Buffer.from('{"access_token":"x"}').toString('base64')}, '["conformance.example"]')`;
      const revocations = {
        subscribe: async (onEvent: (event: unknown) => void) => {
          await subscriber.subscribe('stack:revoked');
          subscriber.on('message', (_channel, message) => {
            try {
              onEvent(JSON.parse(message));
            } catch {
              /* a message that is not JSON is not an event */
            }
          });
          return async () => {
            await subscriber.unsubscribe('stack:revoked');
          };
        },
      };
      const connection = {
        id: connectionId,
        scopes: ['read', 'write'],
        grantTo: async (agentId: string) => {
          await sql`INSERT INTO agent_service_grants(id, agent_id, service_connection_id, scopes)
            VALUES (${`asg_conf_${agentId.slice(-8)}`}, ${agentId}, ${connectionId}, '["read","write"]')`;
        },
      };
      conforms(await kit['runPassportOnlineSuite']!({ baseUrl, headers, approve, revocations, connection }));
    });
  });
});
