import { afterAll, beforeAll, describe, it } from 'vitest';
import { bootInstall, conforms, identityConformanceEnabled, kit, stopInstall, type Install } from './test/identity-conformance-support.js';

/**
 * Agent key enrollment against the conformance kit (`spec/conformance`), on the built self-managed server booted the way the
 * engine image boots it. It is a file of its own because the server rate-limits enrollment (10 a minute) and the kit waits out
 * each window, which makes it by far the longest of the identity suites; `identity-conformance.postgres.test.ts` runs the
 * others. A person's approval is given with the install's command line (`stack-engine approvals approve`).
 *
 * Needs `pnpm --filter @stack/api build`, a dedicated test database (DATABASE_URL, migrated) and Redis (REDIS_URL).
 * The install runs on a database of its own, made and dropped here.
 */
describe.runIf(identityConformanceEnabled)('the engine against the conformance kit: agent key enrollment', { timeout: 900_000 }, () => {
  let install: Install;

  beforeAll(async () => {
    install = await bootInstall('identenroll');
  }, 240_000);

  afterAll(() => stopInstall(install));

  it('enrolls agent keys: challenge, proof of possession, a person\'s approval, tickets, rotation and the published key set', async () => {
    conforms(await kit['runAgentEnrollmentSuite']!({ baseUrl: install.engine.baseUrl, headers: install.headers, approve: install.approve }));
  });
});
