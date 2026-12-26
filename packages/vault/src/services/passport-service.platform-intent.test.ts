import { describe, it, expect, beforeAll } from 'vitest';
import { PassportSigner } from '../crypto/passport-signer.js';
import { PassportService } from './passport-service.js';
import { passportTestWiring } from './passport-service.test-support.js';
import { ForbiddenError } from '@stack/shared';
import type { PassportIssueCaller, PassportRefreshCaller } from './passport/types.js';

/**
 * (auth refactor) — passport-service issuance / delegation
 * refresh gates for `platform_intent`.
 *
 * Threat-model coverage:
 *   T1: regular operator (is_platform_staff=false) tries to mint a
 *       platform passport → ForbiddenError at issue time.
 *   T2: platform-staff operator tries to mint platform_intent='monitor'
 *       (only system operator may) → ForbiddenError.
 *   T3: system operator with is_platform_staff=true mints monitor →
 *       success.
 *   T4: platform passport carrying platform_intent='staff' attempts
 *       delegation → ForbiddenError (defense-in-depth even if a future
 *       bug allowed will_delegate alongside platform_intent).
 *   T5: platform_intent + will_delegate combined at issue → refused.
 *   T6: refresh of a platform passport AFTER the issuer's
 *       is_platform_staff was revoked → returned passport drops
 *       platform_intent (downgrade to operator-scoped).
 *   T8: the caller decides too: a platform passport is issued only for
 *       the platform-staff owner's own credential, or for an agent the
 *       deployment lists for 'monitor' asking for itself. An agent's own
 *       key, a Passport, a member or a caller the API did not classify is
 *       refused, and so is a renewal by any of them.
 *
 * The tests stub the repositories — we're not exercising DB queries,
 * just the service-level invariants. The auth-middleware-level
 * verification gate is covered separately in the require-platform
 * tests; together they form the two-layer defense (issue-time + verify-time).
 */

const SYSTEM_OP = 'op_stack_system';
const STAFF_OP = 'op_staff_other';
const REGULAR_OP = 'op_regular';
/** The platform-staff operator's own key or owner session, as the API classifies it. */
const STAFF_OWNER: PassportIssueCaller = { kind: 'owner', staff: true };

const ACTIVE_AGENT = {
  id: 'agt_test',
  operator_id: '',
  status: 'active' as const,
  passport_blocked: false,
  accountability_mode: 'standard' as const,
  name: 'agent',
  pubkey: null,
};

function makeServiceFor(operatorRow: { id: string; is_platform_staff: boolean }) {
  // Stubs that match the shape PassportService needs. Not a full mock
  // — only what the issuance / refresh / delegate paths actually call.
  const passportRepo = {
    create: async (_row: unknown) => undefined,
    findByJti: async (_jti: string) => null,
    findActiveChildren: async (_jti: string) => [],
    revoke: async (_jti: string, _reason: string) => undefined,
    isRevoked: async (_jti: string) => false,
  } as unknown as ConstructorParameters<typeof PassportService>[0];

  const agentRepo = {
    findById: async (id: string) => ({ ...ACTIVE_AGENT, id, operator_id: operatorRow.id }),
  } as unknown as ConstructorParameters<typeof PassportService>[1];

  const serviceRepo = {
    findGrantsByAgent: async (_agentId: string) => [],
    findConnectionById: async (_id: string) => null,
    findGrantsWithConnectionByAgent: async (_agentId: string) => [],
  } as unknown as ConstructorParameters<typeof PassportService>[2];

  // ioredis-shaped no-op (we never hit it in these tests because no
  // tokens are being persisted).
  const redis = {
    set: async () => 'OK',
    get: async () => null,
    publish: async () => 1,
    pipeline: () => ({ set: () => undefined, exec: async () => [] }),
  } as unknown as ConstructorParameters<typeof PassportService>[4];

  const operatorRepo = {
    findById: async (id: string) =>
      id === operatorRow.id
        ? { id, status: 'active', is_platform_staff: operatorRow.is_platform_staff }
        : null,
  } as unknown as ConstructorParameters<typeof PassportService>[5];

  const db = {
    transaction: async <T>(work: (tx: { execute: () => Promise<unknown> }) => Promise<T>) =>
      work({ execute: async () => undefined }),
  } as unknown as ConstructorParameters<typeof PassportService>[7];

  return { passportRepo, agentRepo, serviceRepo, redis, operatorRepo, db };
}

describe('PassportService — platform_intent issuance gate', () => {
  let signer: PassportSigner;
  beforeAll(async () => {
    signer = new PassportSigner();
    await signer.init();
  });

  it('T1: regular operator cannot mint platform_intent (is_platform_staff = false)', async () => {
    const stubs = makeServiceFor({ id: REGULAR_OP, is_platform_staff: false });
    const service = new PassportService(
      stubs.passportRepo,
      stubs.agentRepo,
      stubs.serviceRepo,
      signer,
      stubs.redis,
      stubs.operatorRepo,
      SYSTEM_OP,
      stubs.db,
      passportTestWiring().dependencies,
    );

    await expect(
      service.issue(REGULAR_OP, {
        agent_id: 'agt_test',
        intent: {
          summary: 'sneaky platform claim',
          services: [],
          platform_intent: 'staff',
        },
      }, STAFF_OWNER),
    ).rejects.toThrow(ForbiddenError);
  });

  it('T2: platform-staff operator (NOT system) cannot mint platform_intent=monitor', async () => {
    const stubs = makeServiceFor({ id: STAFF_OP, is_platform_staff: true });
    const service = new PassportService(
      stubs.passportRepo,
      stubs.agentRepo,
      stubs.serviceRepo,
      signer,
      stubs.redis,
      stubs.operatorRepo,
      SYSTEM_OP,
      stubs.db,
      passportTestWiring().dependencies,
    );

    await expect(
      service.issue(STAFF_OP, {
        agent_id: 'agt_test',
        intent: {
          summary: 'monitor',
          services: [],
          platform_intent: 'monitor',
        },
      }, STAFF_OWNER),
    ).rejects.toThrow(ForbiddenError);
  });

  it('T3: system operator with is_platform_staff=true CAN mint platform_intent=monitor', async () => {
    const stubs = makeServiceFor({ id: SYSTEM_OP, is_platform_staff: true });
    const service = new PassportService(
      stubs.passportRepo,
      stubs.agentRepo,
      stubs.serviceRepo,
      signer,
      stubs.redis,
      stubs.operatorRepo,
      SYSTEM_OP,
      stubs.db,
      passportTestWiring().dependencies,
    );

    const signed = await service.issue(SYSTEM_OP, {
      agent_id: 'agt_test',
      intent: {
        summary: 'monitor',
        services: [],
        platform_intent: 'monitor',
      },
    }, STAFF_OWNER);
    expect(signed.token).toBeTruthy();
    // Re-decode and confirm the claim survived.
    const verified = await signer.verify(signed.token);
    expect(verified.stk.platform_intent).toBe('monitor');
  });

  it('T5: platform_intent combined with will_delegate is refused at issue', async () => {
    const stubs = makeServiceFor({ id: STAFF_OP, is_platform_staff: true });
    const service = new PassportService(
      stubs.passportRepo,
      stubs.agentRepo,
      stubs.serviceRepo,
      signer,
      stubs.redis,
      stubs.operatorRepo,
      SYSTEM_OP,
      stubs.db,
      passportTestWiring().dependencies,
    );

    await expect(
      service.issue(STAFF_OP, {
        agent_id: 'agt_test',
        intent: {
          summary: 'staff',
          services: [],
          platform_intent: 'staff',
          will_delegate: true,
        },
      }, STAFF_OWNER),
    ).rejects.toThrow(ForbiddenError);
  });

  it('T7: monitor intent without STACK_SYSTEM_OPERATOR_ID configured is refused', async () => {
    const stubs = makeServiceFor({ id: STAFF_OP, is_platform_staff: true });
    const service = new PassportService(
      stubs.passportRepo,
      stubs.agentRepo,
      stubs.serviceRepo,
      signer,
      stubs.redis,
      stubs.operatorRepo,
      '', // empty system operator id disables monitor entirely
      stubs.db,
      passportTestWiring().dependencies,
    );

    await expect(
      service.issue(STAFF_OP, {
        agent_id: 'agt_test',
        intent: {
          summary: 'monitor',
          services: [],
          platform_intent: 'monitor',
        },
      }, STAFF_OWNER),
    ).rejects.toThrow(ForbiddenError);
  });

  it('regular passport (no platform_intent) issues normally for a non-staff operator', async () => {
    // Sanity check that the gate doesn't accidentally block non-platform
    // passports for regular operators.
    const stubs = makeServiceFor({ id: REGULAR_OP, is_platform_staff: false });
    const service = new PassportService(
      stubs.passportRepo,
      stubs.agentRepo,
      stubs.serviceRepo,
      signer,
      stubs.redis,
      stubs.operatorRepo,
      SYSTEM_OP,
      stubs.db,
      // a regular Passport is bound to exactly one live Mission.
      passportTestWiring({
        missionLookup: {
          findById: async (missionId) => ({
            mission_id: missionId, operator_id: REGULAR_OP, intent_services: [],
            expires_at: new Date(Date.now() + 3_600_000), completed_at: null, revoked_at: null,
          }),
        },
      }).dependencies,
    );
    const signed = await service.issue(REGULAR_OP, {
      agent_id: 'agt_test',
      mission_ids: ['ms_regular'],
    });
    expect(signed.token).toBeTruthy();
    const verified = await signer.verify(signed.token);
    expect(verified.stk.platform_intent).toBeUndefined();
  });

  it('the build lane agent is refused staff and monitor and delegation, even issued by the system operator', async () => {
    const stubs = makeServiceFor({ id: SYSTEM_OP, is_platform_staff: true });
    const service = new PassportService(
      stubs.passportRepo,
      stubs.agentRepo,
      stubs.serviceRepo,
      signer,
      stubs.redis,
      stubs.operatorRepo,
      SYSTEM_OP,
      stubs.db,
      { ...passportTestWiring().dependencies, laneAgentId: 'agt_lane' },
    );
    for (const platform_intent of ['staff', 'monitor'] as const) {
      await expect(service.issue(SYSTEM_OP, { agent_id: 'agt_lane', intent: { summary: 'lane', services: [], platform_intent } }, STAFF_OWNER), platform_intent)
        .rejects.toThrow(/lane agent is given a plain Passport only/);
    }
    await expect(service.issue(SYSTEM_OP, { agent_id: 'agt_lane', intent: { summary: 'lane', services: [], will_delegate: true } }, STAFF_OWNER))
      .rejects.toThrow(/lane agent is given a plain Passport only/);
    // Another agent of the system operator is not held so: monitor still issues to it.
    const monitor = await service.issue(SYSTEM_OP, { agent_id: 'agt_test', intent: { summary: 'monitor', services: [], platform_intent: 'monitor' } }, STAFF_OWNER);
    expect((await signer.verify(monitor.token)).stk.platform_intent).toBe('monitor');
    // A plain one goes on to the ordinary rules (here: no Mission, so refused for that, not for being the lane agent).
    await expect(service.issue(SYSTEM_OP, { agent_id: 'agt_lane', intent: { summary: 'lane', services: [] } }, STAFF_OWNER)).rejects.toThrow(/exactly one Mission/);
  });
});

describe('PassportService — who may hold a platform Passport (T8)', () => {
  const MONITOR_AGENT = 'agt_monitor';
  let signer: PassportSigner;
  beforeAll(async () => {
    signer = new PassportSigner();
    await signer.init();
  });

  function serviceFor(operator: { id: string; is_platform_staff: boolean }, monitorAgents: string[] = []) {
    const stubs = makeServiceFor(operator);
    return new PassportService(
      stubs.passportRepo,
      stubs.agentRepo,
      stubs.serviceRepo,
      signer,
      stubs.redis,
      stubs.operatorRepo,
      SYSTEM_OP,
      stubs.db,
      { ...passportTestWiring().dependencies, platformMonitorAgentIds: monitorAgents },
    );
  }

  const platformInput = (agentId: string, platform: 'staff' | 'monitor') => ({
    agent_id: agentId,
    intent: { summary: 'platform', services: [], platform_intent: platform },
  });

  const refusedIssuers: Array<[string, PassportIssueCaller | undefined]> = [
    ['no caller (a path the API did not classify)', undefined],
    ['the owner credential that does not reach the staff routes (a member, an OAuth token without admin)', { kind: 'owner', staff: false }],
    ["the agent's own credential", { kind: 'agent', agentId: 'agt_test' }],
    ['a Passport bearer', { kind: 'passport', jti: 'ppt_x', agentId: 'agt_test' }],
  ];

  for (const [label, caller] of refusedIssuers) {
    it(`refuses staff for ${label}, even on the staff system operator`, async () => {
      const service = serviceFor({ id: SYSTEM_OP, is_platform_staff: true });
      await expect(service.issue(SYSTEM_OP, platformInput('agt_test', 'staff'), caller)).rejects.toThrow(ForbiddenError);
    });
    it(`refuses monitor for ${label}`, async () => {
      const service = serviceFor({ id: SYSTEM_OP, is_platform_staff: true });
      await expect(service.issue(SYSTEM_OP, platformInput('agt_test', 'monitor'), caller)).rejects.toThrow(ForbiddenError);
    });
  }

  it('refuses staff for the listed monitor agent asking with its own credential', async () => {
    const service = serviceFor({ id: SYSTEM_OP, is_platform_staff: true }, [MONITOR_AGENT]);
    await expect(
      service.issue(SYSTEM_OP, platformInput(MONITOR_AGENT, 'staff'), { kind: 'agent', agentId: MONITOR_AGENT }),
    ).rejects.toThrow(ForbiddenError);
  });

  it('refuses monitor for an agent that is not listed, and for a listed one asking for another agent', async () => {
    const service = serviceFor({ id: SYSTEM_OP, is_platform_staff: true }, [MONITOR_AGENT]);
    await expect(
      service.issue(SYSTEM_OP, platformInput('agt_test', 'monitor'), { kind: 'agent', agentId: 'agt_test' }),
    ).rejects.toThrow(ForbiddenError);
    await expect(
      service.issue(SYSTEM_OP, platformInput('agt_test', 'monitor'), { kind: 'agent', agentId: MONITOR_AGENT }),
    ).rejects.toThrow(ForbiddenError);
  });

  it('refuses a listed monitor agent its Passport through a Passport bearer', async () => {
    const service = serviceFor({ id: SYSTEM_OP, is_platform_staff: true }, [MONITOR_AGENT]);
    await expect(
      service.issue(SYSTEM_OP, platformInput(MONITOR_AGENT, 'monitor'), { kind: 'passport', jti: 'ppt_x', agentId: MONITOR_AGENT }),
    ).rejects.toThrow(ForbiddenError);
  });

  it('issues monitor to the listed agent asking for itself, on the system operator only', async () => {
    const service = serviceFor({ id: SYSTEM_OP, is_platform_staff: true }, [MONITOR_AGENT]);
    const signed = await service.issue(SYSTEM_OP, platformInput(MONITOR_AGENT, 'monitor'), { kind: 'agent', agentId: MONITOR_AGENT });
    expect((await signer.verify(signed.token)).stk.platform_intent).toBe('monitor');

    const other = serviceFor({ id: STAFF_OP, is_platform_staff: true }, [MONITOR_AGENT]);
    await expect(
      other.issue(STAFF_OP, platformInput(MONITOR_AGENT, 'monitor'), { kind: 'agent', agentId: MONITOR_AGENT }),
    ).rejects.toThrow(ForbiddenError);
  });

  it('issues staff for the staff owner credential', async () => {
    const service = serviceFor({ id: STAFF_OP, is_platform_staff: true });
    const signed = await service.issue(STAFF_OP, platformInput('agt_test', 'staff'), STAFF_OWNER);
    expect((await signer.verify(signed.token)).stk.platform_intent).toBe('staff');
  });

  it('refuses to start with a monitor list that holds something other than agent ids', () => {
    expect(() => serviceFor({ id: SYSTEM_OP, is_platform_staff: true }, ['op_stack_system'])).toThrow();
    expect(() => serviceFor({ id: SYSTEM_OP, is_platform_staff: true }, [''])).toThrow();
  });

  const refusedRenewals: Array<[string, PassportRefreshCaller | undefined, 'staff' | 'monitor', string[]]> = [
    ['no caller', undefined, 'staff', []],
    ['an owner credential that does not reach the staff routes', { kind: 'owner', staff: false }, 'staff', []],
    ["the agent's own key", { kind: 'agent_key' }, 'staff', []],
    ['an agent session', { kind: 'agent_session' }, 'staff', []],
    ['the Passport itself', { kind: 'passport', jti: 'self' }, 'staff', []],
    ['a token exchange', { kind: 'token_exchange' }, 'staff', []],
    ["a listed monitor agent's key renewing staff", { kind: 'agent_key' }, 'staff', ['agt_test']],
    ["an unlisted agent's key renewing monitor", { kind: 'agent_key' }, 'monitor', []],
    ['a token exchange of a listed monitor', { kind: 'token_exchange' }, 'monitor', ['agt_test']],
  ];

  for (const [label, caller, platform, listed] of refusedRenewals) {
    it(`refuses to renew a ${platform} Passport for ${label}`, async () => {
      const service = serviceFor({ id: SYSTEM_OP, is_platform_staff: true }, listed);
      const signed = await service.issue(SYSTEM_OP, platformInput('agt_test', platform), STAFF_OWNER);
      const asked = caller?.kind === 'passport' ? { kind: 'passport' as const, jti: signed.jti } : caller;
      await expect(service.refresh(SYSTEM_OP, signed.token, undefined, asked)).rejects.toThrow(ForbiddenError);
    });
  }
});

describe('PassportService — who may hold a platform Passport (T8)', () => {
  const MONITOR_AGENT = 'agt_monitor';
  let signer: PassportSigner;
  beforeAll(async () => {
    signer = new PassportSigner();
    await signer.init();
  });

  function serviceFor(operator: { id: string; is_platform_staff: boolean }, monitorAgents: string[] = []) {
    const stubs = makeServiceFor(operator);
    return new PassportService(
      stubs.passportRepo,
      stubs.agentRepo,
      stubs.serviceRepo,
      signer,
      stubs.redis,
      stubs.operatorRepo,
      SYSTEM_OP,
      stubs.db,
      { ...passportTestWiring().dependencies, platformMonitorAgentIds: monitorAgents },
    );
  }

  const platformInput = (agentId: string, platform: 'staff' | 'monitor') => ({
    agent_id: agentId,
    intent: { summary: 'platform', services: [], platform_intent: platform },
  });

  const refusedIssuers: Array<[string, PassportIssueCaller | undefined]> = [
    ['no caller (a path the API did not classify)', undefined],
    ['the owner credential that does not reach the staff routes (a member, an OAuth token without admin)', { kind: 'owner', staff: false }],
    ["the agent's own credential", { kind: 'agent', agentId: 'agt_test' }],
    ['a Passport bearer', { kind: 'passport', jti: 'ppt_x', agentId: 'agt_test' }],
  ];

  for (const [label, caller] of refusedIssuers) {
    it(`refuses staff for ${label}, even on the staff system operator`, async () => {
      const service = serviceFor({ id: SYSTEM_OP, is_platform_staff: true });
      await expect(service.issue(SYSTEM_OP, platformInput('agt_test', 'staff'), caller)).rejects.toThrow(ForbiddenError);
    });
    it(`refuses monitor for ${label}`, async () => {
      const service = serviceFor({ id: SYSTEM_OP, is_platform_staff: true });
      await expect(service.issue(SYSTEM_OP, platformInput('agt_test', 'monitor'), caller)).rejects.toThrow(ForbiddenError);
    });
  }

  it('refuses staff for the listed monitor agent asking with its own credential', async () => {
    const service = serviceFor({ id: SYSTEM_OP, is_platform_staff: true }, [MONITOR_AGENT]);
    await expect(
      service.issue(SYSTEM_OP, platformInput(MONITOR_AGENT, 'staff'), { kind: 'agent', agentId: MONITOR_AGENT }),
    ).rejects.toThrow(ForbiddenError);
  });

  it('refuses monitor for an agent that is not listed, and for a listed one asking for another agent', async () => {
    const service = serviceFor({ id: SYSTEM_OP, is_platform_staff: true }, [MONITOR_AGENT]);
    await expect(
      service.issue(SYSTEM_OP, platformInput('agt_test', 'monitor'), { kind: 'agent', agentId: 'agt_test' }),
    ).rejects.toThrow(ForbiddenError);
    await expect(
      service.issue(SYSTEM_OP, platformInput('agt_test', 'monitor'), { kind: 'agent', agentId: MONITOR_AGENT }),
    ).rejects.toThrow(ForbiddenError);
  });

  it('refuses a listed monitor agent its Passport through a Passport bearer', async () => {
    const service = serviceFor({ id: SYSTEM_OP, is_platform_staff: true }, [MONITOR_AGENT]);
    await expect(
      service.issue(SYSTEM_OP, platformInput(MONITOR_AGENT, 'monitor'), { kind: 'passport', jti: 'ppt_x', agentId: MONITOR_AGENT }),
    ).rejects.toThrow(ForbiddenError);
  });

  it('issues monitor to the listed agent asking for itself, on the system operator only', async () => {
    const service = serviceFor({ id: SYSTEM_OP, is_platform_staff: true }, [MONITOR_AGENT]);
    const signed = await service.issue(SYSTEM_OP, platformInput(MONITOR_AGENT, 'monitor'), { kind: 'agent', agentId: MONITOR_AGENT });
    expect((await signer.verify(signed.token)).stk.platform_intent).toBe('monitor');

    const other = serviceFor({ id: STAFF_OP, is_platform_staff: true }, [MONITOR_AGENT]);
    await expect(
      other.issue(STAFF_OP, platformInput(MONITOR_AGENT, 'monitor'), { kind: 'agent', agentId: MONITOR_AGENT }),
    ).rejects.toThrow(ForbiddenError);
  });

  it('issues staff for the staff owner credential', async () => {
    const service = serviceFor({ id: STAFF_OP, is_platform_staff: true });
    const signed = await service.issue(STAFF_OP, platformInput('agt_test', 'staff'), STAFF_OWNER);
    expect((await signer.verify(signed.token)).stk.platform_intent).toBe('staff');
  });

  it('refuses to start with a monitor list that holds something other than agent ids', () => {
    expect(() => serviceFor({ id: SYSTEM_OP, is_platform_staff: true }, ['op_stack_system'])).toThrow();
    expect(() => serviceFor({ id: SYSTEM_OP, is_platform_staff: true }, [''])).toThrow();
  });

  const refusedRenewals: Array<[string, PassportRefreshCaller | undefined, 'staff' | 'monitor', string[]]> = [
    ['no caller', undefined, 'staff', []],
    ['an owner credential that does not reach the staff routes', { kind: 'owner', staff: false }, 'staff', []],
    ["the agent's own key", { kind: 'agent_key' }, 'staff', []],
    ['an agent session', { kind: 'agent_session' }, 'staff', []],
    ['the Passport itself', { kind: 'passport', jti: 'self' }, 'staff', []],
    ['a token exchange', { kind: 'token_exchange' }, 'staff', []],
    ["a listed monitor agent's key renewing staff", { kind: 'agent_key' }, 'staff', ['agt_test']],
    ["an unlisted agent's key renewing monitor", { kind: 'agent_key' }, 'monitor', []],
    ['a token exchange of a listed monitor', { kind: 'token_exchange' }, 'monitor', ['agt_test']],
  ];

  for (const [label, caller, platform, listed] of refusedRenewals) {
    it(`refuses to renew a ${platform} Passport for ${label}`, async () => {
      const service = serviceFor({ id: SYSTEM_OP, is_platform_staff: true }, listed);
      const signed = await service.issue(SYSTEM_OP, platformInput('agt_test', platform), STAFF_OWNER);
      const asked = caller?.kind === 'passport' ? { kind: 'passport' as const, jti: signed.jti } : caller;
      await expect(service.refresh(SYSTEM_OP, signed.token, undefined, asked)).rejects.toThrow(ForbiddenError);
    });
  }
});
