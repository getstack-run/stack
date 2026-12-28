// Behavioural tests for createAuthMiddleware.
//
// This file exists because the middleware had NONE. The only test that
// touched the dashboard-session path (require-platform.test.ts) counted
// occurrences of a string in the source, so it passed identically with
// and without the privilege-escalation bug it was nominally guarding.
//
// The bug: a team member's dashboard session carries `member_id`, but the
// SESSION_JWT_AUDIENCE branch never read it. The request therefore
// authenticated as the bare parent operator — inheriting is_admin off the
// operator row, skipping requireOperatorAdmin's role gate, and losing
// allowed_connections scoping (which fails OPEN when undefined).

import { afterAll, beforeAll, describe, it, expect } from 'vitest';
import { NotFoundError, PassportRevokedError, SESSION_JWT_AUDIENCE } from '@stack/shared';
import { PassportSigner } from '@stack/vault';
import {
  createAuthMiddleware,
  createEnrollmentAuthMiddleware,
  MAX_BEARER_TOKEN_LENGTH,
  laneWorkPrincipal,
  shipReviewerAgentIds,
} from './auth.js';
import { requireOperatorAdmin } from './require-platform.js';
import { fakeEntitlements } from '../test/entitlements.js';
import { fakeBrowserSessions } from '../test/browser-sessions.js';
import { EngineRegistries } from '../config/registries.js';
import { env } from '../config/env.js';

const OPERATOR = {
  id: 'op_acme',
  email: 'owner@acme.test',
  tier: 'business',
  status: 'active',
  is_admin: true, // operator-account-admin: suspend/comp/tier-toggle authority
  is_platform_staff: true, // STACK staff account
  is_partner: true,
  stripe_customer_id: 'cus_1',
};

const MEMBER_READONLY = {
  id: 'mem_ro',
  operator_id: 'op_acme',
  email: 'ro@acme.test',
  role: 'readonly',
  status: 'active',
  allowed_connections: ['conn_1'],
};

type MemberRow = typeof MEMBER_READONLY;

/**
 * Minimal Services double. Only the collaborators the JWT path touches:
 * the signer (which resolves the token), the operator lookup, and the
 * member lookup. Anything else the middleware reaches for is a genuine
 * test failure, not something to stub away.
 */
function fakeServices(opts: {
  aud: string;
  payload?: Record<string, unknown>;
  sub?: string;
  members?: MemberRow[];
  operator?: Partial<typeof OPERATOR>;
  passportClaims?: Record<string, unknown>;
  sessionActive?: boolean;
}) {
  const operator = { ...OPERATOR, ...(opts.operator ?? {}) };
  const members = opts.members ?? [MEMBER_READONLY];
  return {
    get browserSessions() { return fakeBrowserSessions(this); },
    signer: {
      verifyAccessOrSession: async () => ({
        sub: opts.sub ?? operator.id,
        aud: opts.aud,
        payload: {
          email: opts.payload?.['member_id'] ? (members.find(member => member.id === opts.payload?.['member_id'])?.email ?? 'removed@acme.test') : operator.email,
          ...(opts.payload?.['member_id'] ? { is_member: true } : {}),
          ...(opts.payload ?? {}),
        },
      }),
    },
    registries: new EngineRegistries(),
    entitlements: fakeEntitlements(), operator: {
      getById: async (id: string) => {
        if (id !== operator.id) throw new Error('operator not found');
        return operator;
      },
    },
    member: {
      findById: async (id: string) => members.find((m) => m.id === id),
    },
    dashboardSessions: {
      assertActive: async () => {
        if (opts.sessionActive === false) throw new Error('synthetic revoked session family');
      },
    },
    passport: {
      verify: async () => opts.passportClaims,
    },
  } as never;
}

function fakeRequest(token = 'not-an-sk-live-token', route: { method: string; url: string } = { method: 'GET', url: '/v1/agents' }) {
  const logged: unknown[] = [];
  const req = {
    headers: { authorization: `Bearer ${token}` },
    method: route.method,
    routeOptions: { url: route.url },
    log: {
      info: (...a: unknown[]) => logged.push(a),
      warn: (...a: unknown[]) => logged.push(a),
      error: (...a: unknown[]) => logged.push(a),
    },
  };
  return req as unknown as Parameters<ReturnType<typeof createAuthMiddleware>>[0];
}

const fakeReply = {
  header() { return this; },
  status() { return this; },
  send() { return this; },
} as unknown as Parameters<ReturnType<typeof createAuthMiddleware>>[1];

async function authenticateWith(services: never, token?: string, route?: { method: string; url: string }) {
  const req = fakeRequest(token, route);
  await createAuthMiddleware(services)(req, fakeReply);
  return req as unknown as Record<string, unknown>;
}

function peekableJwt(payload: Record<string, unknown>): string {
  const header = Buffer.from(JSON.stringify({ alg: 'EdDSA', typ: 'JWT' })).toString('base64url');
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  return `${header}.${body}.signature`;
}

describe('bearer size ceiling', () => {
  function noLookupServices(events: string[]) {
    return {
      signer: {
        verifyAccessOrSession: async () => { events.push('session-verify'); },
        verifyEnrollmentTicket: async () => { events.push('ticket-verify'); },
      },
      entitlements: fakeEntitlements(), operator: {
        authenticateByApiKey: async () => { events.push('api-key-db'); },
        getById: async () => { events.push('operator-db'); },
      },
      agent: {
        getById: async () => { events.push('agent-db'); },
      },
      passport: {
        verify: async () => { events.push('passport-verify'); },
      },
      redis: {
        get: async () => { events.push('redis-get'); },
        set: async () => { events.push('redis-set'); },
      },
    } as never;
  }

  it('rejects an oversized JWT before decode, verification, DB, or Redis work', async () => {
    const events: string[] = [];
    const services = noLookupServices(events);
    await expect(authenticateWith(services, 'x'.repeat(MAX_BEARER_TOKEN_LENGTH + 1)))
      .rejects.toThrow();
    expect(events).toEqual([]);
  });

  it('also rejects it before the enrollment-ticket verifier runs', async () => {
    const events: string[] = [];
    const services = noLookupServices(events);
    await expect(createEnrollmentAuthMiddleware(services)(
      fakeRequest('x'.repeat(MAX_BEARER_TOKEN_LENGTH + 1)),
      fakeReply,
    )).rejects.toThrow();
    expect(events).toEqual([]);
  });
});

describe('dashboard session carrying member_id', () => {
  it('populates the member context from the DB row', async () => {
    const req = await authenticateWith(
      fakeServices({ aud: SESSION_JWT_AUDIENCE, payload: { member_id: 'mem_ro' } }),
    );

    expect(req['operatorId']).toBe('op_acme');
    expect(req['memberId']).toBe('mem_ro');
    expect(req['memberRole']).toBe('readonly');
    expect(req['allowedConnections']).toEqual(['conn_1']);
  });

  it('does NOT inherit the operator row authority flags', async () => {
    // The escalation. The operator row has all three set; the member
    // must end up with none of them.
    const req = await authenticateWith(
      fakeServices({ aud: SESSION_JWT_AUDIENCE, payload: { member_id: 'mem_ro' } }),
    );

    expect(req['isAdmin']).toBe(false);
    expect(req['isPlatformStaff']).toBe(false);
    expect(req['isPartner']).toBe(false);
  });

  it('is refused by requireOperatorAdmin at role readonly', async () => {
    // End-to-end proof of the actual exploit: before the fix memberId was
    // unset, requireOperatorAdmin took its "the operator owns their own
    // account" branch, and this resolved — reaching member CRUD, i.e.
    // PATCH /v1/team/members/:id, i.e. self-promotion to admin.
    const req = await authenticateWith(
      fakeServices({ aud: SESSION_JWT_AUDIENCE, payload: { member_id: 'mem_ro' } }),
    );

    await expect(
      requireOperatorAdmin(
        req as unknown as Parameters<typeof requireOperatorAdmin>[0],
        {} as unknown as Parameters<typeof requireOperatorAdmin>[1],
      ),
    ).rejects.toThrow(/operator-admin/);
  });

  it('still allows an admin member through requireOperatorAdmin', async () => {
    const admin = { ...MEMBER_READONLY, id: 'mem_admin', role: 'admin' };
    const req = await authenticateWith(
      fakeServices({
        aud: SESSION_JWT_AUDIENCE,
        payload: { member_id: 'mem_admin' },
        members: [admin],
      }),
    );

    expect(req['memberRole']).toBe('admin');
    await expect(
      requireOperatorAdmin(
        req as unknown as Parameters<typeof requireOperatorAdmin>[0],
        {} as unknown as Parameters<typeof requireOperatorAdmin>[1],
      ),
    ).resolves.toBeUndefined();
  });

  it('keeps isDashboardSession set — it describes the channel, not privilege', async () => {
    // the human at the browser IS the step-up ceremony. The fix
    // must not take this away, or every member action starts demanding an
    // approval that only a dashboard session can grant.
    const req = await authenticateWith(
      fakeServices({ aud: SESSION_JWT_AUDIENCE, payload: { member_id: 'mem_ro' } }),
    );
    expect(req['isDashboardSession']).toBe(true);
  });

  it('fails closed when the member was revoked after the token was issued', async () => {
    const revoked = { ...MEMBER_READONLY, status: 'revoked' };
    await expect(
      authenticateWith(
        fakeServices({
          aud: SESSION_JWT_AUDIENCE,
          payload: { member_id: 'mem_ro' },
          members: [revoked],
        }),
      ),
    ).rejects.toThrow();
  });

  it('fails closed when the server-side session family was revoked', async () => {
    await expect(authenticateWith(fakeServices({
      aud: SESSION_JWT_AUDIENCE,
      payload: { member_id: 'mem_ro' },
      sessionActive: false,
    }))).rejects.toThrow('synthetic revoked session family');
  });

  it('fails closed when the member row is gone entirely', async () => {
    await expect(
      authenticateWith(
        fakeServices({
          aud: SESSION_JWT_AUDIENCE,
          payload: { member_id: 'mem_ghost' },
          members: [],
        }),
      ),
    ).rejects.toThrow();
  });

  it('fails closed when the member belongs to a different operator', async () => {
    // Cross-operator binding. No path can forge this today (we sign the
    // token), but none of the three re-load sites checked it either, so
    // any future issuer that gets member_id wrong would have been honoured
    // against whatever operator sat in `sub`.
    const foreign = { ...MEMBER_READONLY, operator_id: 'op_other' };
    await expect(
      authenticateWith(
        fakeServices({
          aud: SESSION_JWT_AUDIENCE,
          payload: { member_id: 'mem_ro' },
          members: [foreign],
        }),
      ),
    ).rejects.toThrow();
  });

  it('leaves no inherited authority behind when the member load fails', async () => {
    // The flags are cleared BEFORE the load precisely so a throw cannot
    // leave a half-built request carrying operator authority.
    const req = fakeRequest();
    const services = fakeServices({
      aud: SESSION_JWT_AUDIENCE,
      payload: { member_id: 'mem_ghost' },
      members: [],
    });
    await expect(createAuthMiddleware(services)(req, fakeReply)).rejects.toThrow();

    const r = req as unknown as Record<string, unknown>;
    expect(r['isAdmin']).toBe(false);
    expect(r['isPlatformStaff']).toBe(false);
    expect(r['isPartner']).toBe(false);
    expect(r['memberId']).toBeUndefined();
  });
});

describe('dashboard session with no member_id (the operator themselves)', () => {
  it('keeps the operator row authority', async () => {
    const req = await authenticateWith(fakeServices({ aud: SESSION_JWT_AUDIENCE, payload: {} }));

    expect(req['operatorId']).toBe('op_acme');
    expect(req['memberId']).toBeUndefined();
    expect(req['isAdmin']).toBe(true);
    expect(req['isPlatformStaff']).toBe(true);
    expect(req['isPartner']).toBe(true);
    expect(req['isDashboardSession']).toBe(true);
  });
});

describe('OAuth access token carrying member_id', () => {
  it('clears inherited authority the same way the session path does', async () => {
    // The OAuth branch re-loaded the member row but cleared none of the
    // operator flags, so an OAuth member context kept is_admin AND
    // is_platform_staff. Both member paths must agree.
    const req = await authenticateWith(
      fakeServices({ aud: 'stack:api', payload: { member_id: 'mem_ro', scope: 'agents:read' } }),
    );

    expect(req['memberId']).toBe('mem_ro');
    expect(req['memberRole']).toBe('readonly');
    expect(req['isAdmin']).toBe(false);
    expect(req['isPlatformStaff']).toBe(false);
    expect(req['isPartner']).toBe(false);
    // Not a browser session — must not get the step-up free pass.
    expect(req['isDashboardSession']).toBeUndefined();
  });
});

describe('verified inbound Passport context', () => {
  it('stamps generic verified authority without exposing credential references', async () => {
    const token = peekableJwt({ aud: 'stack:passport' });
    const req = await authenticateWith(
      fakeServices({
        aud: 'stack:passport',
        passportClaims: {
          jti: 'pp_verified',
          stk: {
            operator_id: 'op_acme',
            agent_id: 'agt_verified',
            mission_ids: ['ms_verified'],
            intent_services: ['github'],
            services: [{
              service_id: 'svc_github',
              service_name: 'github',
              scopes: ['issues:read'],
              connection_id: 'scon_github',
              credential_ref: 'must-not-propagate',
            }],
          },
        },
      }),
      token,
    );

    expect(req['agentId']).toBe('agt_verified');
    expect(req['passportContext']).toEqual({
      jti: 'pp_verified',
      operator_id: 'op_acme',
      agent_id: 'agt_verified',
      mission_ids: ['ms_verified'],
      intent_services: ['github'],
      services: [{
        service_id: 'svc_github',
        service_name: 'github',
        scopes: ['issues:read'],
        connection_id: 'scon_github',
      }],
    });
    expect(req['platformPassport']).toBeUndefined();
  });

  it('normalizes optional mission and intent lists for legacy Passports', async () => {
    const token = peekableJwt({ aud: 'stack:passport' });
    const req = await authenticateWith(
      fakeServices({
        aud: 'stack:passport',
        passportClaims: {
          jti: 'pp_legacy',
          stk: {
            operator_id: 'op_acme',
            agent_id: 'agt_legacy',
            services: [],
          },
        },
      }),
      token,
    );

    expect(req['passportContext']).toMatchObject({
      mission_ids: [],
      intent_services: [],
    });
  });
});

describe('a Passport made for a workspace command', () => {
  const token = peekableJwt({ aud: 'stack:passport' });
  const commandPassport = () => fakeServices({
    aud: 'stack:passport',
    passportClaims: {
      jti: 'pp_command',
      stk: {
        operator_id: 'op_acme',
        agent_id: 'agt_command',
        mission_ids: ['ms_command'],
        services: [],
        workspace_command: { workspace_id: 'ws_1' },
      },
    },
  });

  it('is accepted on the proxy routes it was made for', async () => {
    for (const route of [
      { method: 'POST', url: '/v1/proxy' },
      { method: 'GET', url: '/v1/proxy/usage' },
      { method: 'POST', url: '/v1/proxy/operations/get' },
    ]) {
      const req = await authenticateWith(commandPassport(), token, route);
      expect(req['agentId'], route.url).toBe('agt_command');
    }
  });

  it('is refused as a bearer on every route that mints or renews a Passport, and on every workspace route', async () => {
    for (const route of [
      { method: 'POST', url: '/v1/passports/issue' },
      { method: 'POST', url: '/v1/passports/refresh' },
      { method: 'POST', url: '/v1/passports/delegate' },
      { method: 'POST', url: '/v1/passports/revoke' },
      { method: 'POST', url: '/v1/accounts/:id/workspaces/exec' },
      { method: 'GET', url: '/v1/accounts/:id/workspaces' },
      { method: 'POST', url: '/v1/accounts/:id/workspaces/:wid/files/read' },
      { method: 'POST', url: '/v1/accounts/:id/workspaces/:wid/stop' },
      { method: 'GET', url: '/v1/agents' },
    ]) {
      await expect(authenticateWith(commandPassport(), token, route), `${route.method} ${route.url}`)
        .rejects.toMatchObject({ code: 'FORBIDDEN' });
    }
  });

  it('is refused where the route is unknown, so a new route is closed to it until someone opens it', async () => {
    const req = fakeRequest(token);
    (req as unknown as { routeOptions: unknown }).routeOptions = undefined;
    await expect(createAuthMiddleware(commandPassport())(req, fakeReply)).rejects.toMatchObject({ code: 'FORBIDDEN' });
  });
});

describe('operator with a pending erasure job', () => {
  it('rejects a dashboard session before member context is applied', async () => {
    await expect(authenticateWith(fakeServices({
      aud: SESSION_JWT_AUDIENCE,
      payload: { member_id: 'mem_ro' },
      operator: { status: 'deleted' },
    }))).rejects.toMatchObject({ code: 'OPERATOR_DELETED' });
  });

  it('rejects an OAuth access token before its live-family check', async () => {
    await expect(authenticateWith(fakeServices({
      aud: 'stack:api',
      payload: { token_family_id: 'family_pending_erasure' },
      operator: { status: 'deleted' },
    }))).rejects.toMatchObject({ code: 'OPERATOR_DELETED' });
  });
});

describe('unknown audience', () => {
  it('is refused', async () => {
    await expect(
      authenticateWith(fakeServices({ aud: 'stack:something-else' })),
    ).rejects.toThrow();
  });
});

describe('agent JWT replay protection ordering', () => {
  function agentServices(options?: {
    verifyError?: Error;
    redisResult?: 'OK' | null;
    oversizedAgentLookup?: () => void;
    /** The `exp` the signer reports for the verified token (seconds), default a minute from now. */
    verifiedExp?: number;
  }) {
    const events: string[] = [];
    const replayWrites: unknown[][] = [];
    return {
      events,
      replayWrites,
      services: {
        agent: {
          getById: async () => {
            options?.oversizedAgentLookup?.();
            events.push('agent');
            return {
              id: 'agt_verified',
              operator_id: 'op_acme',
              pubkey: { kty: 'OKP', crv: 'Ed25519', x: 'public' },
              enrolled_at: new Date(),
              status: 'active',
              passport_blocked: false,
            };
          },
        },
        signer: {
          verifyAgentJwt: async () => {
            events.push('verify');
            if (options?.verifyError) throw options.verifyError;
            return { sub: 'agt_verified', jti: 'aj_0123456789abcdefghijkl', iat: 0, exp: options?.verifiedExp ?? Math.floor(Date.now() / 1_000) + 60 };
          },
        },
        entitlements: fakeEntitlements(), operator: {
          getById: async () => {
            events.push('operator');
            return OPERATOR;
          },
        },
        redis: {
          set: async (...args: unknown[]) => {
            events.push('redis');
            replayWrites.push(args);
            return options && 'redisResult' in options ? options.redisResult : 'OK';
          },
        },
      } as never,
    };
  }

  function agentJwt(overrides: Record<string, unknown> = {}): string {
    return peekableJwt({
      iss: 'stack-sdk',
      sub: 'agt_verified',
      jti: 'aj_0123456789abcdefghijkl',
      exp: Math.floor(Date.now() / 1_000) + 60,
      ...overrides,
    });
  }

  it('does not write an attacker-controlled replay key before signature verification', async () => {
    const signatureError = new Error('bad signature');
    signatureError.name = 'JWSSignatureVerificationFailed';
    const fixture = agentServices({ verifyError: signatureError });
    await expect(authenticateWith(fixture.services, agentJwt())).rejects.toThrow();
    expect(fixture.events).toEqual(['agent', 'verify']);
  });

  it('claims the replay nonce only after signature and live operator checks', async () => {
    const fixture = agentServices();
    const request = await authenticateWith(fixture.services, agentJwt());
    expect(fixture.events).toEqual(['agent', 'verify', 'operator', 'redis']);
    expect(request['agentId']).toBe('agt_verified');
  });

  it('rejects a verified nonce already claimed by another request', async () => {
    const fixture = agentServices({ redisResult: null });
    await expect(authenticateWith(fixture.services, agentJwt()))
      .rejects.toMatchObject({ code: 'AGENT_JWT_REPLAYED' });
    expect(fixture.events).toEqual(['agent', 'verify', 'operator', 'redis']);
  });

  it('remembers a nonce for the whole life of the token: its exp plus the clock tolerance, never under 120 seconds', async () => {
    const now = Math.floor(Date.now() / 1_000);
    const sixty = agentServices({ verifiedExp: now + 60 });
    await authenticateWith(sixty.services, agentJwt());
    expect(sixty.replayWrites[0]?.slice(2, 5)).toEqual(['EX', 120, 'NX']);
    // A third-party token may live 120 seconds and still verifies for 30 more: a 120 second memory ended inside that window.
    const longest = agentServices({ verifiedExp: now + 120 });
    await authenticateWith(longest.services, agentJwt());
    const ttl = longest.replayWrites[0]?.[3] as number;
    expect(ttl).toBeGreaterThanOrEqual(120 + 30);
    expect(longest.replayWrites[0]?.slice(2, 3)).toEqual(['EX']);
  });

  it('rejects oversized unverified identifiers before DB or Redis work', async () => {
    let lookedUp = false;
    const fixture = agentServices({ oversizedAgentLookup: () => { lookedUp = true; } });
    await expect(authenticateWith(
      fixture.services,
      agentJwt({ jti: `aj_${'x'.repeat(300)}` }),
    )).rejects.toThrow();
    expect(lookedUp).toBe(false);
    expect(fixture.events).toEqual([]);
  });
});

describe('the option that lets an owner session act as an agent', () => {
  const owner = () => fakeServices({ aud: SESSION_JWT_AUDIENCE, payload: {}, passportClaims: { jti: 'pp_agent', stk: { operator_id: 'op_acme', agent_id: 'agt_michael', mission_ids: ['ms_1'], services: [] } } });
  const withPassport = () => {
    const req = fakeRequest();
    (req.headers as Record<string, string>)['x-passport-token'] = 'pp.jwt';
    return req;
  };

  it('adopts the Passport\'s agent only on a route that asks for it', async () => {
    const asked = withPassport();
    await createAuthMiddleware(owner(), { actAsPassportAgent: true })(asked, fakeReply);
    expect((asked as unknown as Record<string, unknown>)['agentId']).toBe('agt_michael');
    const notAsked = withPassport();
    await createAuthMiddleware(owner())(notAsked, fakeReply);
    expect((notAsked as unknown as Record<string, unknown>)['agentId']).toBeUndefined();
  });

  it('runs after the member floor: a read-only member never becomes an actor', async () => {
    const services = fakeServices({ aud: SESSION_JWT_AUDIENCE, payload: { member_id: 'mem_ro' }, passportClaims: { jti: 'pp_agent', stk: { operator_id: 'op_acme', agent_id: 'agt_michael', mission_ids: ['ms_1'], services: [] } } });
    const req = withPassport();
    (req as unknown as { method: string }).method = 'POST';
    await expect(createAuthMiddleware(services, { actAsPassportAgent: true })(req, fakeReply)).rejects.toThrow();
    expect((req as unknown as Record<string, unknown>)['agentId']).toBeUndefined();
  });
});

describe('a ship Passport (the release promoter\'s)', () => {
  const token = peekableJwt({ aud: 'stack:passport' });
  const shipClaims = (stk: Record<string, unknown> = {}) => ({
    jti: 'pp_ship',
    stk: {
      operator_id: 'op_acme',
      agent_id: 'agt_promoter',
      services: [],
      platform_intent: 'ship',
      ship: { host_app: 'ship-promoter', host_machine_id: '3d8d9e1fa12345' },
      ...stk,
    },
  });
  const verified: unknown[] = [];
  const shipServices = (claims: Record<string, unknown> = shipClaims()) => {
    const services = fakeServices({ aud: 'stack:passport', passportClaims: claims }) as unknown as { passport: { verify: (t: string, o: unknown) => Promise<unknown> } };
    services.passport.verify = async (_token, options) => { verified.push(options); return claims; };
    return services as never;
  };
  let systemOperator: string;
  let laneAgentId: string;
  const setLaneAgent = (id: string) => { (env as { STACK_LANE_AGENT_ID: string }).STACK_LANE_AGENT_ID = id; };
  beforeAll(() => {
    systemOperator = env.STACK_SYSTEM_OPERATOR_ID;
    laneAgentId = env.STACK_LANE_AGENT_ID;
    (env as { STACK_SYSTEM_OPERATOR_ID: string }).STACK_SYSTEM_OPERATOR_ID = 'op_acme';
    setLaneAgent('agt_lane');
  });
  afterAll(() => { (env as { STACK_SYSTEM_OPERATOR_ID: string }).STACK_SYSTEM_OPERATOR_ID = systemOperator; setLaneAgent(laneAgentId); });

  it('is a bearer on the ship routes, as neither staff, admin nor partner, and is verified only there with ship_bearer', async () => {
    for (const route of [
      { method: 'POST', url: '/v1/ship/releases/:id/credentials' },
      { method: 'POST', url: '/v1/ship/releases/:id/token-uses' },
      { method: 'GET', url: '/v1/ship/freeze' },
    ]) {
      verified.length = 0;
      const req = await authenticateWith(shipServices(), token, route);
      expect(req['shipPassport'], route.url).toEqual({ jti: 'pp_ship', host_app: 'ship-promoter', host_machine_id: '3d8d9e1fa12345' });
      expect(req['platformPassport']).toMatchObject({ platform_intent: 'ship' });
      expect(req['isPlatformStaff']).toBe(false);
      expect(req['isAdmin']).toBe(false);
      expect(req['isPartner']).toBe(false);
      expect(verified).toEqual([expect.objectContaining({ ship_bearer: true })]);
    }
  });

  it('is refused on every other route: staff, monitoring, the freeze, governance, Passports, operator routes and the exchange itself', async () => {
    for (const route of [
      { method: 'GET', url: '/v1/admin/monitoring/ship-freeze' },
      { method: 'POST', url: '/v1/admin/ship-freeze/thaw' },
      { method: 'POST', url: '/v1/admin/ship-freeze/override-codes' },
      { method: 'POST', url: '/v1/governance/approvals/:id/decide' },
      { method: 'POST', url: '/v1/passports/issue' },
      { method: 'POST', url: '/v1/passports/refresh' },
      { method: 'POST', url: '/v1/passports/delegate' },
      { method: 'POST', url: '/v1/services/connect' },
      { method: 'GET', url: '/v1/agents' },
      { method: 'POST', url: '/v1/proxy' },
      { method: 'POST', url: '/v1/ship/passport' },
      { method: 'POST', url: '/v1/ship/work/next' },
      { method: 'POST', url: '/v1/ship/work/units/:id/hand-in' },
      { method: 'GET', url: '/v1/shipments' },
    ]) {
      await expect(authenticateWith(shipServices(), token, route), `${route.method} ${route.url}`).rejects.toMatchObject({ code: 'FORBIDDEN' });
    }
    const req = fakeRequest(token);
    (req as unknown as { routeOptions: unknown }).routeOptions = undefined;
    await expect(createAuthMiddleware(shipServices())(req, fakeReply)).rejects.toMatchObject({ code: 'FORBIDDEN' });
  });

  it('is refused when it is not the system operator\'s, or carries no Machine binding', async () => {
    const route = { method: 'GET', url: '/v1/ship/freeze' };
    (env as { STACK_SYSTEM_OPERATOR_ID: string }).STACK_SYSTEM_OPERATOR_ID = 'op_other_system';
    await expect(authenticateWith(shipServices(), token, route)).rejects.toMatchObject({ code: 'INVALID_API_KEY' });
    (env as { STACK_SYSTEM_OPERATOR_ID: string }).STACK_SYSTEM_OPERATOR_ID = '';
    await expect(authenticateWith(shipServices(), token, route)).rejects.toMatchObject({ code: 'INVALID_API_KEY' });
    (env as { STACK_SYSTEM_OPERATOR_ID: string }).STACK_SYSTEM_OPERATOR_ID = 'op_acme';
    const unbound = shipClaims();
    delete (unbound.stk as Record<string, unknown>)['ship'];
    await expect(authenticateWith(shipServices(unbound), token, route)).rejects.toMatchObject({ code: 'FORBIDDEN' });
    // A binding without the intent is refused everywhere, the ship routes included.
    await expect(authenticateWith(shipServices(shipClaims({ platform_intent: undefined })), token, route)).rejects.toMatchObject({ code: 'FORBIDDEN' });
    await expect(authenticateWith(shipServices(shipClaims({ platform_intent: undefined })), token, { method: 'GET', url: '/v1/agents' })).rejects.toMatchObject({ code: 'FORBIDDEN' });
  });

  it('a ship Passport revoked mid-release is refused on the next ship call, by its own error (401), with nothing of the operator read', async () => {
    const services = fakeServices({ aud: 'stack:passport' }) as unknown as { passport: { verify: unknown }; operator: { getById: unknown } };
    let operatorRead = false;
    services.passport.verify = async () => { throw new PassportRevokedError(); };
    services.operator.getById = async () => { operatorRead = true; return OPERATOR; };
    const attempt = authenticateWith(services as never, token, { method: 'POST', url: '/v1/ship/releases/:id/credentials' });
    await expect(attempt).rejects.toBeInstanceOf(PassportRevokedError);
    await expect(attempt).rejects.toMatchObject({ statusCode: 401 });
    expect(operatorRead).toBe(false);
  });

  it('a ship Passport is refused at the proxy as a bearer, whatever the proxy path', async () => {
    for (const url of ['/v1/proxy/:service/*', '/v1/proxy/operations/get', '/v1/llm/openrouter/*', '/v1/passports/refresh', '/v1/passports/delegate']) {
      await expect(authenticateWith(shipServices(), token, { method: 'POST', url }), url).rejects.toMatchObject({ code: 'FORBIDDEN' });
    }
  });

  it('the ship routes refuse every other credential that authenticates: keys, a Console session, OAuth, an agent JWT, a fleet session', async () => {
    const routes = [
      { method: 'POST', url: '/v1/ship/releases' },
      { method: 'POST', url: '/v1/ship/releases/claim' },
      { method: 'POST', url: '/v1/ship/releases/:id/lease' },
      { method: 'POST', url: '/v1/ship/releases/:id/let-go' },
      { method: 'POST', url: '/v1/ship/releases/:id/stage' },
      { method: 'POST', url: '/v1/ship/releases/:id/status' },
      { method: 'POST', url: '/v1/ship/releases/:id/versions' },
      { method: 'POST', url: '/v1/ship/releases/:id/events' },
      { method: 'GET', url: '/v1/ship/releases/:id' },
      { method: 'GET', url: '/v1/ship/releases/:id/versions' },
      { method: 'POST', url: '/v1/ship/releases/:id/credentials' },
      { method: 'POST', url: '/v1/ship/releases/:id/staging-wake' },
      { method: 'POST', url: '/v1/ship/releases/:id/staging-sleep' },
      { method: 'POST', url: '/v1/ship/releases/:id/staging-smoke-key' },
      { method: 'POST', url: '/v1/ship/releases/:id/staging-journey-keys' },
      { method: 'POST', url: '/v1/ship/releases/:id/staging-proof' },
      { method: 'POST', url: '/v1/ship/releases/:id/production-health' },
      { method: 'POST', url: '/v1/ship/releases/:id/publish' },
      { method: 'POST', url: '/v1/ship/releases/:id/deployed-statuses' },
      { method: 'POST', url: '/v1/ship/requests/next' },
      { method: 'GET', url: '/v1/ship/freeze' },
      // The review route takes a reviewer agent's Passport and nothing else either.
      { method: 'POST', url: '/v1/ship/reviews' },
      { method: 'GET', url: '/v1/ship/reviews/queue' },
    ];
    const withKey = (operator: Partial<typeof OPERATOR>) => {
      const services = fakeServices({ aud: SESSION_JWT_AUDIENCE, operator }) as unknown as { operator: Record<string, unknown> };
      services.operator['authenticateByApiKey'] = async () => ({ ...OPERATOR, ...operator });
      return services as never;
    };
    const fleet = () => {
      const services = fakeServices({ aud: 'stack:fleet-session' }) as unknown as Record<string, Record<string, unknown>>;
      services['signer']!['verifyFleetSession'] = async () => ({ operator_id: 'op_acme', agent_id: 'agt_fleet', principal_kind: 'agent' });
      services['fleet'] = { sessionState: async () => ({ claims: {} }) };
      return services as never;
    };
    const agent = () => {
      const services = fakeServices({ aud: 'stack:api' }) as unknown as Record<string, Record<string, unknown>>;
      services['agent'] = { getById: async () => ({ id: 'agt_verified', operator_id: 'op_acme', pubkey: { kty: 'OKP', crv: 'Ed25519', x: 'public' }, enrolled_at: new Date(), status: 'active', passport_blocked: false }) };
      services['signer']!['verifyAgentJwt'] = async () => ({ sub: 'agt_verified', jti: 'aj_0123456789abcdefghijkl', iat: 0, exp: Math.floor(Date.now() / 1_000) + 60 });
      services['redis'] = { set: async () => 'OK' };
      return services as never;
    };
    const callers: Array<[string, () => never, string]> = [
      ['the owner\'s API key', () => withKey({ is_platform_staff: false, is_admin: true }), `sk_live_${'f'.repeat(40)}`],
      ['a staff API key (the system operator\'s own)', () => withKey({ is_platform_staff: true, is_admin: true }), `sk_live_${'s'.repeat(40)}`],
      ['a Console session', () => fakeServices({ aud: SESSION_JWT_AUDIENCE }), peekableJwt({ aud: SESSION_JWT_AUDIENCE })],
      ['an OAuth token', () => fakeServices({ aud: 'stack:api', payload: { scope: 'admin' } }), peekableJwt({ aud: 'stack:api' })],
      ['an agent JWT', agent, peekableJwt({ iss: 'stack-sdk', sub: 'agt_verified', jti: 'aj_0123456789abcdefghijkl', exp: Math.floor(Date.now() / 1_000) + 60 })],
      ['a fleet session', fleet, peekableJwt({ aud: 'stack:fleet-session' })],
    ];
    for (const [who, services, bearer] of callers) {
      // Each authenticates where it belongs.
      await expect(authenticateWith(services(), bearer, { method: 'GET', url: '/v1/auth/context' }), who).resolves.toBeDefined();
      for (const route of routes) {
        await expect(authenticateWith(services(), bearer, route), `${who} ${route.url}`).rejects.toMatchObject({ code: 'FORBIDDEN' });
      }
    }
  });

  it('is the only Passport the ship routes take: a monitor, staff or ordinary Passport is refused there', async () => {
    const route = { method: 'POST', url: '/v1/ship/releases/:id/credentials' };
    for (const stk of [
      { platform_intent: 'monitor', ship: undefined },
      { platform_intent: 'staff', ship: undefined },
      { platform_intent: undefined, ship: undefined, mission_ids: ['ms_1'] },
    ]) {
      await expect(authenticateWith(shipServices(shipClaims(stk)), token, route), JSON.stringify(stk)).rejects.toMatchObject({ code: 'FORBIDDEN' });
    }
  });
});

describe('a lane Passport (the build lane agent\'s)', () => {
  const token = peekableJwt({ aud: 'stack:passport' });
  const LANE_ROUTES = [
    { method: 'POST', url: '/v1/ship/lane/runs' },
    { method: 'POST', url: '/v1/ship/lane/runs/:id/result' },
  ];
  const laneClaims = (stk: Record<string, unknown> = {}) => ({
    jti: 'pp_lane',
    stk: { operator_id: 'op_acme', agent_id: 'agt_lane', services: [], mission_ids: ['ms_lane'], ...stk },
  });
  const LANE_AGENT = { id: 'agt_lane', operator_id: 'op_acme', name: 'stack-lane', status: 'active', passport_blocked: false };
  const laneServices = (claims: Record<string, unknown> = laneClaims(), agent: Record<string, unknown> | Error = LANE_AGENT) => {
    const services = fakeServices({ aud: 'stack:passport', passportClaims: claims }) as unknown as Record<string, unknown>;
    services['agent'] = {
      getById: async (id: string, operatorId?: string) => {
        if (agent instanceof Error) throw agent;
        if (id !== agent['id'] || (operatorId && operatorId !== agent['operator_id'])) throw new NotFoundError('Agent', id);
        return agent;
      },
    };
    return services as never;
  };
  let systemOperator: string;
  let laneAgentId: string;
  const setLaneAgent = (id: string) => { (env as { STACK_LANE_AGENT_ID: string }).STACK_LANE_AGENT_ID = id; };
  beforeAll(() => {
    systemOperator = env.STACK_SYSTEM_OPERATOR_ID;
    laneAgentId = env.STACK_LANE_AGENT_ID;
    (env as { STACK_SYSTEM_OPERATOR_ID: string }).STACK_SYSTEM_OPERATOR_ID = 'op_acme';
    setLaneAgent('agt_lane');
  });
  afterAll(() => { (env as { STACK_SYSTEM_OPERATOR_ID: string }).STACK_SYSTEM_OPERATOR_ID = systemOperator; setLaneAgent(laneAgentId); });

  it('is a bearer on the lane routes only, with its Passport and one Mission, as neither staff, admin, partner nor the promoter', async () => {
    for (const route of LANE_ROUTES) {
      const req = await authenticateWith(laneServices(), token, route);
      expect(req['lanePassport'], route.url).toEqual({ jti: 'pp_lane', agent_id: 'agt_lane', operator_id: 'op_acme', mission_id: 'ms_lane' });
      expect(req['shipPassport']).toBeUndefined();
      expect(req['platformPassport']).toBeUndefined();
      expect(req['isPlatformStaff']).toBe(false);
      expect(req['isAdmin']).toBe(false);
      expect(req['isPartner']).toBe(false);
    }
  });

  it('is refused on every other route: the ship routes, staff, governance, Passports, the proxy and the agent surfaces', async () => {
    for (const route of [
      { method: 'POST', url: '/v1/ship/releases/:id/credentials' },
      { method: 'POST', url: '/v1/ship/requests/next' },
      { method: 'GET', url: '/v1/ship/freeze' },
      { method: 'POST', url: '/v1/ship/passport' },
      { method: 'POST', url: '/v1/admin/ship-now' },
      { method: 'POST', url: '/v1/admin/ship-now/answer' },
      { method: 'GET', url: '/v1/admin/monitoring/ship-freeze' },
      { method: 'POST', url: '/v1/governance/approvals/:id/decide' },
      { method: 'POST', url: '/v1/passports/issue' },
      { method: 'POST', url: '/v1/passports/refresh' },
      { method: 'POST', url: '/v1/passports/delegate' },
      { method: 'POST', url: '/v1/proxy/:service/*' },
      { method: 'POST', url: '/v1/llm/openrouter/*' },
      { method: 'GET', url: '/v1/agents' },
      { method: 'GET', url: '/v1/work' },
      { method: 'POST', url: '/v1/drive/files' },
      { method: 'GET', url: '/v1/ship/laneX' },
      { method: 'POST', url: '/v1/ship/work/next' },
      { method: 'POST', url: '/v1/ship/work/source-token' },
    ]) {
      await expect(authenticateWith(laneServices(), token, route), `${route.method} ${route.url}`).rejects.toMatchObject({ code: 'FORBIDDEN' });
    }
  });

  it('is refused when an owner\'s credential presents it to act as the lane agent', async () => {
    const services = laneServices() as unknown as Record<string, unknown>;
    (services as { signer: { verifyAccessOrSession: unknown } }).signer.verifyAccessOrSession = async () => ({ sub: 'op_acme', aud: SESSION_JWT_AUDIENCE, payload: { email: OPERATOR.email } });
    const req = fakeRequest(peekableJwt({ aud: SESSION_JWT_AUDIENCE }), { method: 'GET', url: '/v1/drive/files' });
    (req.headers as Record<string, string>)['x-passport-token'] = 'pp.jwt';
    await expect(createAuthMiddleware(services as never, { actAsPassportAgent: true })(req, fakeReply)).rejects.toMatchObject({ code: 'FORBIDDEN' });
    expect((req as unknown as Record<string, unknown>)['agentId']).toBeUndefined();
  });

  it('the lane routes take no other Passport: the promoter\'s, a platform one, a command\'s, another agent\'s, another customer\'s agent of that id', async () => {
    const route = LANE_ROUTES[0]!;
    const refusals: Array<[string, never]> = [
      ['the promoter\'s ship Passport', laneServices(laneClaims({ platform_intent: 'ship', ship: { host_app: 'ship-promoter', host_machine_id: '3d8d9e1fa12345' } }))],
      ['a ship binding without the intent', laneServices(laneClaims({ ship: { host_app: 'ship-promoter', host_machine_id: '3d8d9e1fa12345' } }))],
      ['a monitor Passport', laneServices(laneClaims({ platform_intent: 'monitor' }))],
      ['a staff Passport', laneServices(laneClaims({ platform_intent: 'staff' }))],
      ['a workspace command\'s Passport', laneServices(laneClaims({ workspace_command: { workspace_id: 'ws_1' } }))],
      // The lane agent is pinned by id: another agent of the system operator is not it, whatever its name.
      ['another agent of the system operator named stack-lane', laneServices(laneClaims({ agent_id: 'agt_other' }), { ...LANE_AGENT, id: 'agt_other' })],
    ];
    for (const [who, services] of refusals) {
      await expect(authenticateWith(services, token, route), who).rejects.toMatchObject({ code: 'FORBIDDEN' });
    }
    // The configured id under another customer: not the system operator's, so it is no lane agent and the route refuses it.
    (env as { STACK_SYSTEM_OPERATOR_ID: string }).STACK_SYSTEM_OPERATOR_ID = 'op_system';
    try {
      await expect(authenticateWith(laneServices(), token, route)).rejects.toMatchObject({ code: 'FORBIDDEN' });
    } finally {
      (env as { STACK_SYSTEM_OPERATOR_ID: string }).STACK_SYSTEM_OPERATOR_ID = 'op_acme';
    }
    // With no lane agent configured, nothing is a lane Passport.
    setLaneAgent('');
    try {
      await expect(authenticateWith(laneServices(), token, route)).rejects.toMatchObject({ code: 'FORBIDDEN' });
    } finally {
      setLaneAgent('agt_lane');
    }
    // With no system operator configured, nothing is a lane Passport.
    (env as { STACK_SYSTEM_OPERATOR_ID: string }).STACK_SYSTEM_OPERATOR_ID = '';
    try {
      await expect(authenticateWith(laneServices(), token, route)).rejects.toMatchObject({ code: 'FORBIDDEN' });
    } finally {
      (env as { STACK_SYSTEM_OPERATOR_ID: string }).STACK_SYSTEM_OPERATOR_ID = 'op_acme';
    }
  });

  it('is refused for a lane agent that is not active or blocked, and for a Passport with no Mission or two', async () => {
    const route = LANE_ROUTES[1]!;
    for (const [who, services] of [
      ['a suspended agent', laneServices(laneClaims(), { ...LANE_AGENT, status: 'suspended' })],
      ['a revoked agent', laneServices(laneClaims(), { ...LANE_AGENT, status: 'revoked' })],
      ['a blocked agent', laneServices(laneClaims(), { ...LANE_AGENT, passport_blocked: true })],
      ['no Mission', laneServices(laneClaims({ mission_ids: [] }))],
      ['two Missions', laneServices(laneClaims({ mission_ids: ['ms_1', 'ms_2'] }))],
    ] as Array<[string, never]>) {
      await expect(authenticateWith(services, token, route), who).rejects.toMatchObject({ code: 'FORBIDDEN' });
    }
  });

  it('a lane Passport that is revoked is refused by its own error, and an agent lookup that fails is a 503, never a pass', async () => {
    const revoked = laneServices() as unknown as { passport: { verify: unknown } };
    revoked.passport.verify = async () => { throw new PassportRevokedError(); };
    await expect(authenticateWith(revoked as never, token, LANE_ROUTES[0]!)).rejects.toBeInstanceOf(PassportRevokedError);
    await expect(authenticateWith(laneServices(laneClaims(), new Error('db down')), token, LANE_ROUTES[0]!)).rejects.toMatchObject({ statusCode: 503 });
  });

  it('the lane routes refuse every other credential that authenticates: keys, a Console session, OAuth, an agent JWT (the lane agent\'s own too), a fleet session', async () => {
    const withKey = (operator: Partial<typeof OPERATOR>) => {
      const services = fakeServices({ aud: SESSION_JWT_AUDIENCE, operator }) as unknown as { operator: Record<string, unknown> };
      services.operator['authenticateByApiKey'] = async () => ({ ...OPERATOR, ...operator });
      return services as never;
    };
    const fleet = () => {
      const services = fakeServices({ aud: 'stack:fleet-session' }) as unknown as Record<string, Record<string, unknown>>;
      services['signer']!['verifyFleetSession'] = async () => ({ operator_id: 'op_acme', agent_id: 'agt_lane', principal_kind: 'agent' });
      services['fleet'] = { sessionState: async () => ({ claims: {} }) };
      return services as never;
    };
    const laneAgentJwt = () => {
      const services = fakeServices({ aud: 'stack:api' }) as unknown as Record<string, Record<string, unknown>>;
      services['agent'] = { getById: async () => ({ ...LANE_AGENT, pubkey: { kty: 'OKP', crv: 'Ed25519', x: 'public' }, enrolled_at: new Date() }) };
      services['signer']!['verifyAgentJwt'] = async () => ({ sub: 'agt_lane', jti: 'aj_0123456789abcdefghijkl', iat: 0, exp: Math.floor(Date.now() / 1_000) + 60 });
      services['redis'] = { set: async () => 'OK' };
      return services as never;
    };
    const callers: Array<[string, () => never, string]> = [
      ['the owner\'s API key', () => withKey({ is_platform_staff: false, is_admin: true }), `sk_live_${'f'.repeat(40)}`],
      ['a staff API key (the system operator\'s own)', () => withKey({ is_platform_staff: true, is_admin: true }), `sk_live_${'s'.repeat(40)}`],
      ['a Console session', () => fakeServices({ aud: SESSION_JWT_AUDIENCE }), peekableJwt({ aud: SESSION_JWT_AUDIENCE })],
      ['an OAuth token', () => fakeServices({ aud: 'stack:api', payload: { scope: 'admin' } }), peekableJwt({ aud: 'stack:api' })],
      ['the lane agent\'s own JWT', laneAgentJwt, peekableJwt({ iss: 'stack-sdk', sub: 'agt_lane', jti: 'aj_0123456789abcdefghijkl', exp: Math.floor(Date.now() / 1_000) + 60 })],
      ['a fleet session', fleet, peekableJwt({ aud: 'stack:fleet-session' })],
    ];
    for (const [who, services, bearer] of callers) {
      // The lane agent's own key reaches only its runner's routes (below), so not even its own context; and no other credential
      // of the lane agent (a fleet session) reaches anything.
      const context = authenticateWith(services(), bearer, { method: 'GET', url: '/v1/auth/context' });
      if (who === 'the lane agent\'s own JWT' || who === 'a fleet session') await expect(context, who).rejects.toMatchObject({ code: 'FORBIDDEN' });
      else await expect(context, who).resolves.toBeDefined();
      for (const route of LANE_ROUTES) {
        await expect(authenticateWith(services(), bearer, route), `${who} ${route.url}`).rejects.toMatchObject({ code: 'FORBIDDEN' });
      }
    }
  });

  describe('the lane agent\'s own key', () => {
    const jwt = () => peekableJwt({ iss: 'stack-sdk', sub: 'agt_lane', jti: `aj_${Math.random().toString(36).slice(2).padEnd(22, '0')}`, exp: Math.floor(Date.now() / 1_000) + 60 });
    const keyServices = () => {
      const services = fakeServices({ aud: 'stack:api' }) as unknown as Record<string, Record<string, unknown>>;
      services['agent'] = { getById: async () => ({ ...LANE_AGENT, pubkey: { kty: 'OKP', crv: 'Ed25519', x: 'public' }, enrolled_at: new Date() }) };
      services['signer']!['verifyAgentJwt'] = async () => ({ sub: 'agt_lane', jti: 'aj_0123456789abcdefghijkl', iat: 0, exp: Math.floor(Date.now() / 1_000) + 60 });
      services['redis'] = { set: async () => 'OK' };
      return services as never;
    };
    const withParams = async (route: { method: string; url: string }, params: Record<string, string>) => {
      const req = fakeRequest(jwt(), route) as unknown as Record<string, unknown>;
      req['params'] = params;
      await createAuthMiddleware(keyServices())(req as never, fakeReply);
      return req;
    };

    it('reaches passport issue and refresh and its runner\'s routes on itself', async () => {
      for (const route of [
        { method: 'POST', url: '/v1/passports/issue' },
        { method: 'POST', url: '/v1/passports/refresh' },
        { method: 'POST', url: '/v1/missions/start' },
        { method: 'POST', url: '/v1/work/units/:id/hand-in' },
      ]) {
        await expect(authenticateWith(keyServices(), jwt(), route), route.url).resolves.toMatchObject({ agentId: 'agt_lane', freshAgentProof: true });
      }
      await expect(withParams({ method: 'GET', url: '/v1/agents/:agentId/wakes' }, { agentId: 'agt_lane' })).resolves.toMatchObject({ agentId: 'agt_lane' });
    });

    it('reaches no other route: not a governance, staff, monitoring or account route, not delegation, not another agent\'s', async () => {
      for (const route of [
        { method: 'GET', url: '/v1/auth/context' },
        { method: 'POST', url: '/v1/passports/delegate' },
        { method: 'POST', url: '/v1/passports/revoke-all' },
        { method: 'GET', url: '/v1/messages' },
        { method: 'GET', url: '/v1/drive/files' },
        { method: 'POST', url: '/v1/agents' },
        { method: 'GET', url: '/v1/admin/operators' },
        { method: 'GET', url: '/v1/admin/monitoring/ship-freeze' },
        { method: 'POST', url: '/v1/admin/ship-freeze/thaw' },
        { method: 'POST', url: '/v1/ship/releases/:id/github-token' },
      ]) {
        await expect(authenticateWith(keyServices(), jwt(), route), `${route.method} ${route.url}`).rejects.toMatchObject({ code: 'FORBIDDEN' });
      }
      await expect(withParams({ method: 'GET', url: '/v1/agents/:agentId/wakes' }, { agentId: 'agt_other' })).rejects.toMatchObject({ code: 'FORBIDDEN' });
    });

    it('takes units only from the unit set pinned in config, and from none when none is', async () => {
      const route = { method: 'POST', url: '/v1/work/unit-sets/:id/next' };
      const saved = env.STACK_LANE_UNIT_SET_ID;
      try {
        (env as { STACK_LANE_UNIT_SET_ID: string }).STACK_LANE_UNIT_SET_ID = 'wst_lanepinned01';
        await expect(withParams(route, { id: 'wst_lanepinned01' })).resolves.toMatchObject({ agentId: 'agt_lane' });
        await expect(withParams(route, { id: 'wst_someoneelse1' })).rejects.toMatchObject({ code: 'FORBIDDEN' });
        (env as { STACK_LANE_UNIT_SET_ID: string }).STACK_LANE_UNIT_SET_ID = '';
        await expect(withParams(route, { id: 'wst_lanepinned01' })).rejects.toMatchObject({ code: 'FORBIDDEN' });
      } finally {
        (env as { STACK_LANE_UNIT_SET_ID: string }).STACK_LANE_UNIT_SET_ID = saved;
      }
    });

    it('works as itself, never as the owner; every other caller keeps its principal', () => {
      expect(laneWorkPrincipal('agt_lane')).toBe('agent:agt_lane');
      expect(laneWorkPrincipal('agt_other')).toBeNull();
      expect(laneWorkPrincipal(undefined)).toBeNull();
    });

    it('another agent\'s key of the system operator is not held so', async () => {
      const services = keyServices() as unknown as Record<string, Record<string, unknown>>;
      services['agent'] = { getById: async () => ({ ...LANE_AGENT, id: 'agt_other', pubkey: { kty: 'OKP', crv: 'Ed25519', x: 'public' }, enrolled_at: new Date() }) };
      services['signer']!['verifyAgentJwt'] = async () => ({ sub: 'agt_other', jti: 'aj_0123456789abcdefghijkl', iat: 0, exp: Math.floor(Date.now() / 1_000) + 60 });
      const token = peekableJwt({ iss: 'stack-sdk', sub: 'agt_other', jti: 'aj_0123456789abcdefghijkl', exp: Math.floor(Date.now() / 1_000) + 60 });
      await expect(authenticateWith(services as never, token, { method: 'GET', url: '/v1/auth/context' })).resolves.toMatchObject({ agentId: 'agt_other' });
    });

    it('a staff or monitor Passport of the lane agent (issuance refuses it one) is refused everywhere', async () => {
      for (const [intent, route] of [
        ['staff', { method: 'GET', url: '/v1/admin/operators' }],
        ['staff', { method: 'GET', url: '/v1/auth/context' }],
        ['monitor', { method: 'GET', url: '/v1/admin/monitoring/ship-freeze' }],
        ['staff', LANE_ROUTES[0]!],
      ] as const) {
        await expect(authenticateWith(laneServices(laneClaims({ platform_intent: intent })), token, route), `${intent} ${route.url}`).rejects.toMatchObject({ code: 'FORBIDDEN' });
      }
    });
  });

  it('a ship Passport and a lane Passport each reach only their own routes', async () => {
    const ship = laneServices(laneClaims({ agent_id: 'agt_promoter', platform_intent: 'ship', ship: { host_app: 'ship-promoter', host_machine_id: '3d8d9e1fa12345' } }));
    await expect(authenticateWith(ship, token, { method: 'GET', url: '/v1/ship/freeze' })).resolves.toMatchObject({ shipPassport: expect.any(Object) });
    for (const route of LANE_ROUTES) await expect(authenticateWith(ship, token, route)).rejects.toMatchObject({ code: 'FORBIDDEN' });
    await expect(authenticateWith(laneServices(), token, LANE_ROUTES[0]!)).resolves.toMatchObject({ lanePassport: expect.any(Object) });
    await expect(authenticateWith(laneServices(), token, { method: 'GET', url: '/v1/ship/freeze' })).rejects.toMatchObject({ code: 'FORBIDDEN' });
  });
});

describe('a reviewer Passport (a pinned reviewer agent\'s)', () => {
  const token = peekableJwt({ aud: 'stack:passport' });
  const ROUTE = { method: 'POST', url: '/v1/ship/reviews' };
  const claims = (stk: Record<string, unknown> = {}) => ({
    jti: 'pp_rev',
    stk: { operator_id: 'op_acme', agent_id: 'agt_rev', services: [], mission_ids: ['ms_rev'], ...stk },
  });
  const AGENT = { id: 'agt_rev', operator_id: 'op_acme', name: 'stack-reviewer', status: 'active', passport_blocked: false };
  const services = (passportClaims: Record<string, unknown> = claims(), agent: Record<string, unknown> = AGENT) => {
    const built = fakeServices({ aud: 'stack:passport', passportClaims }) as unknown as Record<string, unknown>;
    built['agent'] = {
      getById: async (id: string, operatorId?: string) => {
        if (id !== agent['id'] || (operatorId && operatorId !== agent['operator_id'])) throw new NotFoundError('Agent', id);
        return agent;
      },
    };
    return built as never;
  };
  const mutable = env as { STACK_SYSTEM_OPERATOR_ID: string; STACK_SHIP_REVIEWER_AGENT_IDS: string; STACK_LANE_AGENT_ID: string };
  let saved: [string, string, string];
  beforeAll(() => {
    saved = [mutable.STACK_SYSTEM_OPERATOR_ID, mutable.STACK_SHIP_REVIEWER_AGENT_IDS, mutable.STACK_LANE_AGENT_ID];
    mutable.STACK_SYSTEM_OPERATOR_ID = 'op_acme';
    mutable.STACK_SHIP_REVIEWER_AGENT_IDS = 'agt_rev, agt_rev2';
    mutable.STACK_LANE_AGENT_ID = 'agt_lane';
  });
  afterAll(() => { [mutable.STACK_SYSTEM_OPERATOR_ID, mutable.STACK_SHIP_REVIEWER_AGENT_IDS, mutable.STACK_LANE_AGENT_ID] = saved; });

  it('the pinned list fails closed: unset, a malformed entry, the lane agent or no system operator is no reviewer at all', () => {
    expect([...shipReviewerAgentIds('agt_a,agt_b,agt_c', 'agt_lane', 'op_s', 'agt_a', 'agt_b')]).toEqual([['agt_a', 'code_reviewer'], ['agt_b', 'security_reviewer'], ['agt_c', null]]);
    // No roles set: the list still takes reviews, and no approval of them counts.
    expect([...shipReviewerAgentIds('agt_a,agt_b', 'agt_lane', 'op_s', '', '')]).toEqual([['agt_a', null], ['agt_b', null]]);
    expect(shipReviewerAgentIds('', 'agt_lane', 'op_s').size).toBe(0);
    expect(shipReviewerAgentIds('agt_a,not an id', 'agt_lane', 'op_s').size).toBe(0);
    expect(shipReviewerAgentIds('agt_a,agt_lane', 'agt_lane', 'op_s').size).toBe(0);
    expect(shipReviewerAgentIds('agt_a', 'agt_lane', '').size).toBe(0);
  });

  it('is a bearer on the review route, as neither staff, admin, partner, the lane nor the promoter', async () => {
    const req = await authenticateWith(services(), token, ROUTE);
    expect(req['reviewerPassport']).toEqual({ jti: 'pp_rev', agent_id: 'agt_rev' });
    expect(req['lanePassport']).toBeUndefined();
    expect(req['shipPassport']).toBeUndefined();
    expect(req['isPlatformStaff']).toBe(false);
    expect(req['isAdmin']).toBe(false);
  });

  it('the review route takes no other Passport: an unpinned agent, another customer\'s, a platform, ship or command one, an inactive or blocked reviewer', async () => {
    const refusals: Array<[string, never]> = [
      ['an agent not on the list', services(claims({ agent_id: 'agt_other' }), { ...AGENT, id: 'agt_other' })],
      ['a staff Passport of a reviewer', services(claims({ platform_intent: 'staff' }))],
      ['a ship binding', services(claims({ ship: { host_app: 'ship-promoter', host_machine_id: '3d8d9e1fa12345' } }))],
      ['a workspace command\'s Passport', services(claims({ workspace_command: { workspace_id: 'ws_1' } }))],
      ['a paused reviewer', services(claims(), { ...AGENT, status: 'paused' })],
      ['a blocked reviewer', services(claims(), { ...AGENT, passport_blocked: true })],
    ];
    for (const [who, built] of refusals) {
      await expect(authenticateWith(built, token, ROUTE), who).rejects.toMatchObject({ code: 'FORBIDDEN' });
    }
    // A pinned id under another customer: not the system operator's, so no reviewer.
    mutable.STACK_SYSTEM_OPERATOR_ID = 'op_system';
    try {
      await expect(authenticateWith(services(), token, ROUTE), 'another customer\'s agent of a pinned id').rejects.toMatchObject({ code: 'FORBIDDEN' });
    } finally {
      mutable.STACK_SYSTEM_OPERATOR_ID = 'op_acme';
    }
    mutable.STACK_SHIP_REVIEWER_AGENT_IDS = '';
    try {
      await expect(authenticateWith(services(), token, ROUTE), 'no reviewers configured').rejects.toMatchObject({ code: 'FORBIDDEN' });
    } finally {
      mutable.STACK_SHIP_REVIEWER_AGENT_IDS = 'agt_rev, agt_rev2';
    }
  });

  it('refuses the agent team\'s own reviewers and Captain here: their review comes only through a run STACK opened', async () => {
    const team = env as Record<'STACK_TEAM_CAPTAIN_AGENT_ID' | 'STACK_TEAM_CODE_REVIEWER_AGENT_ID' | 'STACK_TEAM_SECURITY_REVIEWER_AGENT_ID', string>;
    for (const name of ['STACK_TEAM_CAPTAIN_AGENT_ID', 'STACK_TEAM_CODE_REVIEWER_AGENT_ID', 'STACK_TEAM_SECURITY_REVIEWER_AGENT_ID'] as const) {
      const before = team[name];
      team[name] = ' agt_rev ';
      try {
        await expect(authenticateWith(services(), token, ROUTE), name).rejects.toMatchObject({ code: 'FORBIDDEN' });
      } finally {
        team[name] = before;
      }
    }
    await expect(authenticateWith(services(), token, ROUTE)).resolves.toMatchObject({ reviewerPassport: { agent_id: 'agt_rev' } });
  });

  it('elsewhere a reviewer\'s Passport is a plain one, never a reviewer Passport', async () => {
    const req = await authenticateWith(services(), token, { method: 'GET', url: '/v1/agents' }).catch(() => null);
    if (req) expect(req['reviewerPassport']).toBeUndefined();
  });
});

describe('a run key of STACK\'s own agent team', () => {
  it('is no credential here, by the real token verifier: ordinary, governance and ship routes all answer it 401', async () => {
    const signer = new PassportSigner({ kid: 'stack-passport-v1' });
    await signer.init();
    const built = fakeServices({ aud: SESSION_JWT_AUDIENCE }) as unknown as Record<string, unknown>;
    built['signer'] = signer;
    // A real session passes in this harness, so the 401s below are the key's and not the harness's.
    const session = await signer.signDashboardOwnerSession({
      operatorId: 'op_acme', email: OPERATOR.email, tier: OPERATOR.tier, isAdmin: true, ownerSessionRevision: '0', sessionId: 's1', tokenId: 't1',
      authenticatedAt: Math.floor(Date.now() / 1_000),
    });
    await expect(authenticateWith(built as never, session, { method: 'GET', url: '/v1/agents' })).resolves.toMatchObject({ operatorId: 'op_acme' });
    const key = `srk_${'a'.repeat(43)}`;
    for (const route of [
      { method: 'GET', url: '/v1/agents' }, { method: 'POST', url: '/v1/missions' }, { method: 'POST', url: '/v1/proxy' },
      { method: 'POST', url: '/v1/passports/issue' }, { method: 'POST', url: '/v1/passports/refresh' }, { method: 'POST', url: '/v1/agents/:id/enroll' },
      { method: 'PUT', url: '/v1/control-policies/default' }, { method: 'POST', url: '/v1/agents/:id/unblock' }, { method: 'PUT', url: '/v1/trust' },
      { method: 'GET', url: '/v1/admin/team-runs' }, { method: 'POST', url: '/v1/admin/team-runs/keys' }, { method: 'POST', url: '/v1/admin/ship-freeze/thaw' },
      { method: 'POST', url: '/v1/ship/reviews' }, { method: 'POST', url: '/v1/ship/passport' }, { method: 'POST', url: '/v1/ship/lane/runs' },
      { method: 'POST', url: '/v1/ship/releases/:id/credentials' }, { method: 'GET', url: '/v1/ship/freeze' }, { method: 'POST', url: '/v1/agent-runs/check-in' },
    ]) await expect(authenticateWith(built as never, key, route), `${route.method} ${route.url}`).rejects.toMatchObject({ statusCode: 401 });
  });
});
