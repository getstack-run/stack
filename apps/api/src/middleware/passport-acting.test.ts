import { describe, expect, it } from 'vitest';
import { PassportRevokedError, ServiceUnavailableError } from '@stack/shared';
import type { FastifyRequest } from 'fastify';
import { adoptPassportAgent } from './passport-acting.js';

/**
 * An owner's own credential that presents an agent's Passport acts as that agent, exactly as if the agent had called
 * with the Passport. The Passport must be live and the same customer's; anything else refuses the call.
 */

const claimsOf = (over: Record<string, unknown> = {}, operatorId = 'op_acme') => ({
  jti: 'pp_agent',
  stk: { operator_id: operatorId, agent_id: 'agt_michael', mission_ids: ['ms_1'], services: [], ...over },
});

function requestOf(headers: Record<string, string>, extra: Record<string, unknown> = {}) {
  return {
    operatorId: 'op_acme',
    isAdmin: true,
    isPlatformStaff: true,
    isPartner: true,
    headers,
    log: { error: () => {}, info: () => {} },
    ...extra,
  } as unknown as FastifyRequest & Record<string, unknown>;
}

const servicesOf = (verify: () => Promise<unknown>) => ({ passport: { verify } }) as never;

describe('adoptPassportAgent', () => {
  it('makes the request the Passport\'s agent, with none of the operator\'s authority', async () => {
    const request = requestOf({ 'x-passport-token': 'pp.jwt' });
    await adoptPassportAgent(servicesOf(async () => claimsOf()), request);
    expect(request.agentId).toBe('agt_michael');
    expect(request.operatorId).toBe('op_acme');
    expect(request.isAdmin).toBe(false);
    expect(request.isPlatformStaff).toBe(false);
    expect(request.isPartner).toBe(false);
  });

  it('is no longer a Console session, so a browser-only check cannot take the agent for a signed-in person', async () => {
    const request = requestOf({ 'x-passport-token': 'pp.jwt' }, { isDashboardSession: true, memberId: 'mem_standard' });
    await adoptPassportAgent(servicesOf(async () => claimsOf()), request);
    expect(request.agentId).toBe('agt_michael');
    expect(request.isDashboardSession).toBe(false);
  });

  it('leaves the owner as the owner when no Passport is presented', async () => {
    const request = requestOf({});
    await adoptPassportAgent(servicesOf(async () => { throw new Error('must not verify'); }), request);
    expect(request.agentId).toBeUndefined();
    expect(request.isAdmin).toBe(true);
  });

  it('leaves a request that already is an agent\'s as it is (its own Passport is checked at admission)', async () => {
    const request = requestOf({ 'x-passport-token': 'pp.jwt' }, { agentId: 'agt_other' });
    await adoptPassportAgent(servicesOf(async () => { throw new Error('must not verify'); }), request);
    expect(request.agentId).toBe('agt_other');
  });

  it('refuses another customer\'s Passport', async () => {
    const request = requestOf({ 'x-passport-token': 'pp.jwt' });
    await expect(adoptPassportAgent(servicesOf(async () => claimsOf({}, 'op_stranger')), request)).rejects.toThrow(/cannot authorize/);
    expect(request.agentId).toBeUndefined();
  });

  it('refuses an empty Passport header instead of ignoring it', async () => {
    const request = requestOf({ 'x-passport-token': '' });
    await expect(adoptPassportAgent(servicesOf(async () => claimsOf()), request)).rejects.toThrow(/cannot authorize/);
  });

  it('refuses a revoked or expired Passport and never falls back to the owner', async () => {
    const request = requestOf({ 'x-passport-token': 'pp.jwt' });
    await expect(adoptPassportAgent(servicesOf(async () => { throw new PassportRevokedError(); }), request))
      .rejects.toBeInstanceOf(PassportRevokedError);
    expect(request.agentId).toBeUndefined();
    expect(request.isAdmin).toBe(true);
  });

  it('refuses a Passport made for a workspace command or for platform staff', async () => {
    const command = requestOf({ 'x-passport-token': 'pp.jwt' });
    await expect(adoptPassportAgent(servicesOf(async () => claimsOf({ workspace_command: { workspace_id: 'ws_1' } })), command)).rejects.toThrow(/cannot authorize/);
    const staff = requestOf({ 'x-passport-token': 'pp.jwt' });
    await expect(adoptPassportAgent(servicesOf(async () => claimsOf({ platform_intent: 'staff' })), staff)).rejects.toThrow(/cannot authorize/);
  });

  it('answers 503, not a refusal of the Passport, when verification cannot reach its backend', async () => {
    const request = requestOf({ 'x-passport-token': 'pp.jwt' });
    await expect(adoptPassportAgent(servicesOf(async () => { throw new Error('connect ECONNREFUSED'); }), request))
      .rejects.toBeInstanceOf(ServiceUnavailableError);
    expect(request.agentId).toBeUndefined();
  });
});
