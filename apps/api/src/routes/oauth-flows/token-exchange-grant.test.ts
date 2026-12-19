import Fastify from 'fastify';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  PassportExpiredError,
  PassportInvalidError,
  StackError,
  TOKEN_TYPE_STACK_PASSPORT,
} from '@stack/shared';
import { createErrorHandler } from '../../middleware/error-handler.js';
import { handleTokenExchangeGrant } from './token-exchange-grant.js';

/**
 * The token exchange over HTTP: each answer a client can get, in the OAuth shape, and what it counts, meters and
 * records. The answers a client had before the refresh rotation (a token that is not a Passport, a bad signature, a
 * refused refresh) are pinned here to stay the same.
 */

const GRANT = 'urn:ietf:params:oauth:grant-type:token-exchange';
const OPERATOR = 'op_exchange';
const AGENT = 'agt_exchange';

/** A JWT-shaped token naming an operator; its signature is whatever the signer stub says. */
function passportShaped(operatorId = OPERATOR): string {
  const part = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url');
  return `${part({ alg: 'EdDSA' })}.${part({ jti: 'pas_old', stk: { operator_id: operatorId, agent_id: AGENT } })}.sig`;
}

function counterStore(counts: { next: () => number | Error }) {
  return {
    multi() {
      const pipeline = {
        incr: () => pipeline,
        expire: () => pipeline,
        exec: async () => {
          const value = counts.next();
          if (value instanceof Error) throw value;
          return [[null, value], [null, 1]] as Array<[Error | null, unknown]>;
        },
      };
      return pipeline;
    },
  };
}

describe('token exchange over HTTP', () => {
  const apps: ReturnType<typeof Fastify>[] = [];
  afterEach(async () => {
    await Promise.all(apps.splice(0).map((app) => app.close()));
  });

  function fixture(options: {
    verify?: () => Promise<unknown>;
    refresh?: () => Promise<unknown>;
    meter?: () => Promise<void>;
    audit?: () => Promise<void>;
    counts?: { next: () => number | Error };
  } = {}) {
    const verify = vi.fn(options.verify ?? (async () => ({ jti: 'pas_old', stk: { operator_id: OPERATOR, agent_id: AGENT } })));
    const refresh = vi.fn(
      options.refresh ?? (async () => ({ token: 'new.passport.token', jti: 'pas_new', expires_at: new Date(Date.now() + 900_000) })),
    );
    const passportUpkeep = vi.fn(options.meter ?? (async () => undefined));
    const write = vi.fn(options.audit ?? (async () => undefined));
    const counted = vi.fn(() => 1);
    const counts = options.counts ?? { next: counted };
    const services = {
      signer: { verify },
      passport: { refresh },
      actionMeter: { passportUpkeep },
      audit: { write },
      redis: counterStore(counts),
    };
    const app = Fastify();
    apps.push(app);
    app.setErrorHandler(createErrorHandler());
    app.post('/oauth/token', (req, reply) =>
      handleTokenExchangeGrant(services as never, req, reply, req.body as Record<string, string | undefined>),
    );
    const exchange = (subject_token: string) =>
      app.inject({
        method: 'POST',
        url: '/oauth/token',
        payload: { grant_type: GRANT, subject_token, subject_token_type: TOKEN_TYPE_STACK_PASSPORT },
      });
    return { exchange, verify, refresh, passportUpkeep, write, counted };
  }

  it('a token that is not a JWT naming an operator: 400 invalid_grant, as before, nothing counted', async () => {
    const { exchange, verify, counted } = fixture();
    for (const token of ['not.a.passport', 'x', `${Buffer.from('{}').toString('base64url')}.${Buffer.from('{"stk":{}}').toString('base64url')}.s`]) {
      const response = await exchange(token);
      expect(response.statusCode).toBe(400);
      expect(response.json()).toMatchObject({ error: 'invalid_grant' });
    }
    expect(verify).not.toHaveBeenCalled();
    expect(counted).not.toHaveBeenCalled();
  });

  it('a Passport-shaped token whose signature fails: 401 invalid_grant, as before, not metered', async () => {
    const { exchange, passportUpkeep, refresh } = fixture({
      verify: async () => {
        throw new PassportInvalidError();
      },
    });
    const response = await exchange(passportShaped());
    expect(response.statusCode).toBe(401);
    expect(response.json()).toEqual({ error: 'invalid_grant', error_description: 'Passport is not valid' });
    expect(passportUpkeep).not.toHaveBeenCalled();
    expect(refresh).not.toHaveBeenCalled();
  });

  it('a live Passport: renewed, metered once as its agent, and recorded under the action it always had', async () => {
    const { exchange, refresh, passportUpkeep, write } = fixture();
    const response = await exchange(passportShaped());
    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      access_token: 'new.passport.token',
      issued_token_type: TOKEN_TYPE_STACK_PASSPORT,
      token_type: 'N_A',
    });
    expect(refresh).toHaveBeenCalledWith(OPERATOR, passportShaped(), undefined, { kind: 'token_exchange' });
    expect(passportUpkeep).toHaveBeenCalledTimes(1);
    const [request, agentId] = passportUpkeep.mock.calls[0] as unknown as [{ operatorId: string; agentId: string }, string];
    expect(agentId).toBe(AGENT);
    expect(request.operatorId).toBe(OPERATOR);
    expect(request.agentId).toBe(AGENT);
    expect(write).toHaveBeenCalledTimes(1);
    expect((write.mock.calls[0] as unknown as [{ action: string }])[0].action).toBe('oauth.token_exchange');
  });

  it('a refresh the service refuses: the OAuth answer it always had', async () => {
    const { exchange } = fixture({
      refresh: async () => {
        throw new PassportExpiredError();
      },
    });
    const response = await exchange(passportShaped());
    expect(response.statusCode).toBe(401);
    expect(response.json()).toEqual({ error: 'invalid_grant', error_description: 'Passport has expired' });
  });

  it('a refresh that fails on STACK\'s side is answered as the route always answered it: 400 invalid_request', async () => {
    const { exchange } = fixture({
      refresh: async () => {
        throw new StackError('down', 'SERVICE_UNAVAILABLE', 503);
      },
    });
    const response = await exchange(passportShaped());
    expect(response.statusCode).toBe(400);
    expect(response.json()).toEqual({ error: 'invalid_request', error_description: 'down' });
  });

  it('a meter that fails in an unforeseen way: 503 in the OAuth shape, nothing renewed', async () => {
    const { exchange, refresh } = fixture({
      meter: async () => {
        throw new TypeError('unexpected');
      },
    });
    const response = await exchange(passportShaped());
    expect(response.statusCode).toBe(503);
    expect(response.headers['retry-after']).toBe('5');
    expect(response.json()).toMatchObject({ error: 'temporarily_unavailable' });
    expect(refresh).not.toHaveBeenCalled();
  });

  it('an audit write that fails does not fail a renewal that committed', async () => {
    const { exchange } = fixture({
      audit: async () => {
        throw new Error('audit down');
      },
    });
    const response = await exchange(passportShaped());
    expect(response.statusCode).toBe(200);
  });

  it('past the limit: 429 in the OAuth shape with Retry-After, nothing verified or renewed', async () => {
    const { exchange, verify, refresh } = fixture({ counts: { next: () => 61 } });
    const response = await exchange(passportShaped());
    expect(response.statusCode).toBe(429);
    expect(response.headers['retry-after']).toBe('60');
    expect(response.json()).toMatchObject({ error: 'invalid_request' });
    expect(verify).not.toHaveBeenCalled();
    expect(refresh).not.toHaveBeenCalled();
  });

  it('the per-agent limit is taken only after the signature verified', async () => {
    let call = 0;
    const { exchange, verify, refresh } = fixture({ counts: { next: () => (++call === 1 ? 1 : 21) } });
    const response = await exchange(passportShaped());
    expect(response.statusCode).toBe(429);
    expect(verify).toHaveBeenCalledTimes(1);
    expect(refresh).not.toHaveBeenCalled();
  });

  it('a counter that cannot be read: 503 temporarily_unavailable, fail closed', async () => {
    const { exchange, refresh } = fixture({ counts: { next: () => new Error('redis down') } });
    const response = await exchange(passportShaped());
    expect(response.statusCode).toBe(503);
    expect(response.json()).toMatchObject({ error: 'temporarily_unavailable' });
    expect(refresh).not.toHaveBeenCalled();
  });

  it('a meter refusal keeps its status, in the OAuth shape, and nothing is renewed', async () => {
    const { exchange, refresh } = fixture({
      meter: async () => {
        throw new StackError('A platform subscription is required', 'PLATFORM_SUBSCRIPTION_REQUIRED', 402);
      },
    });
    const response = await exchange(passportShaped());
    expect(response.statusCode).toBe(402);
    expect(response.json()).toEqual({ error: 'invalid_request', error_description: 'A platform subscription is required' });
    expect(refresh).not.toHaveBeenCalled();
  });
});
