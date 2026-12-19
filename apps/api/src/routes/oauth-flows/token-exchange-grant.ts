import {
  TOKEN_TYPE_JWT,
  TOKEN_TYPE_STACK_PASSPORT,
  StackError,
} from '@stack/shared';
import type { FastifyReply } from 'fastify';
import type { Services } from '../../config/services.js';
import { meterPassportUpkeep } from '../../middleware/meter.js';
import { takeTokenExchangeSlot } from '../../lib/token-exchange-rate-limit.js';
import { audit } from './records.js';
import { sendOAuthError } from './responses.js';

/**
 * RFC 8693 Token Exchange — Part of the Signed Primitive epic.
 *
 * Maps the OAuth standard token-exchange envelope onto STACK's existing
 * passport-refresh primitive. The subject_token is a STACK passport JWT;
 * the response carries a refreshed passport. Bearer-authenticated (the
 * subject_token signature IS the proof of identity) — no client_id /
 * client_secret required.
 *
 * What v1 supports:
 *   - subject_token_type: TOKEN_TYPE_JWT or TOKEN_TYPE_STACK_PASSPORT
 *   - requested_token_type: omitted, TOKEN_TYPE_JWT, or
 *     TOKEN_TYPE_STACK_PASSPORT (all yield the same passport response)
 *
 * What v1 deliberately rejects (deferred to v2):
 *   - audience/resource narrowing (returns invalid_target)
 *   - scope narrowing (returns invalid_scope)
 *   - actor_token / delegation semantics (returns invalid_request)
 *
 * Future v2 work will accept those parameters and route narrowing
 * exchanges to passport-service.delegate() with the actor identifying
 * the child agent. v1 keeps semantics tight: refresh-only.
 *
 * The token is the only proof here, so the exchange renews only a live Passport (an expired one needs the agent's
 * key or the owner, on `POST /v1/passports/refresh`), is held to its own rate limits (the endpoint is outside the
 * global one: per source address, then per agent once the signature verified), is metered as the REST refresh is,
 * and records the refresh as the REST refresh does.
 */
export async function handleTokenExchangeGrant(
  services: Services,
  req: import('fastify').FastifyRequest,
  reply: import('fastify').FastifyReply,
  body: Record<string, string | undefined>,
) {
  const subject_token = body['subject_token'];
  const subject_token_type = body['subject_token_type'];
  const requested_token_type = body['requested_token_type'];
  const actor_token = body['actor_token'];
  const audienceParam = body['audience'];
  const resourceParam = body['resource'];
  const scopeParam = body['scope'];

  if (!subject_token) {
    return sendOAuthError(reply, 400, 'invalid_request', 'subject_token is required');
  }
  if (!subject_token_type) {
    return sendOAuthError(reply, 400, 'invalid_request', 'subject_token_type is required');
  }
  if (subject_token_type !== TOKEN_TYPE_JWT && subject_token_type !== TOKEN_TYPE_STACK_PASSPORT) {
    return sendOAuthError(
      reply,
      400,
      'invalid_request',
      `unsupported subject_token_type "${subject_token_type}"; accept "${TOKEN_TYPE_JWT}" or "${TOKEN_TYPE_STACK_PASSPORT}"`,
    );
  }
  if (requested_token_type && requested_token_type !== TOKEN_TYPE_JWT && requested_token_type !== TOKEN_TYPE_STACK_PASSPORT) {
    return sendOAuthError(
      reply,
      400,
      'invalid_request',
      `unsupported requested_token_type "${requested_token_type}"`,
    );
  }
  if (actor_token) {
    return sendOAuthError(
      reply,
      400,
      'invalid_request',
      'actor_token / delegation semantics not yet supported (v1 is refresh-only)',
    );
  }
  if (audienceParam || resourceParam) {
    return sendOAuthError(
      reply,
      400,
      'invalid_target',
      'audience/resource narrowing not yet supported (v1 is refresh-only; scope is preserved from the subject_token)',
    );
  }
  if (scopeParam) {
    return sendOAuthError(
      reply,
      400,
      'invalid_scope',
      'scope narrowing not yet supported (v1 is refresh-only; scope is preserved from the subject_token)',
    );
  }

  // A token that is not a JWT naming an operator gets the answers it always got, before anything is counted.
  const peeked = peekOperator(subject_token);
  if ('refusal' in peeked) return sendOAuthError(reply, 400, 'invalid_grant', peeked.refusal);

  if (await refused(reply, () => takeTokenExchangeSlot({ redis: services.redis, scope: 'address', subject: req.ip }))) {
    return reply;
  }

  // The signature next: nothing read from the token is used, for a limit, a meter or a route, until it verifies. A
  // signature that fails is the 401 the refresh always answered. Expiry is checked by the refresh, which says why.
  let subject: Awaited<ReturnType<Services['signer']['verify']>>;
  try {
    subject = await services.signer.verify(subject_token, { ignoreExpiration: true });
  } catch (err) {
    if (err instanceof StackError && err.statusCode < 500) {
      return sendOAuthError(reply, err.statusCode === 401 ? 401 : 400, 'invalid_grant', err.message);
    }
    throw err;
  }
  const operatorId = subject.stk.operator_id;
  const agentId = subject.stk.agent_id;
  const agentSubject = `${operatorId}\0${agentId}`;
  if (await refused(reply, () => takeTokenExchangeSlot({ redis: services.redis, scope: 'agent', subject: agentSubject }))) {
    return reply;
  }

  // The meter reads whose action this is from the request, as on the REST refresh.
  req.operatorId = operatorId;
  req.agentId = agentId;
  if (await refused(reply, () => meterPassportUpkeep(services, req, agentId))) return reply;

  let refreshed;
  try {
    refreshed = await services.passport.refresh(operatorId, subject_token, undefined, { kind: 'token_exchange' });
  } catch (err) {
    if (err instanceof StackError) {
      // Map StackError codes to RFC 6749 §5.2 OAuth error codes.
      const oauthError =
        err.code === 'PASSPORT_EXPIRED' || err.code === 'PASSPORT_REVOKED' || err.code === 'PASSPORT_INVALID'
          ? 'invalid_grant'
          : err.code === 'FORBIDDEN'
            ? 'invalid_grant'
            : 'invalid_request';
      // Every refusal of the refresh is answered as it was before rotation, a key service failure included.
      return sendOAuthError(reply, err.statusCode === 401 ? 401 : 400, oauthError, err.message);
    }
    throw err;
  }

  // The record this endpoint always wrote, under the same action, so a count or a filter of it still reads the same.
  // Best effort, as before: the refresh has committed, and a retry inside the minute gets the same Passport.
  await audit(services, operatorId, 'oauth.token_exchange', {
    subject_token_type,
    requested_token_type: requested_token_type ?? TOKEN_TYPE_STACK_PASSPORT,
    new_jti: refreshed.jti,
  });

  const expiresInSec = Math.max(
    0,
    Math.floor((new Date(refreshed.expires_at).getTime() - Date.now()) / 1000),
  );

  // RFC 8693 §2.2.1 response shape. token_type 'N_A' is per RFC when
  // the issued token is not an OAuth access_token in the traditional
  // sense; STACK passports are bearer-presented JWTs with their own
  // audience binding, so 'N_A' is the honest answer over 'Bearer'.
  return reply.send({
    access_token: refreshed.token,
    issued_token_type: TOKEN_TYPE_STACK_PASSPORT,
    token_type: 'N_A',
    expires_in: expiresInSec,
  });
}

/**
 * The operator a token names, read without verifying, only to give a token that is not a STACK Passport the answers it
 * always had. Nothing read here is trusted: the signature is verified before the token is counted, metered or renewed.
 */
function peekOperator(token: string): { operatorId: string } | { refusal: string } {
  let decoded: Record<string, unknown> | null;
  try {
    decoded = decodeJwtUnverified(token);
  } catch {
    return { refusal: 'subject_token is not a parseable JWT' };
  }
  const stk = decoded?.['stk'];
  if (!stk || typeof stk !== 'object') return { refusal: 'subject_token is not a STACK passport' };
  const operatorId = (stk as Record<string, unknown>)['operator_id'];
  if (typeof operatorId !== 'string') return { refusal: 'subject_token missing stk.operator_id' };
  return { operatorId };
}

/** Decode a JWT body without verifying. */
function decodeJwtUnverified(token: string): Record<string, unknown> | null {
  const parts = token.split('.');
  if (parts.length < 2) return null;
  try {
    const json = Buffer.from(parts[1]!, 'base64url').toString('utf8');
    return JSON.parse(json) as Record<string, unknown>;
  } catch {
    return null;
  }
}

/**
 * Runs a step that may refuse (the rate limit, the meter) and, when it does, answers the refusal in the OAuth shape
 * this endpoint uses, with its own status: 429 and 503 with Retry-After, 402 and 403 as the meter gives them. True when
 * it refused. (A boolean, never the reply: Fastify's reply is thenable, and an async function returning it waits on it.)
 */
async function refused(reply: FastifyReply, step: () => Promise<void>): Promise<boolean> {
  try {
    await step();
    return false;
  } catch (err) {
    if (!(err instanceof StackError)) {
      // A limit or meter that failed in an unforeseen way is still answered in OAuth's shape, and nothing ran.
      reply.header('retry-after', '5');
      sendOAuthError(reply, 503, 'temporarily_unavailable', 'Token exchange is temporarily unavailable, please retry');
      return true;
    }
    if (err.statusCode === 429) reply.header('retry-after', '60');
    if (err.statusCode === 503) reply.header('retry-after', '5');
    sendOAuthError(reply, err.statusCode, err.statusCode >= 500 ? 'temporarily_unavailable' : 'invalid_request', err.message);
    return true;
  }
}
