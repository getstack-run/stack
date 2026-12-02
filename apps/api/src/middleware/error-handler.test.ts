import { provideSentry } from '../lib/sentry.js';
import { describe, it, expect, vi } from 'vitest';
import {
  CmekRevokedError,
  ServiceUnavailableError,
  SpendRefusedError,
  SpendSettlementPendingError,
  StackError,
  installSafeConsoleTelemetry,
  registerSafeRouteTemplate,
  sanitizeSentryEvent,
} from '@stack/shared';
import type { FastifyReply, FastifyRequest } from 'fastify';
import { createErrorHandler } from './error-handler.js';
import Fastify from 'fastify';
import { z } from 'zod';
import rateLimit from '@fastify/rate-limit';

const sentryCapture = vi.hoisted(() => ({
  tags: [] as Array<Record<string, string>>,
  errors: [] as unknown[],
}));
vi.mock('@sentry/node', () => ({
  withScope(callback: (scope: { setTag(key: string, value: string): void }) => void) {
    const tags: Record<string, string> = {};
    sentryCapture.tags.push(tags);
    callback({ setTag(key, value) { tags[key] = value; } });
  },
  captureException(error: unknown) { sentryCapture.errors.push(error); },
}));

function makeReply() {
  const sent: { status: number; body: unknown }[] = [];
  const state: { _s: number } = { _s: 0 };
  const reply = {
    status(s: number) {
      state._s = s;
      return this;
    },
    send(body: unknown) {
      sent.push({ status: state._s, body });
      return this;
    },
  } as unknown as FastifyReply & { _sent: typeof sent };
  (reply as unknown as { _sent: typeof sent })._sent = sent;
  return reply;
}

const fakeRequest = { url: '/test', method: 'GET' } as FastifyRequest;

describe('createErrorHandler — errors that mark themselves as STACK-side', () => {
  it('flags the request for the meter when the error says STACK could not serve it, whatever its code, and not otherwise', () => {
    const handler = createErrorHandler();
    const flagged = { url: '/test', method: 'GET' } as FastifyRequest & { stackSideUnavailable?: boolean };
    handler(new StackError('Not now.', 'SOME_NEW_UNAVAILABLE', 503, undefined, { stackSide: true }), flagged, makeReply());
    expect(flagged.stackSideUnavailable).toBe(true);

    const plain = { url: '/test', method: 'GET' } as FastifyRequest & { stackSideUnavailable?: boolean };
    handler(new StackError('Not now.', 'SOME_NEW_UNAVAILABLE', 503), plain, makeReply());
    expect(plain.stackSideUnavailable).toBeUndefined();
    // The code alone means nothing: the engine reads the marker, and keeps no list of codes.
    const named = { url: '/test', method: 'GET' } as FastifyRequest & { stackSideUnavailable?: boolean };
    handler(new StackError('Not now.', 'CAPACITY_UNAVAILABLE', 503), named, makeReply());
    expect(named.stackSideUnavailable).toBeUndefined();
  });
});

describe('createErrorHandler — a response stream cut short by a client that left', () => {
  const prematureClose = () => Object.assign(new Error('Premature close'), { code: 'ERR_STREAM_PREMATURE_CLOSE' });
  const connection = (gone: boolean) => ({
    reply: Object.assign(makeReply(), { raw: { destroyed: gone } }),
    request: { url: '/test', method: 'GET', raw: { destroyed: gone, socket: { destroyed: gone } } } as unknown as FastifyRequest,
  });

  it('reports nothing for it when the connection is gone, and still reports the same error on a connection that is open', async () => {
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    try {
      const handler = createErrorHandler();
      const gone = connection(true);
      await handler(prematureClose(), gone.request, gone.reply);
      expect(errorSpy).not.toHaveBeenCalled();
      const open = connection(false);
      await handler(prematureClose(), open.request, open.reply);
      expect(errorSpy).toHaveBeenCalledTimes(1);
      // Another error on a connection that is gone is still an error.
      const other = connection(true);
      await handler(new Error('the store failed'), other.request, other.reply);
      expect(errorSpy).toHaveBeenCalledTimes(2);
    } finally {
      errorSpy.mockRestore();
    }
  });
});

describe('createErrorHandler — spend refusals', () => {
  it('answers any refusal to spend by its engine base, from what the class fixed when it was raised', () => {
    const handler = createErrorHandler();
    const refusal = new SpendRefusedError('The wallet is frozen.', 'WALLET_FROZEN', { reason: 'dispute' });
    refusal.message = 'database password private-canary';
    Object.assign(refusal, { code: 'LEAKED', details: { credential: 'private-canary' } });
    const reply = makeReply();
    handler(refusal, fakeRequest, reply);
    expect(reply._sent).toEqual([{ status: 402, body: { error: {
      code: 'WALLET_FROZEN', message: 'The wallet is frozen.', details: { reason: 'dispute' },
    } } }]);
  });

  it('answers a spend whose settlement is pending as a retriable 503', () => {
    const handler = createErrorHandler();
    const reply = makeReply();
    handler(new SpendSettlementPendingError('Settlement is still pending.', 'SETTLEMENT_PENDING'), fakeRequest, reply);
    expect(reply._sent).toEqual([{ status: 503, body: { error: { code: 'SETTLEMENT_PENDING', message: 'Settlement is still pending.' } } }]);
  });

  it('does not trust a matching error name', () => {
    const handler = createErrorHandler();
    const spoof = Object.assign(new Error('private-canary'), { name: 'InsufficientBalanceError', statusCode: 402 });
    const second = makeReply();
    const silent = vi.spyOn(console, 'error').mockImplementation(() => {});
    try { handler(spoof, fakeRequest, second); } finally { silent.mockRestore(); }
    expect(second._sent).toEqual([{ status: 500, body: { error: { code: 'INTERNAL_ERROR', message: 'An unexpected error occurred' } } }]);
  });
});

describe('createErrorHandler — CmekRevokedError wiring', () => {
  it('calls cmek.recordRevoked with the operator_id from the error details', () => {
    const recordRevoked = vi.fn().mockResolvedValue(undefined);
    const handler = createErrorHandler({ cmek: { recordRevoked } });

    handler(new CmekRevokedError('op_test_abc', 'arn:aws:kms:us-east-1:111:key/xxx'), fakeRequest, makeReply());

    expect(recordRevoked).toHaveBeenCalledTimes(1);
    expect(recordRevoked).toHaveBeenCalledWith('op_test_abc', 'arn:aws:kms:us-east-1:111:key/xxx');
  });

  it('calls recordRevoked without keyArn when the error has no key_arn detail', () => {
    const recordRevoked = vi.fn().mockResolvedValue(undefined);
    const handler = createErrorHandler({ cmek: { recordRevoked } });

    handler(new CmekRevokedError('op_no_key'), fakeRequest, makeReply());

    expect(recordRevoked).toHaveBeenCalledWith('op_no_key', undefined);
  });

  it('still surfaces the 503 to the client even when recordRevoked is wired', () => {
    const recordRevoked = vi.fn().mockResolvedValue(undefined);
    const handler = createErrorHandler({ cmek: { recordRevoked } });
    const reply = makeReply();

    handler(new CmekRevokedError('op_test'), fakeRequest, reply);

    const sent = (reply as unknown as { _sent: { status: number; body: { error: { code: string } } }[] })._sent;
    expect(sent).toHaveLength(1);
    expect(sent[0]!.status).toBe(503);
    expect(sent[0]!.body.error.code).toBe('CMEK_REVOKED');
  });

  it('does not throw or block the response when recordRevoked rejects', () => {
    const recordRevoked = vi.fn().mockRejectedValue(new Error('DB unreachable'));
    const handler = createErrorHandler({ cmek: { recordRevoked } });
    const reply = makeReply();

    // Must not throw synchronously.
    expect(() => handler(new CmekRevokedError('op_test'), fakeRequest, reply)).not.toThrow();

    // 503 still surfaced.
    const sent = (reply as unknown as { _sent: { status: number; body: unknown }[] })._sent;
    expect(sent).toHaveLength(1);
    expect(sent[0]!.status).toBe(503);
  });

  it('does not call recordRevoked for non-CmekRevokedError errors', () => {
    const recordRevoked = vi.fn().mockResolvedValue(undefined);
    const handler = createErrorHandler({ cmek: { recordRevoked } });

    handler(new StackError('Other thing', 'OTHER_CODE', 400), fakeRequest, makeReply());

    expect(recordRevoked).not.toHaveBeenCalled();
  });

  it('handles CmekRevokedError gracefully when cmek dep is absent', () => {
    const handler = createErrorHandler();
    const reply = makeReply();

    expect(() => handler(new CmekRevokedError('op_test'), fakeRequest, reply)).not.toThrow();

    const sent = (reply as unknown as { _sent: { status: number; body: { error: { code: string } } }[] })._sent;
    expect(sent[0]!.status).toBe(503);
    expect(sent[0]!.body.error.code).toBe('CMEK_REVOKED');
  });
});

describe('createErrorHandler — framework rate limits', () => {
  it('preserves a 429 response instead of masking it as an internal error', async () => {
    const app = Fastify({ logger: false });
    await app.register(rateLimit, { max: 1, timeWindow: '1 minute' });
    app.setErrorHandler(createErrorHandler());
    app.get('/limited', async () => ({ ok: true }));

    expect((await app.inject({ method: 'GET', url: '/limited' })).statusCode).toBe(200);
    const limited = await app.inject({ method: 'GET', url: '/limited' });

    expect(limited.statusCode).toBe(429);
    expect(limited.json()).toEqual({
      error: {
        code: 'RATE_LIMITED',
        message: 'Too many requests',
      },
    });
    await app.close();
  });
});

describe('createErrorHandler — safe diagnostics', () => {
  const CANARY = 'synthetic-canary-not-a-real-secret';

  function drizzleWrappedPostgresError(): Error {
    const cause = Object.assign(new Error(`duplicate key ${CANARY}`), {
      name: 'PostgresError',
      severity: 'ERROR',
      code: '23505',
      detail: `Key (email)=(${CANARY}@example.test) already exists.`,
      hint: CANARY,
      table_name: 'operators',
      column_name: 'email',
      constraint_name: 'operators_email_unique',
    });
    return Object.assign(new Error(`Failed query: insert ${CANARY}
params: ${CANARY}`), {
      query: `insert into operators (email) values ('${CANARY}')`,
      params: [CANARY],
      cause,
    });
  }

  it('logs and reports SQLSTATE, table and route template, and never the canary', async () => {
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    delete (console as unknown as Record<symbol, unknown>)[Symbol.for('stack.safe-console-installed')];
    installSafeConsoleTelemetry();
    const previousDsn = process.env['SENTRY_DSN'];
    process.env['SENTRY_DSN'] = 'https://public@example.invalid/1';
    sentryCapture.tags.length = 0;
    sentryCapture.errors.length = 0;
    // The process has loaded Sentry (as the server entry does at boot): a report is made inline.
    provideSentry(await import('@sentry/node'));
    const app = Fastify({ logger: false });
    app.addHook('onRoute', (routeOptions) => registerSafeRouteTemplate(routeOptions.url));
    app.setErrorHandler(createErrorHandler());
    app.get('/v1/operators/:id', async () => { throw drizzleWrappedPostgresError(); });
    try {
      const response = await app.inject({ method: 'GET', url: `/v1/operators/${CANARY}?token=${CANARY}` });
      expect(response.statusCode).toBe(500);
      expect(response.body).not.toContain(CANARY);

      const consoleOutput = JSON.stringify(errorSpy.mock.calls);
      expect(consoleOutput).not.toContain(CANARY);
      expect(errorSpy.mock.calls).toEqual([['Application error', 'Unhandled error', {
        name: 'Error',
        code: '23505',
        pg_code: '23505',
        table: 'operators',
        constraint: 'operators_email_unique',
        route: '/v1/operators/:id',
      }]]);

      expect(sentryCapture.tags).toEqual([{
        method: 'GET',
        source: 'api.error-handler',
        route: '/v1/operators/:id',
        pg_code: '23505',
      }]);
      // What Sentry would send: the scope tags plus the raw exception
      // values, sanitised by the same beforeSend the server installs.
      const captured = sentryCapture.errors[0] as Error;
      const event = sanitizeSentryEvent({
        message: captured.message,
        request: { method: 'GET', url: `https://api.test/v1/operators/${CANARY}?token=${CANARY}` },
        exception: { values: [
          { type: 'PostgresError', value: (captured.cause as Error).message },
          { type: 'Error', value: captured.message },
        ] },
        extra: { query: (captured as unknown as { query: string }).query },
        tags: sentryCapture.tags[0],
      }, { originalException: captured });
      expect(JSON.stringify(event)).not.toContain(CANARY);
      expect(event).toMatchObject({ tags: { route: '/v1/operators/:id', pg_code: '23505' } });
    } finally {
      await app.close();
      errorSpy.mockRestore();
      provideSentry(null);
      if (previousDsn === undefined) delete process.env['SENTRY_DSN'];
      else process.env['SENTRY_DSN'] = previousDsn;
    }
  });
});

describe('createErrorHandler — Zod validation errors', () => {
  async function respondTo(thrown: () => unknown) {
    const app = Fastify({ logger: false });
    app.setErrorHandler(createErrorHandler());
    app.get('/thrown', async () => thrown());
    try {
      return await app.inject({ method: 'GET', url: '/thrown' });
    } finally {
      await app.close();
    }
  }

  it('maps a ZodError to 400 VALIDATION_ERROR', async () => {
    const response = await respondTo(() => z.object({ n: z.number() }).parse({ n: 'x' }));
    expect(response.statusCode).toBe(400);
    expect(response.json().error.code).toBe('VALIDATION_ERROR');
  });

  it('says in words which field is wrong and how, never the raw issue list', async () => {
    const schema = z.object({ runId: z.string().regex(/^atr_[\w-]{8,64}$/), limit: z.number(), kind: z.enum(['a', 'b']), mail: z.string().email() }).strict();
    const response = await respondTo(() => schema.parse({ runId: 'nope', limit: 'x', kind: 'c', mail: 'q', extra: 1 }));
    const error = response.json().error as { code: string; message: string; details: { issues: Array<{ field: string; problem: string }> } };
    expect(response.statusCode).toBe(400);
    expect(error.message).not.toContain('"validation"');
    expect(error.message).not.toContain('invalid_string');
    expect(error.message).toContain('runId is not in the expected form');
    expect(error.message).toContain('limit must be a number, not text');
    expect(error.message).toContain('kind must be one of "a", "b"');
    expect(error.message).toContain('mail must be a valid email');
    expect(error.details.issues.map((issue) => issue.field)).toEqual(expect.arrayContaining(['runId', 'limit', 'kind', 'mail']));
  });

  it('says what to send for a number that is not one, a whole-body refusal and an empty name, each once', async () => {
    const nan = await respondTo(() => z.object({ limit: z.coerce.number().int().optional() }).parse({ limit: 'abc' }));
    expect(nan.json().error.message).toBe('limit must be a number, but what was sent is not one: send digits only.');
    expect(nan.json().error.message).not.toContain('nan');
    const body = await respondTo(() => z.object({ a: z.string() }).strict().parse({ a: 'x', b: 1 }));
    expect(body.json().error.message).toBe('Unknown field "b": remove it.');
    const sentenceAtRoot = await respondTo(() => z.object({ a: z.string().optional() }).refine(() => false, 'Give either a or b, not both').parse({}));
    expect(sentenceAtRoot.json().error.message).toBe('Give either a or b, not both.');
    expect(sentenceAtRoot.json().error.message).not.toContain('The request');
    const empty = await respondTo(() => z.object({ name: z.string().min(1).regex(/^[a-z]+$/, 'Name must be lowercase letters only') }).parse({ name: '' }));
    expect(empty.json().error.message).toBe('name must not be empty: send at least one character.');
  });

  it('does not treat a plain error that only carries the name ZodError as validation', async () => {
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    try {
      const response = await respondTo(() => {
        throw Object.assign(new Error('spoofed'), { name: 'ZodError' });
      });
      expect(response.statusCode).toBe(500);
      expect(response.json().error.code).toBe('INTERNAL_ERROR');
    } finally {
      errorSpy.mockRestore();
    }
  });
});

describe('createErrorHandler - service unavailable', () => {
  async function send(thrown: () => Error) {
    const app = Fastify({ logger: false });
    app.setErrorHandler(createErrorHandler());
    app.get('/dependent', async () => { throw thrown(); });
    try { return await app.inject({ method: 'GET', url: '/dependent' }); } finally { await app.close(); }
  }

  it('answers a ServiceUnavailableError with 503, Retry-After and the wait in the body', async () => {
    const response = await send(() => new ServiceUnavailableError('Authentication backend temporarily unavailable, please retry', 7));
    expect(response.statusCode).toBe(503);
    expect(response.headers['retry-after']).toBe('7');
    expect(response.json()).toEqual({ error: {
      code: 'SERVICE_UNAVAILABLE',
      message: 'Authentication backend temporarily unavailable, please retry',
      details: { retry_after_seconds: 7 },
    } });
  });

  it('gives a plain SERVICE_UNAVAILABLE the default Retry-After', async () => {
    const response = await send(() => new StackError('Proxy operation read limit is unavailable', 'SERVICE_UNAVAILABLE', 503));
    expect(response.statusCode).toBe(503);
    expect(response.headers['retry-after']).toBe('5');
  });

  it('turns an ioredis outage on any route into a retriable 503, not a 500, and leaks nothing', async () => {
    const silent = vi.spyOn(console, 'error').mockImplementation(() => {});
    try {
      const response = await send(() => {
        const error = new Error('Reached the max retries per request limit (which is 2). redis://:secret-canary@10.0.0.4:6379');
        error.name = 'MaxRetriesPerRequestError';
        return error;
      });
      expect(response.statusCode).toBe(503);
      expect(response.headers['retry-after']).toBe('5');
      expect(response.json()).toEqual({ error: {
        code: 'SERVICE_UNAVAILABLE',
        message: 'Service temporarily unavailable, please retry',
        details: { retry_after_seconds: 5 },
      } });
      expect(response.body).not.toContain('secret-canary');
    } finally { silent.mockRestore(); }
  });

  it('does not add Retry-After to a revoked customer key', async () => {
    const response = await send(() => new CmekRevokedError('op_x'));
    expect(response.statusCode).toBe(503);
    expect(response.headers['retry-after']).toBeUndefined();
  });
});

describe('createErrorHandler: a body over the route\'s limit', () => {
  async function post(url: string, bodyLimit: number) {
    const app = Fastify();
    app.setErrorHandler(createErrorHandler());
    app.post(url, { bodyLimit }, async () => ({ ok: true }));
    const response = await app.inject({ method: 'POST', url, payload: { text: 'x'.repeat(bodyLimit + 10) } });
    await app.close();
    return response;
  }

  it('answers 413 and names the limit it was held to', async () => {
    const response = await post('/v1/other', 2 * 1024 * 1024);
    expect(response.statusCode).toBe(413);
    const { error } = response.json() as { error: { code: string; message: string; details: { limit_bytes: number } } };
    expect(error.code).toBe('REQUEST_TOO_LARGE');
    expect(error.message).toContain('2 MiB');
    expect(error.message).not.toContain('stack_drive_upload_link');
    expect(error.details.limit_bytes).toBe(2 * 1024 * 1024);
  });

  it('points a drive upload to the upload link', async () => {
    const response = await post('/v1/drive/files', 1024);
    expect(response.statusCode).toBe(413);
    const { error } = response.json() as { error: { message: string } };
    expect(error.message).toContain('1024 bytes');
    expect(error.message).toContain('stack_drive_upload_link');
  });
});
