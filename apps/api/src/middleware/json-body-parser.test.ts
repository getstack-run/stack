import Fastify from 'fastify';
import { afterEach, describe, expect, it } from 'vitest';
import { createErrorHandler } from './error-handler.js';
import { jsonBodyParser } from './json-body-parser.js';

// The body parser the server installs for application/json, behind the server's own error handler.

describe('the application/json body parser', () => {
  const apps: Array<{ close(): Promise<unknown> }> = [];
  afterEach(async () => {
    await Promise.all(apps.splice(0).map((app) => app.close()));
  });

  async function app() {
    const server = Fastify({ logger: false });
    server.addContentTypeParser('application/json', { parseAs: 'buffer' }, jsonBodyParser);
    server.setErrorHandler(createErrorHandler());
    server.post('/echo', async (request) => ({ body: request.body, raw: (request as unknown as { rawBody?: string }).rawBody }));
    for (const path of ['/v1/llm/openrouter/chat/completions', '/v1/proxy']) {
      server.post(path, async (request) => ({ body: request.body, raw: (request as unknown as { rawBody?: string }).rawBody }));
    }
    await server.ready();
    apps.push(server);
    return server;
  }

  const post = (server: Awaited<ReturnType<typeof app>>, payload: string) =>
    server.inject({ method: 'POST', url: '/echo', headers: { 'content-type': 'application/json' }, payload });

  it('keeps the exact text beside the parsed value', async () => {
    const text = '{ "a" : 1,\n  "b":"é" }';
    const response = await post(await app(), text);
    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual({ body: { a: 1, b: 'é' }, raw: text });
  });

  it('reads an empty body as an empty object', async () => {
    const response = await post(await app(), '');
    expect(response.statusCode).toBe(200);
    expect(response.json().body).toEqual({});
  });

  it('stores text as sent or refuses it: a lone surrogate, a NUL and bytes that are not UTF-8 are a 400 that says so', async () => {
    const server = await app();
    const inject = (payload: string | Buffer) =>
      server.inject({ method: 'POST', url: '/echo', headers: { 'content-type': 'application/json' }, payload });
    const surrogate = await inject('{"name":"a\\ud800b"}');
    expect(surrogate.statusCode).toBe(400);
    expect(surrogate.json().error.code).toBe('INVALID_JSON');
    expect(surrogate.json().error.message).toMatch(/unpaired surrogate/);
    const nul = await inject('{"description":"a\\u0000b"}');
    expect(nul.statusCode).toBe(400);
    expect(nul.json().error.message).toMatch(/NUL/);
    const invalid = await inject(Buffer.concat([Buffer.from('{"a":"'), Buffer.from([0xff]), Buffer.from('"}')]));
    expect(invalid.statusCode).toBe(400);
    expect(invalid.json().error.message).toMatch(/UTF-8/);
    // A pair of escapes that make one character, and an escaped backslash before "u0000", are text and are kept.
    const fine = await inject('{"emoji":"\\ud83d\\ude00","literal":"\\\\u0000"}');
    expect(fine.statusCode).toBe(200);
    expect(fine.json().body).toEqual({ emoji: '😀', literal: '\\u0000' });
  });

  it('hands a body on to a provider as it came: the passthrough routes keep a NUL or surrogate escape, and still refuse bytes that are not UTF-8', async () => {
    const server = await app();
    const text = '{"messages":[{"content":"a\\u0000b \\ud800"}]}';
    for (const url of ['/v1/llm/openrouter/chat/completions', '/v1/proxy']) {
      const kept = await server.inject({ method: 'POST', url, headers: { 'content-type': 'application/json' }, payload: text });
      expect(kept.statusCode, url).toBe(200);
      expect(kept.json().raw, url).toBe(text);
      const invalid = await server.inject({ method: 'POST', url, headers: { 'content-type': 'application/json' }, payload: Buffer.concat([Buffer.from('{"a":"'), Buffer.from([0xff]), Buffer.from('"}')]) });
      expect(invalid.statusCode, url).toBe(400);
    }
    const stored = await server.inject({ method: 'POST', url: '/echo', headers: { 'content-type': 'application/json' }, payload: text });
    expect(stored.statusCode).toBe(400);
  });

  it('answers 400 INVALID_JSON in the error envelope for a body that is not JSON, never a 500', async () => {
    for (const text of ['{', '{"a":', 'nope', '{"a":1}}']) {
      const response = await post(await app(), text);
      expect(response.statusCode, text).toBe(400);
      expect(response.json()).toEqual({ error: { code: 'INVALID_JSON', message: 'Request body is not valid JSON' } });
    }
  });
});
