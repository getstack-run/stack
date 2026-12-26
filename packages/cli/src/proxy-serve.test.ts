import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createServer, type IncomingHttpHeaders, type Server } from 'node:http';
import { mkdtempSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { AddressInfo } from 'node:net';
import { crc32 } from 'node:zlib';
import { BEDROCK_MODEL_ID_PATTERN, GOOGLE_MODEL_ID_PATTERN } from '@stack/shared';
import {
  BEDROCK_MODEL_ID,
  bedrockStackNotice,
  createGatewayServer,
  matchBedrockPath,
  pipeBedrockStream,
  GOOGLE_MODEL_ID,
  matchGooglePath,
  PassportFileAuth,
  PassportFileError,
  passportFileServeConfig,
  readPassportFile,
  refusalEventLine,
  sseFrame,
  type GatewayRefusal,
} from './proxy-serve.js';

function fakePassport(exp: number, tag: string): string {
  const part = (value: unknown): string => Buffer.from(JSON.stringify(value)).toString('base64url');
  return `${part({ alg: 'EdDSA', typ: 'JWT' })}.${part({ exp, jti: tag, aud: 'stack:passport' })}.${Buffer.from(tag).toString('base64url')}`;
}

const inAnHour = (): number => Math.floor(Date.now() / 1000) + 3600;

function listen(server: Server): Promise<number> {
  return new Promise((done) => server.listen(0, '127.0.0.1', () => done((server.address() as AddressInfo).port)));
}

function close(server: Server): Promise<void> {
  return new Promise((done) => server.close(() => done()));
}

/** Writes the file the way the runner does: a temporary file renamed over the old one. */
function writePassport(path: string, token: string): void {
  writeFileSync(`${path}.tmp`, token, { mode: 0o600 });
  renameSync(`${path}.tmp`, path);
}

describe('proxy serve --passport-file: what it refuses', () => {
  const base = { host: '127.0.0.1', agent: undefined, missionTtl: undefined };

  it('takes a path, on a loopback address, with no other STACK credential', () => {
    expect(passportFileServeConfig('/run/stack/passport', base, {})).toEqual({
      ok: true,
      config: { passportFile: '/run/stack/passport', host: '127.0.0.1' },
    });
    expect(passportFileServeConfig('/p', { ...base, host: '::1' }, {}).ok).toBe(true);
    expect(passportFileServeConfig('/p', { ...base, host: 'localhost' }, {}).ok).toBe(true);
  });

  it('refuses a missing path', () => {
    expect(passportFileServeConfig(true, base, {}).ok).toBe(false);
    expect(passportFileServeConfig(' ', base, {}).ok).toBe(false);
  });

  it('refuses a bind that is not loopback', () => {
    for (const host of ['0.0.0.0', '::', '10.0.0.5', 'example.com']) {
      const checked = passportFileServeConfig('/p', { ...base, host }, {});
      expect(checked.ok).toBe(false);
      if (!checked.ok) expect(checked.message).toContain('loopback');
    }
  });

  it('refuses --agent, --mission-ttl and a set STACK_API_KEY', () => {
    expect(passportFileServeConfig('/p', { ...base, agent: 'agt_x' }, {}).ok).toBe(false);
    expect(passportFileServeConfig('/p', { ...base, missionTtl: '600' }, {}).ok).toBe(false);
    const withKey = passportFileServeConfig('/p', base, { STACK_API_KEY: 'sk_live_synthetic' });
    expect(withKey.ok).toBe(false);
    if (!withKey.ok) expect(withKey.message).not.toContain('sk_live_synthetic');
  });
});

describe('sseFrame', () => {
  it('names each Anthropic event, as Anthropic does and its clients read', () => {
    expect(sseFrame('anthropic', { type: 'message_start', message: {} })).toBe('event: message_start\ndata: {"type":"message_start","message":{}}\n\n');
  });

  it('keeps data-only frames for OpenAI shapes and for an event with no usable type', () => {
    expect(sseFrame('openai', { type: 'x', id: 1 })).toBe('data: {"type":"x","id":1}\n\n');
    expect(sseFrame('anthropic', { type: 'bad\nname' })).toBe('data: {"type":"bad\\nname"}\n\n');
    expect(sseFrame('anthropic', { id: 1 })).toBe('data: {"id":1}\n\n');
  });
});

describe('readPassportFile', () => {
  let dir: string;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'proxy-passport-'));
  });
  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  it('reads the token and its expiry, trimmed', () => {
    const token = fakePassport(inAnHour(), 'one');
    writeFileSync(join(dir, 'p'), `${token}\n`);
    const read = readPassportFile(join(dir, 'p'));
    expect(read.token).toBe(token);
    expect(read.expiresAt?.getTime()).toBeGreaterThan(Date.now());
  });

  it('refuses a missing file, a folder, a file that is no Passport, an oversized file and an expired Passport, never naming the token', () => {
    expect(() => readPassportFile(join(dir, 'none'))).toThrow(PassportFileError);
    expect(() => readPassportFile(dir)).toThrow(/not a plain file/);
    writeFileSync(join(dir, 'junk'), 'not a passport');
    expect(() => readPassportFile(join(dir, 'junk'))).toThrow(/does not hold a Passport/);
    writeFileSync(join(dir, 'big'), 'a'.repeat(20_000));
    expect(() => readPassportFile(join(dir, 'big'))).toThrow(/over/);
    const expired = fakePassport(Math.floor(Date.now() / 1000) - 5, 'old');
    writeFileSync(join(dir, 'old'), expired);
    let message = '';
    try {
      readPassportFile(join(dir, 'old'));
    } catch (error) {
      message = (error as Error).message;
    }
    expect(message).toMatch(/expired/);
    expect(message).not.toContain(expired);
  });
});

describe('the gateway with a Passport file', () => {
  let dir: string;
  let passportPath: string;
  let upstream: Server;
  let gateway: Server;
  let gatewayPort: number;
  const seen: Array<{ url: string; headers: IncomingHttpHeaders; body: string }> = [];

  beforeEach(async () => {
    seen.length = 0;
    dir = mkdtempSync(join(tmpdir(), 'proxy-gateway-'));
    passportPath = join(dir, 'passport');
    upstream = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (chunk: Buffer) => chunks.push(chunk));
      req.on('end', () => {
        seen.push({ url: req.url ?? '', headers: req.headers, body: Buffer.concat(chunks).toString('utf8') });
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ id: 'msg_synthetic', type: 'message', content: [{ type: 'text', text: 'hi' }] }));
      });
    });
    const upstreamPort = await listen(upstream);
    gateway = createGatewayServer({
      providers: new Set(['anthropic', 'openai']),
      host: '127.0.0.1',
      port: 0,
      label: 'the run Passport',
      auth: new PassportFileAuth(passportPath, `http://127.0.0.1:${upstreamPort}`),
    });
    gatewayPort = await listen(gateway);
  });

  afterEach(async () => {
    await close(gateway);
    await close(upstream);
    rmSync(dir, { recursive: true, force: true });
  });

  const ask = (): Promise<Response> =>
    fetch(`http://127.0.0.1:${gatewayPort}/v1/messages`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-api-key': 'dummy' },
      body: JSON.stringify({ model: 'claude-test', max_tokens: 10, messages: [{ role: 'user', content: 'hi' }] }),
    });

  it('sends the Passport in the file as the bearer and X-Passport-Token, and never the dummy key', async () => {
    const token = fakePassport(inAnHour(), 'first');
    writePassport(passportPath, token);
    const answer = await ask();
    expect(answer.status).toBe(200);
    expect(((await answer.json()) as { id: string }).id).toBe('msg_synthetic');
    expect(seen).toHaveLength(1);
    expect(seen[0]!.url).toBe('/v1/llm/anthropic/messages');
    expect(seen[0]!.headers['authorization']).toBe(`Bearer ${token}`);
    expect(seen[0]!.headers['x-passport-token']).toBe(token);
    expect(JSON.stringify(seen[0]!.headers)).not.toContain('dummy');
  });

  it('uses a renewed Passport from the next call on', async () => {
    const first = fakePassport(inAnHour(), 'first');
    const second = fakePassport(inAnHour() + 60, 'second');
    writePassport(passportPath, first);
    expect((await ask()).status).toBe(200);
    writePassport(passportPath, second);
    expect((await ask()).status).toBe(200);
    expect(seen.map((call) => call.headers['x-passport-token'])).toEqual([first, second]);
    expect(seen[1]!.headers['authorization']).toBe(`Bearer ${second}`);
  });

  it('answers 503 and sends nothing to STACK while the file holds no usable Passport', async () => {
    const missing = await ask();
    expect(missing.status).toBe(503);
    expect(((await missing.json()) as { error: { type: string } }).error.type).toBe('stack_gateway_error');
    writePassport(passportPath, fakePassport(Math.floor(Date.now() / 1000) - 1, 'old'));
    expect((await ask()).status).toBe(503);
    expect(seen).toHaveLength(0);
  });

  it('reports its mode and the Passport expiry on /healthz, never the token', async () => {
    const token = fakePassport(inAnHour(), 'first');
    writePassport(passportPath, token);
    const answer = await fetch(`http://127.0.0.1:${gatewayPort}/healthz`);
    const text = await answer.text();
    const health = JSON.parse(text) as Record<string, unknown>;
    expect(health['ok']).toBe(true);
    expect(health['mode']).toBe('passport_file');
    expect(typeof health['passport_expires_at']).toBe('string');
    expect(text).not.toContain(token);
    rmSync(passportPath);
    const gone = (await (await fetch(`http://127.0.0.1:${gatewayPort}/healthz`)).json()) as Record<string, unknown>;
    expect(gone['ok']).toBe(false);
  });
});

describe('the Google shape', () => {
  it('reads the model and method from Google\'s own path, as @google/genai sends it', () => {
    expect(matchGooglePath('/v1beta/models/gemini-helium:generateContent')).toEqual({ model: 'gemini-helium', method: 'generateContent' });
    expect(matchGooglePath('/v1beta/models/gemini-2.5-flash:streamGenerateContent')).toEqual({ model: 'gemini-2.5-flash', method: 'streamGenerateContent' });
    for (const path of [
      '/v1beta/models/gemini-helium:countTokens',
      '/v1beta/models/gemini-helium',
      '/v1beta/models/:generateContent',
      '/v1beta/models/../x:generateContent',
      '/v1beta/models/a/b:generateContent',
      '/v1beta/models/Gemini:generateContent',
      '/v1/models/gemini-helium:generateContent',
    ]) {
      expect(matchGooglePath(path), path).toBeNull();
    }
  });

  it('holds the model id to the API\'s own pattern', () => {
    expect(GOOGLE_MODEL_ID.source).toBe(GOOGLE_MODEL_ID_PATTERN.source);
  });

  it('prints a refusal as one JSON line with its status and code only', () => {
    expect(refusalEventLine({ provider: 'anthropic', status: 503, code: 'PROVIDER_CAPACITY_UNAVAILABLE' })).toBe(
      '{"event":"gateway_refusal","provider":"anthropic","status":503,"code":"PROVIDER_CAPACITY_UNAVAILABLE"}\n',
    );
  });
});

describe('the gateway in Google\'s shape, with refusal events', () => {
  let dir: string;
  let passportPath: string;
  let upstream: Server;
  let gateway: Server;
  let gatewayPort: number;
  let answer: { status: number; type: string; body: string };
  const seen: Array<{ url: string; headers: IncomingHttpHeaders; body: string }> = [];
  const refusals: GatewayRefusal[] = [];

  beforeEach(async () => {
    seen.length = 0;
    refusals.length = 0;
    answer = { status: 200, type: 'application/json', body: JSON.stringify({ candidates: [{ content: { role: 'model', parts: [{ text: 'hi' }] } }] }) };
    dir = mkdtempSync(join(tmpdir(), 'proxy-google-'));
    passportPath = join(dir, 'passport');
    writePassport(passportPath, fakePassport(inAnHour(), 'google'));
    upstream = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (chunk: Buffer) => chunks.push(chunk));
      req.on('end', () => {
        seen.push({ url: req.url ?? '', headers: req.headers, body: Buffer.concat(chunks).toString('utf8') });
        res.writeHead(answer.status, { 'content-type': answer.type });
        res.end(answer.body);
      });
    });
    const upstreamPort = await listen(upstream);
    gateway = createGatewayServer({
      providers: new Set(['anthropic', 'google']),
      host: '127.0.0.1',
      port: 0,
      label: 'the run Passport',
      auth: new PassportFileAuth(passportPath, `http://127.0.0.1:${upstreamPort}`),
      onRefusal: (refusal) => refusals.push(refusal),
    });
    gatewayPort = await listen(gateway);
  });

  afterEach(async () => {
    await close(gateway);
    await close(upstream);
    rmSync(dir, { recursive: true, force: true });
  });

  const ask = (path: string): Promise<Response> =>
    fetch(`http://127.0.0.1:${gatewayPort}${path}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-goog-api-key': 'stack-proxy-no-key' },
      body: JSON.stringify({ contents: [{ role: 'user', parts: [{ text: 'hi' }] }], generationConfig: { maxOutputTokens: 10 } }),
    });

  it('sends a generateContent call to STACK\'s Google route with the Passport, never the dummy key', async () => {
    const reply = await ask('/v1beta/models/gemini-helium:generateContent');
    expect(reply.status).toBe(200);
    expect(await reply.json()).toEqual({ candidates: [{ content: { role: 'model', parts: [{ text: 'hi' }] } }] });
    expect(seen).toHaveLength(1);
    expect(seen[0]!.url).toBe('/v1/llm/google/models/gemini-helium:generateContent');
    expect(JSON.parse(seen[0]!.body)).toEqual({ contents: [{ role: 'user', parts: [{ text: 'hi' }] }], generationConfig: { maxOutputTokens: 10 } });
    expect(seen[0]!.headers['x-passport-token']).toBe(readPassportFile(passportPath).token);
    expect(JSON.stringify(seen[0]!.headers)).not.toContain('stack-proxy-no-key');
    expect(refusals).toEqual([]);
  });

  it('a Claude box\'s proxy (--provider anthropic) refuses Google\'s paths and sends nothing on', async () => {
    const claudeOnly = createGatewayServer({
      providers: new Set(['anthropic']),
      host: '127.0.0.1',
      port: 0,
      label: 'the run Passport',
      auth: new PassportFileAuth(passportPath, 'http://127.0.0.1:9'),
    });
    const port = await listen(claudeOnly);
    try {
      for (const path of ['/v1beta/models/gemini-helium:generateContent', '/v1beta/models/gemini-helium:streamGenerateContent?alt=sse']) {
        const reply = await fetch(`http://127.0.0.1:${port}${path}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ contents: [] }) });
        expect(reply.status, path).toBe(404);
        expect(((await reply.json()) as { error: { message: string } }).error.message).toMatch(/No gateway route/);
      }
      expect(seen).toHaveLength(0);
    } finally {
      await close(claudeOnly);
    }
  });

  it('streams streamGenerateContent back as data frames', async () => {
    answer = {
      status: 200,
      type: 'text/event-stream',
      body: 'data: {"candidates":[{"content":{"parts":[{"text":"h"}]}}]}\r\n\r\ndata: {"candidates":[{"content":{"parts":[{"text":"i"}]}}],"usageMetadata":{"promptTokenCount":3}}\r\n\r\n',
    };
    const reply = await ask('/v1beta/models/gemini-helium:streamGenerateContent?alt=sse');
    expect(reply.status).toBe(200);
    expect(reply.headers.get('content-type')).toContain('text/event-stream');
    const text = await reply.text();
    expect(seen[0]!.url).toBe('/v1/llm/google/models/gemini-helium:streamGenerateContent');
    const frames = text.split('\n\n').filter(Boolean);
    expect(frames).toHaveLength(2);
    expect(frames.every((frame) => frame.startsWith('data: '))).toBe(true);
    expect(JSON.parse(frames[1]!.slice(6)).usageMetadata).toEqual({ promptTokenCount: 3 });
  });

  it('answers a refusal in Google\'s error shape and reports its status and code', async () => {
    answer = { status: 503, type: 'application/json', body: JSON.stringify({ error: { code: 'PROVIDER_CAPACITY_UNAVAILABLE', message: 'busy' } }) };
    const reply = await ask('/v1beta/models/gemini-helium:generateContent');
    expect(reply.status).toBe(503);
    const body = (await reply.json()) as { error: { code: number; status: string } };
    expect(body.error.code).toBe(503);
    expect(body.error.status).toBe('UNAVAILABLE');
    expect(refusals).toEqual([{ provider: 'google', status: 503, code: 'PROVIDER_CAPACITY_UNAVAILABLE' }]);
  });

  it('reports a refusal on the Anthropic route too', async () => {
    answer = { status: 402, type: 'application/json', body: JSON.stringify({ error: { code: 'BUDGET_EXCEEDED', message: 'spent' } }) };
    const reply = await fetch(`http://127.0.0.1:${gatewayPort}/v1/messages`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ model: 'claude-test', max_tokens: 10, messages: [{ role: 'user', content: 'hi' }] }),
    });
    expect(reply.status).toBe(402);
    expect(refusals).toEqual([{ provider: 'anthropic', status: 402, code: 'BUDGET_EXCEEDED' }]);
  });

  it('serves no other Google path and sends nothing for it', async () => {
    expect((await ask('/v1beta/models/gemini-helium:countTokens')).status).toBe(404);
    expect((await ask('/v1beta/models/x%2F..:generateContent')).status).toBe(404);
    expect(seen).toHaveLength(0);
  });
});

/** One AWS event-stream message carrying `event` as a Bedrock `chunk`, framed with both CRCs. */
function bedrockFrame(event: Record<string, unknown>): Buffer {
  const header = (name: string, value: string) => {
    const n = Buffer.from(name);
    const v = Buffer.from(value);
    const len = Buffer.alloc(2);
    len.writeUInt16BE(v.byteLength);
    return Buffer.concat([Buffer.from([n.byteLength]), n, Buffer.from([7]), len, v]);
  };
  const headers = Buffer.concat([header(':event-type', 'chunk'), header(':content-type', 'application/json'), header(':message-type', 'event')]);
  const payload = Buffer.from(JSON.stringify({ bytes: Buffer.from(JSON.stringify(event)).toString('base64') }));
  const total = 12 + headers.byteLength + payload.byteLength + 4;
  const prelude = Buffer.alloc(8);
  prelude.writeUInt32BE(total, 0);
  prelude.writeUInt32BE(headers.byteLength, 4);
  const preludeCrc = Buffer.alloc(4);
  preludeCrc.writeUInt32BE(crc32(prelude));
  const body = Buffer.concat([prelude, preludeCrc, headers, payload]);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(body));
  return Buffer.concat([body, crc]);
}

function streamOf(bytes: Buffer, split: number): ReadableStream<Uint8Array> {
  return new ReadableStream({
    start(controller) {
      for (let at = 0; at < bytes.byteLength; at += split) controller.enqueue(new Uint8Array(bytes.subarray(at, at + split)));
      controller.close();
    },
  });
}

describe('the Bedrock shape', () => {
  it('reads the model and method from Bedrock\'s own path, as an AWS client sends it', () => {
    expect(matchBedrockPath('/model/global.anthropic.claude-opus-5-6/invoke-with-response-stream')).toEqual({ model: 'global.anthropic.claude-opus-5-6', method: 'invoke-with-response-stream' });
    expect(matchBedrockPath('/model/anthropic.claude-x-v1%3A0/invoke')).toEqual({ model: 'anthropic.claude-x-v1:0', method: 'invoke' });
    for (const path of ['/model/meta.llama3/invoke', '/model/global.anthropic.claude-opus-5-6/converse', '/model/a%2F..%2Fb/invoke', '/model//invoke', '/v1/messages']) {
      expect(matchBedrockPath(path), path).toBeNull();
    }
  });

  it('holds the same model id rule as the gateway', () => {
    expect(BEDROCK_MODEL_ID.source).toBe(BEDROCK_MODEL_ID_PATTERN.source);
  });

  it('passes model events through byte for byte and takes STACK\'s notices out', async () => {
    const model = [bedrockFrame({ type: 'message_start' }), bedrockFrame({ type: 'content_block_delta', delta: { type: 'text_delta', text: 'hi' } })];
    const notice = bedrockFrame({ type: 'stack_leak_warning', note: 'x' });
    const stop = bedrockFrame({ type: 'message_stop' });
    const written: Buffer[] = [];
    const notices: string[] = [];
    await pipeBedrockStream(streamOf(Buffer.concat([...model, notice, stop]), 5), (bytes) => written.push(Buffer.from(bytes)), (type) => notices.push(type));
    expect(Buffer.concat(written).equals(Buffer.concat([...model, stop]))).toBe(true);
    expect(notices).toEqual(['stack_leak_warning']);
    expect(bedrockStackNotice(Buffer.from('not json'))).toBeNull();
  });

  it('refuses bytes that are not an event stream', async () => {
    await expect(pipeBedrockStream(streamOf(Buffer.alloc(16, 0), 16), () => undefined, () => undefined)).rejects.toThrow(/not an event stream/);
  });
});

describe('the gateway in Bedrock\'s shape', () => {
  let dir: string;
  let passportPath: string;
  let upstream: Server;
  let gateway: Server;
  let gatewayPort: number;
  let answer: { status: number; type: string; body: Buffer };
  const seen: Array<{ url: string; headers: IncomingHttpHeaders; body: string }> = [];
  const refusals: GatewayRefusal[] = [];

  beforeEach(async () => {
    seen.length = 0;
    refusals.length = 0;
    dir = mkdtempSync(join(tmpdir(), 'proxy-bedrock-'));
    passportPath = join(dir, 'passport');
    writePassport(passportPath, fakePassport(inAnHour(), 'bedrock'));
    upstream = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (chunk: Buffer) => chunks.push(chunk));
      req.on('end', () => {
        seen.push({ url: req.url ?? '', headers: req.headers, body: Buffer.concat(chunks).toString('utf8') });
        res.writeHead(answer.status, { 'content-type': answer.type });
        res.end(answer.body);
      });
    });
    const upstreamPort = await listen(upstream);
    gateway = createGatewayServer({
      providers: new Set(['bedrock']),
      host: '127.0.0.1',
      port: 0,
      label: 'the run Passport',
      auth: new PassportFileAuth(passportPath, `http://127.0.0.1:${upstreamPort}`),
      onRefusal: (refusal) => refusals.push(refusal),
    });
    gatewayPort = await listen(gateway);
  });

  afterEach(async () => {
    await close(gateway);
    await close(upstream);
    rmSync(dir, { recursive: true, force: true });
  });

  const BODY = { anthropic_version: 'bedrock-2023-05-31', max_tokens: 10, messages: [{ role: 'user', content: 'hi' }] };
  const ask = (path: string): Promise<Response> =>
    fetch(`http://127.0.0.1:${gatewayPort}${path}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(BODY) });

  it('sends an invoke to STACK\'s Bedrock route with the Passport, and answers Bedrock\'s JSON', async () => {
    answer = { status: 200, type: 'application/json', body: Buffer.from(JSON.stringify({ type: 'message', content: [{ type: 'text', text: 'hi' }] })) };
    const reply = await ask('/model/global.anthropic.claude-opus-5-6/invoke');
    expect(reply.status).toBe(200);
    expect(((await reply.json()) as { type: string }).type).toBe('message');
    expect(seen[0]!.url).toBe('/v1/llm/bedrock/model/global.anthropic.claude-opus-5-6/invoke');
    expect(JSON.parse(seen[0]!.body)).toEqual(BODY);
    expect(seen[0]!.headers['x-passport-token']).toBe(readPassportFile(passportPath).token);
  });

  it('streams the event stream back as it came, without STACK\'s notices', async () => {
    const frames = [bedrockFrame({ type: 'message_start' }), bedrockFrame({ type: 'message_stop' })];
    answer = { status: 200, type: 'application/vnd.amazon.eventstream', body: Buffer.concat([frames[0]!, bedrockFrame({ type: 'stack_leak_warning' }), frames[1]!]) };
    const reply = await ask('/model/anthropic.claude-x-v1%3A0/invoke-with-response-stream');
    expect(reply.status).toBe(200);
    expect(reply.headers.get('content-type')).toBe('application/vnd.amazon.eventstream');
    expect(Buffer.from(await reply.arrayBuffer()).equals(Buffer.concat(frames))).toBe(true);
    expect(seen[0]!.url).toBe('/v1/llm/bedrock/model/anthropic.claude-x-v1%3A0/invoke-with-response-stream');
    expect(seen[0]!.headers['accept']).toBe('application/vnd.amazon.eventstream');
  });

  it('answers a refusal in Bedrock\'s error shape and reports it', async () => {
    answer = { status: 402, type: 'application/json', body: Buffer.from(JSON.stringify({ error: { code: 'PROVIDER_SPEND_CAP_REACHED', message: 'cap reached' } })) };
    const reply = await ask('/model/global.anthropic.claude-opus-5-6/invoke-with-response-stream');
    expect(reply.status).toBe(402);
    expect(reply.headers.get('x-amzn-errortype')).toBe('AccessDeniedException');
    expect(((await reply.json()) as { message: string }).message).toMatch(/cap reached/);
    expect(refusals).toEqual([{ provider: 'bedrock', status: 402, code: 'PROVIDER_SPEND_CAP_REACHED' }]);
  });

  it('refuses the inference profile list Claude Code asks for first, in Bedrock\'s shape, and sends nothing', async () => {
    const reply = await fetch(`http://127.0.0.1:${gatewayPort}/inference-profiles?type=SYSTEM_DEFINED`);
    expect(reply.status).toBe(400);
    expect(reply.headers.get('x-amzn-errortype')).toBe('ValidationException');
    expect(seen).toHaveLength(0);
  });

  it('serves no Anthropic path and no other model', async () => {
    expect((await ask('/v1/messages')).status).toBe(404);
    expect((await ask('/model/meta.llama3-70b/invoke')).status).toBe(404);
    expect(seen).toHaveLength(0);
  });
});
