// `stack proxy serve` — the localhost LLM-gateway shim.
//
// The universal integration problem: every tool (LangChain, an SDK, a
// custom bot) expects an LLM API key in an env var and talks to the
// provider's native endpoint. STACK's pitch is "no key on the box." Those
// collide for EVERY integration. The only bridge used to be "rewrite your
// tool to use our SDK."
//
// This command removes that. It runs a localhost HTTP endpoint that speaks
// the provider's NATIVE shape (Anthropic Messages / OpenAI chat-
// completions / Google generateContent / Bedrock InvokeModel). Point any tool's baseURL at it, give it any dummy key, and
// the shim:
//   - ignores the dummy key the tool sends (that's the point — no real
//     provider key ever lives on the box)
//   - authenticates to STACK using the credential appropriate to the
//     agent's key mode: the signed-in operator session for stack_managed,
//     or a local Ed25519 agent key for customer_managed
//   - opens a Mission for the agent with its passport, refreshes the
//     passport, opens a fresh Mission before the current one expires, and
//     completes the Mission on Ctrl-C / SIGTERM
//   - forwards to /v1/llm/<provider>/*, where STACK injects the real key
//     from the vault, governs, logs, meters, and returns the provider's
//     native response (JSON or SSE) verbatim
//
// Integration drops from "7 steps + rewrite your tool" to "change one URL."
//
// Auth posture / threat model (surfaced in --help + docs). The provider
// key ALWAYS stays in the vault; the dummy key the tool sends is discarded.
// Which STACK credential is on the box depends on the agent's key_mode:
//   - stack_managed (default + the proxied-llm-bot preset): the agent has
//     no on-box keypair (STACK signs server-side). The shim authenticates
//     with the OPERATOR credential (STACK_API_KEY / the ~/.stack session)
//     and issues agent-scoped passports. The operator credential sits on
//     the box.
//   - customer_managed: the agent owns an Ed25519 key on the box
//     (~/.stack/agents/<id>.json, chmod 600), scoped to ONE agent and
//     rejected on the next STACK-verified call after revocation.
//     Agent-runtime mode signs each call with a 60s agent JWT; only the
//     scoped agent key is on the box, no operator-wide credential.
//     Strongest posture for an untrusted host.
//   - Binds 127.0.0.1 by default. --host is honored but a non-loopback
//     bind prints a loud warning — anyone who can reach the port can make
//     governed calls as this agent (still bounded by the agent's grants +
//     revocable, but no longer localhost-only).
//
// --passport-file <path> is the third posture, for a run that someone else
// holds the Passport of (the agent runner's box: deploy/runner). The shim
// holds no STACK credential at all: it reads the Passport from the file on
// every call, so a renewal the runner writes there applies to the next call,
// and sends it as both the bearer and X-Passport-Token. It opens no Mission
// (the Passport already belongs to the run's), refreshes nothing, completes
// nothing on exit, refuses --agent, --mission-ttl and a set STACK_API_KEY,
// and binds a loopback address only.
//
// --refusal-events (with --passport-file) prints one JSON line on stdout for each call STACK or the provider refused
// (every refused status, as it comes; the runner reads 429, a spend 402 and 503 PROVIDER_CAPACITY_UNAVAILABLE as "the
// model is not there now"): `{"event":"gateway_refusal","provider":"anthropic","status":503,"code":"PROVIDER_CAPACITY_UNAVAILABLE"}`.
// The box's entrypoint reads them to tell the runner why a run ended; the line carries no message and no token.
//
// Bedrock (--provider bedrock): Claude Code in Bedrock mode (CLAUDE_CODE_USE_BEDROCK=1, CLAUDE_CODE_SKIP_BEDROCK_AUTH=1,
// ANTHROPIC_BEDROCK_BASE_URL at this shim) sends POST /model/{modelId}/invoke and /invoke-with-response-stream, unsigned:
// the box holds no AWS credential, STACK signs the call with the key in the vault. The streamed answer is Bedrock's AWS
// event stream, passed through byte for byte, except STACK's own notices (a `chunk` whose event type starts `stack_`),
// which go to stderr as they do for the other providers. Claude Code's first call, GET /inference-profiles, is answered
// with a ValidationException: the models are pinned, and Claude Code goes on without the list.

import { env, stdout, stderr, argv } from 'node:process';
import { readFileSync, statSync } from 'node:fs';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { Stack, StackError, type LlmProvider } from '@getstackrun/sdk';
import { findAgentByName } from './agent-lookup.js';
import { takeFlag } from './api.js';
import { invokeHint } from './auth.js';
import { LLM_PROVIDERS } from './llm.js';

const DEFAULT_PORT = 8788;
const DEFAULT_HOST = '127.0.0.1';
// Bedrock is served but not offered: it is STACK's own (the runner's box runs Claude Code through it), and the API
// refuses it to every operator it does not name, so no help text lists it.
const ALL_PROVIDERS: LlmProvider[] = [...LLM_PROVIDERS, 'bedrock'];

// Map an incoming native-provider request path to the STACK gateway call.
// The provider slug is fixed per STACK route (not header-selectable), so
// we route by the path the tool hits. Anthropic SDKs POST /v1/messages;
// OpenAI-compatible SDKs POST /v1/chat/completions (or bare
// /chat/completions). openrouter shares OpenAI's shape, so a single shim
// can only serve ONE of openai|openrouter on the /chat/completions path —
// the operator picks via --provider (default anthropic + openai).
interface RouteMatch {
  provider: LlmProvider;
  /** Google's call: the model and method from the path. */
  google?: { model: string; method: 'generateContent' | 'streamGenerateContent' };
  /** Bedrock's call: the model and method from the path. */
  bedrock?: { model: string; method: 'invoke' | 'invoke-with-response-stream' };
}

/** A Claude model or inference profile id as Bedrock's address takes it; held equal to `BEDROCK_MODEL_ID_PATTERN` in @stack/shared by a test. */
export const BEDROCK_MODEL_ID = /^(?:(?:global|eu|us|apac|jp|au|ca|in)\.)?anthropic\.claude-[a-z0-9-]{1,80}(?::\d{1,3})?$/;

/** Bedrock's own path below its base URL, as an AWS client sends it: `/model/{modelId}/invoke[-with-response-stream]`. */
export function matchBedrockPath(pathname: string): RouteMatch['bedrock'] | null {
  const prefix = '/model/';
  if (!pathname.startsWith(prefix)) return null;
  const tail = pathname.slice(prefix.length);
  const at = tail.lastIndexOf('/');
  if (at <= 0) return null;
  const method = tail.slice(at + 1);
  if (method !== 'invoke' && method !== 'invoke-with-response-stream') return null;
  let model: string;
  try {
    model = decodeURIComponent(tail.slice(0, at));
  } catch {
    return null;
  }
  return BEDROCK_MODEL_ID.test(model) ? { model, method } : null;
}

/** A Gemini model id as Google's address takes it; held equal to `GOOGLE_MODEL_ID_PATTERN` in @stack/shared by a test. */
export const GOOGLE_MODEL_ID = /^[a-z0-9][a-z0-9.-]{0,127}$/;

/** Google's own path below its base URL, as @google/genai sends it: `/v1beta/models/{model}:{method}`. */
export function matchGooglePath(pathname: string): RouteMatch['google'] | null {
  const prefix = '/v1beta/models/';
  if (!pathname.startsWith(prefix)) return null;
  const tail = pathname.slice(prefix.length);
  const at = tail.lastIndexOf(':');
  if (at <= 0) return null;
  const model = tail.slice(0, at);
  const method = tail.slice(at + 1);
  if (!GOOGLE_MODEL_ID.test(model)) return null;
  if (method !== 'generateContent' && method !== 'streamGenerateContent') return null;
  return { model, method };
}

function matchRoute(pathname: string, providers: Set<LlmProvider>): RouteMatch | null {
  if (providers.has('bedrock')) {
    const bedrock = matchBedrockPath(pathname);
    if (bedrock) return { provider: 'bedrock', bedrock };
  }
  // Google — @google/genai (Gemini CLI) sends POST {baseUrl}/v1beta/models/{model}:generateContent or
  // :streamGenerateContent?alt=sse. countTokens and the rest of Google's API are not served: Gemini CLI asks
  // countTokens only for pictures and files, and estimates the count itself when the call fails.
  if (providers.has('google')) {
    const google = matchGooglePath(pathname);
    if (google) return { provider: 'google', google };
  }
  // Anthropic Messages — official SDK sends POST {baseURL}/v1/messages.
  if (
    providers.has('anthropic') &&
    (pathname === '/v1/messages' || pathname === '/messages')
  ) {
    return { provider: 'anthropic' };
  }
  // OpenAI / OpenRouter chat-completions — official SDKs send
  // POST {baseURL}/chat/completions (baseURL usually already ends /v1).
  if (pathname === '/v1/chat/completions' || pathname === '/chat/completions') {
    if (providers.has('openai')) return { provider: 'openai' };
    if (providers.has('openrouter')) return { provider: 'openrouter' };
  }
  return null;
}

async function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) chunks.push(chunk as Buffer);
  const raw = Buffer.concat(chunks).toString('utf8');
  if (!raw) return {};
  return JSON.parse(raw) as Record<string, unknown>;
}

// Dispatch a parsed body to the right SDK gateway call. Returns either the
// parsed JSON response (non-streaming) or an async iterable of provider SSE
// events (streaming). The SDK attaches the agent JWT (Bearer) + passport
// (X-Passport-Token) automatically.
async function callGateway(
  stack: Stack,
  route: RouteMatch,
  body: Record<string, unknown>,
  passportToken: string,
): Promise<unknown> {
  const { provider } = route;
  const opts = { passport: passportToken };
  if (route.bedrock) {
    // The model and method go in STACK's path, as in Bedrock's; a stream comes back as the event stream's bytes.
    return route.bedrock.method === 'invoke-with-response-stream'
      ? stack.llm.bedrock.invokeWithResponseStream(route.bedrock.model, body, opts)
      : stack.llm.bedrock.invoke(route.bedrock.model, body, opts);
  }
  if (route.google) {
    // The model and method go in STACK's path, as in Google's; the body is Google's own.
    return route.google.method === 'streamGenerateContent'
      ? stack.llm.google.models.streamGenerateContent(route.google.model, body as never, opts)
      : stack.llm.google.models.generateContent(route.google.model, body as never, opts);
  }
  if (provider === 'anthropic') {
    return stack.llm.anthropic.messages.create(body as never, opts);
  }
  if (provider === 'openai') {
    return stack.llm.openai.chat.completions.create(body as never, opts);
  }
  return stack.llm.openrouter.chat.completions.create(body as never, opts);
}

// ─── Mission lease ──────────────────────────────────────────────────
//
// Every passport belongs to exactly one live Mission, and the API clamps
// a passport's TTL to its Mission. The shim therefore holds a Mission
// lease: it opens a Mission + passport in one call (POST /v1/missions/start),
// refreshes the passport lazily on the call path ~60s before it expires
// (the same on-demand timing the SDK's PassportSession uses), and opens a
// fresh Mission + passport ~120s before the Mission itself expires. The
// rotation grace is wider than the refresh grace so a refresh never lands
// in the Mission's last minute and mints a near-dead token.
//
// Fail closed: a Mission the operator REVOKED is never replaced. Before
// rotating, the lease reads the Mission; if it was revoked the lease goes
// dead and every later call errors until the operator restarts the shim.

const MISSION_ROTATE_GRACE_SECONDS = 120;
const PASSPORT_REFRESH_GRACE_SECONDS = 60;
const DEFAULT_MISSION_TTL_SECONDS = 3600;
const MIN_MISSION_TTL_SECONDS = 300;

export interface MissionStartResult {
  mission_id: string;
  expires_at: string;
  passport: { token: string; jti: string; expires_at: string };
}

export interface MissionLeaseOps {
  /** POST /v1/missions/start (operator form) for this shim's agent. */
  start(): Promise<MissionStartResult>;
  /** POST /v1/passports/refresh. */
  refresh(token: string): Promise<{ token: string; expires_at: string }>;
  /** GET /v1/missions/:id, used only to detect an operator revocation. */
  get(missionId: string): Promise<{ revoked_at: string | null }>;
  /** POST /v1/missions/:id/complete. */
  complete(missionId: string): Promise<unknown>;
  /** Clock in ms; injectable for tests. */
  now?(): number;
  /** Non-fatal notices (rotation, completion failures). */
  log?(line: string): void;
}

/** Body for the operator form of POST /v1/missions/start used by the shim. */
export function proxyMissionStartBody(
  agentId: string,
  providers: LlmProvider[],
  missionTtlSeconds: number,
): Record<string, unknown> {
  return {
    agent_id: agentId,
    mission: {
      intent_summary: `proxy serve: governed LLM calls (${providers.join(', ')})`,
      intent_services: providers,
      expires_in_seconds: missionTtlSeconds,
    },
    // Passport intent defaults to the Mission's summary + services, which
    // logged/enforced agents need at issue time.
  };
}

export class MissionLease {
  private missionId: string;
  private missionExpMs: number;
  private token: string;
  private passportExpMs: number;
  private pending: Promise<void> | null = null;
  private dead: string | null = null;
  private closed = false;

  private constructor(private readonly ops: MissionLeaseOps, started: MissionStartResult) {
    this.missionId = started.mission_id;
    this.missionExpMs = Date.parse(started.expires_at);
    this.token = started.passport.token;
    this.passportExpMs = Date.parse(started.passport.expires_at);
  }

  static async open(ops: MissionLeaseOps): Promise<MissionLease> {
    return new MissionLease(ops, await ops.start());
  }

  get currentMissionId(): string { return this.missionId; }
  get missionExpiresAt(): Date { return new Date(this.missionExpMs); }
  get passportExpiresAt(): Date { return new Date(this.passportExpMs); }

  private now(): number {
    return this.ops.now ? this.ops.now() : Date.now();
  }

  /** A valid passport token, rotating the Mission or refreshing as needed. */
  async getToken(): Promise<string> {
    for (;;) {
      if (this.dead) throw new Error(this.dead);
      if (this.closed) throw new Error('proxy serve is shutting down; its Mission is complete.');
      if (this.pending) {
        await this.pending;
        continue;
      }
      const now = this.now();
      if (this.missionExpMs - now <= MISSION_ROTATE_GRACE_SECONDS * 1000) {
        this.pending = this.rotate().finally(() => { this.pending = null; });
        continue;
      }
      if (this.passportExpMs - now <= PASSPORT_REFRESH_GRACE_SECONDS * 1000) {
        this.pending = this.refresh().finally(() => { this.pending = null; });
        continue;
      }
      return this.token;
    }
  }

  private async refresh(): Promise<void> {
    const refreshed = await this.ops.refresh(this.token);
    this.token = refreshed.token;
    this.passportExpMs = Date.parse(refreshed.expires_at);
  }

  private async rotate(): Promise<void> {
    const previous = this.missionId;
    const mission = await this.ops.get(previous);
    if (mission.revoked_at) {
      this.dead =
        `Mission ${previous} was revoked; proxy serve will not open a replacement. ` +
        `Restart it once the agent should run again.`;
      throw new Error(this.dead);
    }
    const started = await this.ops.start();
    this.missionId = started.mission_id;
    this.missionExpMs = Date.parse(started.expires_at);
    this.token = started.passport.token;
    this.passportExpMs = Date.parse(started.passport.expires_at);
    this.ops.log?.(`  ↳ opened Mission ${started.mission_id} (replaces ${previous}, which was about to expire)\n`);
    // Close the old Mission now that nothing new uses it; completing it
    // revokes its passport instead of leaving it live until expiry.
    await this.completeQuietly(previous);
  }

  private async completeQuietly(missionId: string): Promise<void> {
    try {
      await this.ops.complete(missionId);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      this.ops.log?.(`  ↳ could not complete Mission ${missionId} (${msg}); it expires on its own.\n`);
    }
  }

  /** Complete the current Mission (revokes its passport). Idempotent. */
  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    if (this.pending) await this.pending.catch(() => undefined);
    if (this.dead) return;
    await this.completeQuietly(this.missionId);
  }
}

// ─── Passport from a file ───────────────────────────────────────────
//
// The run's Passport, read again on every call: the agent runner rewrites the
// file when it renews the Passport (by rename, so a reader sees the old or the
// new token, never half of one). Nothing here can renew, issue or revoke a
// Passport, and nothing opens or completes a Mission: the Passport belongs to
// the run's Mission, which its runner holds.

export const PASSPORT_FILE_MAX_BYTES = 16 * 1024;
const JWT_SHAPE = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;
const LOOPBACK_HOSTS = new Set(['127.0.0.1', '::1', 'localhost']);

/** A Passport file that cannot be used: the call is answered 503 and nothing is sent to STACK. */
export class PassportFileError extends Error {}

/** The `exp` of a JWT in ms, read without checking the signature (STACK checks it); null when it has none. */
function jwtExpiryMs(token: string): number | null {
  try {
    const payload = JSON.parse(Buffer.from(token.split('.')[1] ?? '', 'base64url').toString('utf8')) as { exp?: unknown };
    return typeof payload.exp === 'number' ? payload.exp * 1000 : null;
  } catch {
    return null;
  }
}

/** Reads the Passport in `path`. Throws PassportFileError with a reason that never contains the token. */
export function readPassportFile(path: string, now: number = Date.now()): { token: string; expiresAt: Date | null } {
  let size: number;
  try {
    const info = statSync(path);
    if (!info.isFile()) throw new PassportFileError(`the Passport file ${path} is not a plain file`);
    size = info.size;
  } catch (err) {
    if (err instanceof PassportFileError) throw err;
    throw new PassportFileError(`the Passport file ${path} cannot be read`);
  }
  if (size > PASSPORT_FILE_MAX_BYTES) throw new PassportFileError(`the Passport file ${path} is over ${PASSPORT_FILE_MAX_BYTES} bytes`);
  let token: string;
  try {
    token = readFileSync(path, 'utf8').trim();
  } catch {
    throw new PassportFileError(`the Passport file ${path} cannot be read`);
  }
  if (!JWT_SHAPE.test(token)) throw new PassportFileError(`the Passport file ${path} does not hold a Passport`);
  const exp = jwtExpiryMs(token);
  if (exp !== null && exp <= now) throw new PassportFileError(`the Passport in ${path} expired at ${new Date(exp).toISOString()} and was not renewed`);
  return { token, expiresAt: exp === null ? null : new Date(exp) };
}

export interface PassportFileServeConfig {
  passportFile: string;
  host: string;
}

/**
 * What `proxy serve --passport-file` refuses, checked before anything is read or bound: a STACK credential beside the
 * Passport (`--agent`, `--mission-ttl` or a set STACK_API_KEY) and a bind that is not loopback.
 */
export function passportFileServeConfig(
  passportFile: string | boolean | undefined,
  options: { host: string; agent: unknown; missionTtl: unknown },
  environment: Record<string, string | undefined>,
): { ok: true; config: PassportFileServeConfig } | { ok: false; message: string } {
  if (typeof passportFile !== 'string' || passportFile.trim() === '') {
    return { ok: false, message: '--passport-file takes the path of the file that holds the run Passport.' };
  }
  if (options.agent !== undefined || options.missionTtl !== undefined) {
    return { ok: false, message: '--passport-file uses the Passport in the file only: leave out --agent and --mission-ttl.' };
  }
  if (environment['STACK_API_KEY']) {
    return { ok: false, message: '--passport-file holds no other STACK credential: unset STACK_API_KEY.' };
  }
  if (!LOOPBACK_HOSTS.has(options.host)) {
    return { ok: false, message: `--passport-file binds a loopback address only (127.0.0.1, ::1 or localhost), not ${options.host}.` };
  }
  return { ok: true, config: { passportFile, host: options.host } };
}

/** How the gateway authenticates a call: a Passport, and the SDK client that sends it. */
export interface GatewayAuth {
  token(): Promise<string>;
  client(token: string): Stack;
  health(): Record<string, unknown>;
}

/** Authenticates every call with the Passport in a file, as both the bearer and X-Passport-Token. */
export class PassportFileAuth implements GatewayAuth {
  private cached: { token: string; stack: Stack } | null = null;
  private lastExpiry: Date | null = null;

  constructor(private readonly path: string, private readonly baseUrl: string, private readonly now: () => number = Date.now) {}

  async token(): Promise<string> {
    const read = readPassportFile(this.path, this.now());
    this.lastExpiry = read.expiresAt;
    return read.token;
  }

  client(token: string): Stack {
    if (this.cached?.token !== token) this.cached = { token, stack: new Stack({ apiKey: token, baseUrl: this.baseUrl }) };
    return this.cached.stack;
  }

  health(): Record<string, unknown> {
    let expiresAt: string | null = null;
    let problem: string | null = null;
    try {
      expiresAt = readPassportFile(this.path, this.now()).expiresAt?.toISOString() ?? null;
    } catch (err) {
      problem = err instanceof Error ? err.message : String(err);
    }
    return { mode: 'passport_file', passport_expires_at: expiresAt ?? this.lastExpiry?.toISOString() ?? null, ...(problem ? { problem } : {}) };
  }
}

function sendJson(res: ServerResponse, status: number, payload: unknown): void {
  const buf = Buffer.from(JSON.stringify(payload), 'utf8');
  res.writeHead(status, {
    'content-type': 'application/json',
    'content-length': String(buf.byteLength),
  });
  res.end(buf);
}

// Map a STACK gateway failure to the provider's native error envelope so
// the tool's own error handling stays legible, and print a targeted hint
// to the shim's stderr (the operator watching the terminal).
/** A refusal of a call, as `--refusal-events` reports it: who refused it is not known here, only what was answered. */
export interface GatewayRefusal {
  provider: LlmProvider;
  status: number;
  code: string;
}

/** The status and code of a failed call: STACK's (or the provider's, passed through) answer, else 503 / 502 here. */
export function refusalOf(provider: LlmProvider, err: unknown): GatewayRefusal {
  if (err instanceof StackError) return { provider, status: err.status, code: /^[A-Za-z0-9_.-]{1,80}$/.test(err.code) ? err.code : 'UNKNOWN' };
  if (err instanceof PassportFileError) return { provider, status: 503, code: 'PASSPORT_FILE' };
  return { provider, status: 502, code: 'GATEWAY_UNREACHABLE' };
}

/** One `--refusal-events` line: the refusal's facts and nothing the answer said. */
export function refusalEventLine(refusal: GatewayRefusal): string {
  return `${JSON.stringify({ event: 'gateway_refusal', provider: refusal.provider, status: refusal.status, code: refusal.code })}\n`;
}

/** Google's error status words for an HTTP status, so @google/genai reads the answer as Google's own. */
function googleStatusWord(status: number): string {
  if (status === 400) return 'INVALID_ARGUMENT';
  if (status === 401) return 'UNAUTHENTICATED';
  if (status === 403) return 'PERMISSION_DENIED';
  if (status === 404) return 'NOT_FOUND';
  if (status === 429) return 'RESOURCE_EXHAUSTED';
  if (status === 503) return 'UNAVAILABLE';
  return 'INTERNAL';
}

/** The error type an AWS client reads from `x-amzn-errortype`, by status. */
function awsErrorType(status: number): string {
  if (status === 400 || status === 422) return 'ValidationException';
  if (status === 401 || status === 402 || status === 403) return 'AccessDeniedException';
  if (status === 404) return 'ResourceNotFoundException';
  if (status === 429) return 'ThrottlingException';
  if (status === 503) return 'ServiceUnavailableException';
  return 'InternalServerException';
}

/** An error the way Bedrock answers one: `{ message }` with its type in `x-amzn-errortype`. */
function sendAwsError(res: ServerResponse, status: number, message: string): void {
  const buf = Buffer.from(JSON.stringify({ message }), 'utf8');
  res.writeHead(status, {
    'content-type': 'application/json',
    'content-length': String(buf.byteLength),
    'x-amzn-errortype': awsErrorType(status),
  });
  res.end(buf);
}

function sendGatewayError(res: ServerResponse, provider: LlmProvider, err: unknown, onRefusal?: (refusal: GatewayRefusal) => void): void {
  const status = err instanceof StackError ? err.status : err instanceof PassportFileError ? 503 : 502;
  const message = err instanceof Error ? err.message : String(err);
  if (provider === 'bedrock') {
    sendAwsError(res, status, message);
    onRefusal?.(refusalOf(provider, err));
    return;
  }
  // Anthropic + OpenAI both use `{ error: { type, message } }`; Google `{ error: { code, message, status } }`.
  sendJson(res, status, provider === 'google'
    ? { error: { code: status, message, status: googleStatusWord(status) } }
    : { error: { type: 'stack_gateway_error', message } });
  onRefusal?.(refusalOf(provider, err));

  if (status === 403) {
    if (/not in passport scope/i.test(message)) {
      stderr.write(
        `  ↳ ${provider} is not in this agent's grants. Grant it: ` +
          `${invokeHint(`service grant <connection-id> --agent <agent>`)} ` +
          `(or connect ${provider} at https://getstack.run/services first).\n`,
      );
    } else if (/no .* connection|connect .* first/i.test(message)) {
      stderr.write(
        `  ↳ ${provider} is not connected on this operator. ` +
          `Connect it at https://getstack.run/services, then retry.\n`,
      );
    }
  }
}

/**
 * One provider event as an SSE frame. Anthropic's stream names every event (`event: message_start`) and its clients
 * read the name, not only the data: Claude Code drops a stream without them and asks again without streaming.
 */
export function sseFrame(provider: LlmProvider, evt: Record<string, unknown>): string {
  const data = `data: ${JSON.stringify(evt)}\n\n`;
  const type = evt?.['type'];
  if (provider === 'anthropic' && typeof type === 'string' && /^[a-z_]+$/.test(type)) return `event: ${type}\n${data}`;
  return data;
}

/** A STACK notice inside a Bedrock event stream: the type of the `chunk` event it carries, or null for a model event. */
export function bedrockStackNotice(payload: Uint8Array): string | null {
  try {
    const outer = JSON.parse(Buffer.from(payload).toString('utf8')) as { bytes?: unknown };
    if (typeof outer.bytes !== 'string') return null;
    const inner = JSON.parse(Buffer.from(outer.bytes, 'base64').toString('utf8')) as { type?: unknown };
    return typeof inner.type === 'string' && inner.type.startsWith('stack_') ? inner.type : null;
  } catch {
    return null;
  }
}

/**
 * Pass a Bedrock event stream through, a message at a time and byte for byte, leaving out STACK's own notices (each told
 * to `notice`). A message is framed by its total length (the first four bytes, big-endian); its headers and payload are
 * not checked here (STACK checked both CRCs before it sent it, and the client checks them again).
 */
export async function pipeBedrockStream(
  stream: ReadableStream<Uint8Array>,
  write: (bytes: Uint8Array) => void,
  notice: (type: string) => void,
): Promise<void> {
  let pending = Buffer.alloc(0);
  const reader = stream.getReader();
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    pending = Buffer.concat([pending, Buffer.from(value)]);
    while (pending.byteLength >= 12) {
      const total = pending.readUInt32BE(0);
      const headersLength = pending.readUInt32BE(4);
      if (total < 16 || headersLength > total - 16) throw new Error('the Bedrock stream is not an event stream');
      if (pending.byteLength < total) break;
      const message = pending.subarray(0, total);
      const type = bedrockStackNotice(message.subarray(12 + headersLength, total - 4));
      if (type) notice(type);
      else write(Uint8Array.from(message));
      pending = pending.subarray(total);
    }
  }
  if (pending.byteLength > 0) write(Uint8Array.from(pending));
}

export interface GatewayServerOptions {
  providers: Set<LlmProvider>;
  host: string;
  port: number;
  auth: GatewayAuth;
  /** Who the calls are made as, for the notices on stderr. */
  label: string;
  /** Told of every call that ended in a refusal (`--refusal-events`). */
  onRefusal?: (refusal: GatewayRefusal) => void;
}

/** The localhost gateway: provider-native paths in, STACK's /v1/llm/<provider>/* out, with the Passport `auth` gives. */
export function createGatewayServer(options: GatewayServerOptions): Server {
  const { providers, host, port, auth, label, onRefusal } = options;
  return createServer((req, res) => {
    void (async () => {
      const url = new URL(req.url ?? '/', `http://${host}:${port}`);
      if (req.method === 'GET' && url.pathname === '/healthz') {
        const health = auth.health();
        sendJson(res, 200, { ok: !('problem' in health), providers: [...providers], ...health });
        return;
      }
      if (req.method === 'GET' && url.pathname === '/inference-profiles' && providers.has('bedrock')) {
        // Claude Code asks for Bedrock's inference profiles first and goes on without them when refused; the models are pinned.
        sendAwsError(res, 400, 'proxy serve does not list inference profiles: pin the models (ANTHROPIC_MODEL and ANTHROPIC_DEFAULT_*_MODEL).');
        return;
      }
      if (req.method !== 'POST') {
        sendJson(res, 405, { error: { type: 'method_not_allowed', message: 'POST only' } });
        return;
      }
      const route = matchRoute(url.pathname, providers);
      if (!route) {
        sendJson(res, 404, {
          error: {
            type: 'not_found',
            message:
              `No gateway route for ${url.pathname}. Served: ` +
              [...providers].map(servedPath).join(', '),
          },
        });
        return;
      }

      let body: Record<string, unknown>;
      try {
        body = await readJsonBody(req);
      } catch {
        sendJson(res, 400, { error: { type: 'invalid_request', message: 'body must be JSON' } });
        return;
      }

      // Google and Bedrock say whether they stream in the path; the others in the body.
      const isStreaming = route.google
        ? route.google.method === 'streamGenerateContent'
        : route.bedrock
          ? route.bedrock.method === 'invoke-with-response-stream'
          : body['stream'] === true;
      try {
        const token = await auth.token();
        const result = await callGateway(auth.client(token), route, body, token);

        if (isStreaming && route.bedrock) {
          res.writeHead(200, { 'content-type': 'application/vnd.amazon.eventstream' });
          await pipeBedrockStream(result as ReadableStream<Uint8Array>, (bytes) => res.write(bytes), (type) => {
            stderr.write(type === 'stack_leak_blocked'
              ? `  ↳ STACK BLOCKED a leak mid-stream (${label}). The response stops here; content delivered before this point was scanned and clean.\n`
              : `  ↳ STACK notice in a streamed response (${label}): ${type}.\n`);
          });
          res.end();
          return;
        }

        if (isStreaming) {
          // Re-serialize the SDK's parsed provider events as SSE frames.
          // Keeps the client stream byte-faithful to what the tool's SDK
          // expects; STACK's synthetic frames are NOT re-emitted — they go
          // to stderr so the operator sees them without polluting the
          // provider's native protocol.
          //
          // Two synthetic frames exist. `leak_detected` is a notice:
          // the stream completed. `leak_blocked` means STACK refused to
          // forward the next chunk and the stream ENDS THERE, so the tool sees
          // a truncated response with no error of its own — say so plainly, or
          // the operator debugs the wrong thing.
          res.writeHead(200, {
            'content-type': 'text/event-stream',
            'cache-control': 'no-cache',
            connection: 'keep-alive',
          });
          const iterable = result as AsyncIterable<Record<string, unknown>>;
          for await (const evt of iterable) {
            if (evt && evt['type'] === 'leak_detected') {
              stderr.write(`  ↳ STACK flagged a potential leak in a streamed response (${label}).\n`);
              continue;
            }
            if (evt && evt['type'] === 'leak_blocked') {
              stderr.write(
                `  ↳ STACK BLOCKED a leak mid-stream (${label}). The response stops here; ` +
                  'content delivered before this point was scanned and clean.\n',
              );
              continue;
            }
            res.write(sseFrame(route.provider, evt));
          }
          res.end();
          return;
        }

        sendJson(res, 200, result);
      } catch (err) {
        if (res.headersSent) {
          // Mid-stream failure — best we can do is end the stream.
          res.end();
          return;
        }
        sendGatewayError(res, route.provider, err, onRefusal);
      }
    })();
  });
}

/** The path a provider is served at. */
function servedPath(provider: LlmProvider): string {
  if (provider === 'anthropic') return '/v1/messages';
  if (provider === 'google') return '/v1beta/models/{model}:generateContent';
  if (provider === 'bedrock') return '/model/{modelId}/invoke-with-response-stream';
  return '/v1/chat/completions';
}

function listeningBanner(heading: string, lines: string[], host: string, port: number, providers: Set<LlmProvider>, footer: string): string {
  const shownHost = host.includes(':') ? `[${host}]` : host;
  const providerLines = [...providers]
    .map((p) => `    ${p}  →  http://${shownHost}:${port}${servedPath(p)}`)
    .join('\n');
  return (
    `\n  ${heading}\n` +
    `  ───────────────────────────────────────────────────\n\n` +
    lines.map((line) => `  ${line}\n`).join('') +
    `  listening: http://${shownHost}:${port}\n` +
    `  providers:\n${providerLines}\n\n` +
    `  Point your tool at the base URL and use ANY dummy key — the real key\n` +
    `  stays in the STACK vault. Example (Anthropic SDK):\n\n` +
    (providers.has('anthropic')
      ? `    ANTHROPIC_BASE_URL=http://${shownHost}:${port} ANTHROPIC_API_KEY=dummy your-tool\n\n`
      : providers.has('google')
        ? `    GOOGLE_GEMINI_BASE_URL=http://${shownHost}:${port} GEMINI_API_KEY=dummy gemini\n\n`
        : providers.has('bedrock')
          ? `    CLAUDE_CODE_USE_BEDROCK=1 CLAUDE_CODE_SKIP_BEDROCK_AUTH=1 ANTHROPIC_BEDROCK_BASE_URL=http://${shownHost}:${port} AWS_REGION=eu-north-1 claude\n\n`
          : `    OPENAI_BASE_URL=http://${shownHost}:${port}/v1 OPENAI_API_KEY=dummy your-tool\n\n`) +
    `  health: curl http://${shownHost}:${port}/healthz\n` +
    footer
  );
}

const SERVE_USAGE =
  `usage: ${invokeHint('proxy serve --agent <name|id> [--port 8788] [--provider anthropic|openai|openrouter|google] [--host 127.0.0.1] [--mission-ttl 3600]')}\n` +
  `       ${invokeHint('proxy serve --passport-file <path> [--port 8788] [--provider anthropic|openai|openrouter|google] [--host 127.0.0.1] [--refusal-events]')}\n\n` +
  `Runs a localhost endpoint speaking the provider's native API shape.\n` +
  `Point any tool's baseURL at it (dummy key is fine); STACK injects the\n` +
  `real key from the vault and governs + logs the call. No provider key on the box.\n` +
  `--passport-file makes every call with the Passport in that file, read again on each call\n` +
  `(a run's Passport that its runner keeps current); it holds no other STACK credential.\n`;

export async function cmdProxy(args: string[]): Promise<void> {
  const sub = args[0];
  if (sub !== 'serve') {
    stderr.write(
      `error: unknown proxy subcommand "${sub ?? ''}". Use: ${invokeHint('proxy serve --agent <name|id>')}\n`,
    );
    process.exit(2);
  }
  const rest = args.slice(1);

  const agentRef = takeFlag(rest, '--agent');
  const passportFileFlag = takeFlag(rest, '--passport-file');

  const portFlag = takeFlag(rest, '--port');
  const port = typeof portFlag === 'string' ? Number.parseInt(portFlag, 10) : DEFAULT_PORT;
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    stderr.write(`error: --port must be an integer 1-65535 (got "${String(portFlag)}").\n`);
    process.exit(2);
  }

  const hostFlag = takeFlag(rest, '--host');
  const host = typeof hostFlag === 'string' ? hostFlag : DEFAULT_HOST;

  const missionTtlFlag = takeFlag(rest, '--mission-ttl');
  const refusalEventsAt = rest.indexOf('--refusal-events');
  const refusalEvents = refusalEventsAt !== -1;
  if (refusalEvents) rest.splice(refusalEventsAt, 1);
  if (refusalEvents && passportFileFlag === undefined) {
    stderr.write('error: --refusal-events goes with --passport-file.\n');
    process.exit(2);
  }

  // --provider may be repeated or comma-separated; defaults to anthropic +
  // openai (openrouter shares openai's path, so it's opt-in to avoid an
  // ambiguous /chat/completions route).
  const providerFlags: string[] = [];
  for (;;) {
    const p = takeFlag(rest, '--provider');
    if (typeof p !== 'string') break;
    providerFlags.push(...p.split(',').map((s) => s.trim()).filter(Boolean));
  }
  let providers: Set<LlmProvider>;
  if (providerFlags.length === 0) {
    providers = new Set<LlmProvider>(['anthropic', 'openai']);
  } else {
    for (const p of providerFlags) {
      if (!ALL_PROVIDERS.includes(p as LlmProvider)) {
        stderr.write(`error: --provider must be one of: ${LLM_PROVIDERS.join(', ')} (got "${p}").\n`);
        process.exit(2);
      }
    }
    providers = new Set(providerFlags as LlmProvider[]);
    if (providers.has('openai') && providers.has('openrouter')) {
      stderr.write(
        `error: openai and openrouter both use the /chat/completions path and cannot be served together.\n` +
          `Run one shim per provider on different ports.\n`,
      );
      process.exit(2);
    }
  }

  const baseUrl = env['STACK_API_URL'] ?? 'https://api.getstack.run';

  if (passportFileFlag !== undefined) {
    const checked = passportFileServeConfig(passportFileFlag, { host, agent: agentRef, missionTtl: missionTtlFlag }, env);
    if (!checked.ok) {
      stderr.write(`error: ${checked.message}\n\n${SERVE_USAGE}`);
      process.exit(2);
    }
    await servePassportFile(checked.config, { port, providers, baseUrl, refusalEvents });
    return;
  }

  if (typeof agentRef !== 'string' || !agentRef) {
    stderr.write(SERVE_USAGE);
    process.exit(2);
  }

  const missionTtl =
    typeof missionTtlFlag === 'string' ? Number(missionTtlFlag) : DEFAULT_MISSION_TTL_SECONDS;
  if (
    missionTtlFlag === true ||
    !Number.isInteger(missionTtl) ||
    missionTtl < MIN_MISSION_TTL_SECONDS
  ) {
    stderr.write(
      `error: --mission-ttl must be a whole number of seconds, at least ${MIN_MISSION_TTL_SECONDS} ` +
        `(got "${String(missionTtlFlag)}").\n`,
    );
    process.exit(2);
  }

  // Resolve --agent to an agt_* id + its key_mode via the operator-auth
  // path (STACK_API_KEY or ~/.stack/credentials.json from `auth login`).
  const opStack = new Stack({ baseUrl });
  let agentId: string;
  let keyMode: string;
  try {
    if (agentRef.startsWith('agt_')) {
      const a = (await opStack.agents.get(agentRef)) as { id: string; key_mode?: string };
      agentId = a.id;
      keyMode = a.key_mode ?? 'stack_managed';
    } else {
      const list = (await opStack.agents.list()) as Array<{ id: string; name: string; status?: string; key_mode?: string }>;
      const match = findAgentByName(list, agentRef);
      if (!match) {
        stderr.write(
          `error: no agent named "${agentRef}" on this operator.\n` +
            `Register one for a bot that just runs:\n` +
            `  ${invokeHint(`agent register ${agentRef} --profile proxied-llm-bot`)}\n`,
        );
        process.exit(1);
      }
      agentId = match.id;
      keyMode = match.key_mode ?? 'stack_managed';
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    stderr.write(
      `error: could not resolve agent "${agentRef}" (${msg}).\n` +
        `Sign in first: ${invokeHint('auth login')}.\n`,
    );
    process.exit(1);
  }

  // Pick the auth model by the agent's signing model:
  //
  //   stack_managed (default + the proxied-llm-bot preset): the agent has
  //     NO on-box keypair — STACK signs its claims server-side. The shim
  //     authenticates as the OPERATOR (the same STACK_API_KEY / session
  //     that resolved the agent) and issues agent-scoped passports. The
  //     operator credential is what sits on the box. The PROVIDER key
  //     still never leaves the vault.
  //
  //   customer_managed: the agent owns an on-box Ed25519 keypair (via
  //     `agent enroll`). Agent-runtime mode signs each call with a fresh
  //     60s agent JWT; only the scoped agent key is on the box — no
  //     operator-wide credential. Strongest "no key on the box" posture.
  //
  // Both keep the provider key in the vault; they differ in WHICH STACK
  // credential is on the box.
  const stack =
    keyMode === 'customer_managed' ? new Stack({ agent_id: agentId, baseUrl }) : new Stack({ baseUrl });
  if (keyMode === 'customer_managed') {
    stdout.write(`  auth: on-box agent keypair (customer_managed) — only a scoped agent key on this box\n`);
  } else {
    stdout.write(
      `  auth: operator credential (stack_managed agent). For a box that holds only a\n` +
        `        scoped agent key instead, use a customer_managed agent (agent enroll).\n`,
    );
  }

  // One Mission lease for the shim's lifetime (see MissionLease above).
  // Passport scopes omitted → all of the agent's granted scopes; the agent
  // must be granted the provider(s) it will call, and those grants must
  // cover the Mission's intent_services. accountability comes from the
  // AGENT record (a proxied-llm-bot agent is `logged`, so the approval
  // gate is skipped and the first call just works). The passport intent
  // defaults to the Mission's summary + services. A customer_managed
  // agent opens the Mission for itself with its own agent JWT.
  const providerList = [...providers];
  const startBody = proxyMissionStartBody(agentId, providerList, missionTtl);
  let lease: MissionLease;
  try {
    lease = await MissionLease.open({
      start: async () =>
        (await stack.missions.start(startBody as never)) as unknown as MissionStartResult,
      refresh: (token) => stack.passports.refresh(token),
      get: async (missionId) => {
        const m = await stack.missions.get(missionId);
        return { revoked_at: m.revoked_at ?? null };
      },
      complete: (missionId) => stack.missions.complete(missionId),
      log: (line) => { stderr.write(line); },
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    const enrollmentHint =
      keyMode === 'customer_managed'
        ? ` If the local agent key is missing, run ${invokeHint(`agent enroll ${agentId}`)}.`
        : '';
    stderr.write(
      `error: could not open a Mission and issue its passport for ${agentId} (${msg}).\n` +
        `Check that you are signed in (${invokeHint('auth login')}) and that the agent is not blocked.` +
        `${enrollmentHint}\n`,
    );
    process.exit(1);
  }

  const server = createGatewayServer({
    providers,
    host,
    port,
    label: `agent ${agentId}`,
    auth: {
      token: () => lease.getToken(),
      client: () => stack,
      health: () => ({
        agent_id: agentId,
        mission_id: lease.currentMissionId,
        mission_expires_at: lease.missionExpiresAt.toISOString(),
        passport_expires_at: lease.passportExpiresAt.toISOString(),
      }),
    },
  });

  if (!LOOPBACK_HOSTS.has(host)) {
    stderr.write(
      `\n  ⚠ WARNING: binding ${host} (not loopback). Anyone who can reach ${host}:${port}\n` +
        `    can make governed LLM calls as agent ${agentId}. This is still bounded by the\n` +
        `    agent's grants and rejected on its next STACK-verified call after revocation,\n` +
        `    but it is no longer localhost-only.\n`,
    );
  }

  server.listen(port, host, () => {
    stdout.write(
      listeningBanner(
        'STACK proxy serve — governed LLM gateway on the box',
        [`agent:     ${agentId}`, `mission:   ${lease.currentMissionId} (a new one opens before it expires)`],
        host,
        port,
        providers,
        `  Ctrl-C to stop (completes the Mission). Revoking the agent or the Mission\n` +
          `  rejects its next STACK-verified call.\n\n`,
      ),
    );
  });

  server.on('error', (err) => {
    const e = err as NodeJS.ErrnoException;
    if (e.code === 'EADDRINUSE') {
      stderr.write(`error: port ${port} is already in use. Pass --port <n> to pick another.\n`);
    } else {
      stderr.write(`error: server failed: ${e.message}\n`);
    }
    void lease.close().finally(() => process.exit(1));
  });

  // Clean shutdown: stop accepting calls, then complete the Mission so its
  // passport is revoked now rather than staying live until expiry.
  const shutdown = (signal: string): void => {
    stdout.write(`\n  ${signal}: completing Mission ${lease.currentMissionId} and stopping.\n`);
    server.close();
    void lease.close().finally(() => process.exit(0));
  };
  process.once('SIGINT', () => shutdown('SIGINT'));
  process.once('SIGTERM', () => shutdown('SIGTERM'));
}

/**
 * `proxy serve --passport-file`: the gateway with the Passport in a file. The file must hold a usable Passport when it
 * starts; after that a file that cannot be used answers each call 503 until the runner writes a good one again. On a
 * signal it stops serving and leaves the Passport and its Mission alone: they are the runner's.
 */
async function servePassportFile(
  config: PassportFileServeConfig,
  options: { port: number; providers: Set<LlmProvider>; baseUrl: string; refusalEvents?: boolean },
): Promise<void> {
  const { port, providers, baseUrl, refusalEvents } = options;
  const { passportFile, host } = config;
  let first: ReturnType<typeof readPassportFile>;
  try {
    first = readPassportFile(passportFile);
  } catch (err) {
    stderr.write(`error: ${err instanceof Error ? err.message : String(err)}.\n`);
    process.exit(1);
  }
  const server = createGatewayServer({
    providers,
    host,
    port,
    label: 'the run Passport',
    auth: new PassportFileAuth(passportFile, baseUrl),
    ...(refusalEvents ? { onRefusal: (refusal: GatewayRefusal) => void stdout.write(refusalEventLine(refusal)) } : {}),
  });
  server.listen(port, host, () => {
    stdout.write(
      listeningBanner(
        'STACK proxy serve — governed LLM gateway with a run Passport',
        [
          `passport:  read from ${passportFile} on every call` +
            (first.expiresAt ? ` (now valid to ${first.expiresAt.toISOString()})` : ''),
          'auth:      that Passport only; no Mission of its own, no other STACK credential',
        ],
        host,
        port,
        providers,
        `  Ctrl-C to stop. The Passport and its Mission are left to whoever wrote the file.\n\n`,
      ),
    );
  });
  server.on('error', (err) => {
    const e = err as NodeJS.ErrnoException;
    stderr.write(
      e.code === 'EADDRINUSE'
        ? `error: port ${port} is already in use. Pass --port <n> to pick another.\n`
        : `error: server failed: ${e.message}\n`,
    );
    process.exit(1);
  });
  const shutdown = (signal: string): void => {
    stdout.write(`\n  ${signal}: stopping.\n`);
    server.close();
    process.exit(0);
  };
  process.once('SIGINT', () => shutdown('SIGINT'));
  process.once('SIGTERM', () => shutdown('SIGTERM'));
}

// Allow `proxy-serve.ts` to be a standalone entry if ever spawned directly,
// though the canonical path is the `proxy` verb in index.ts.
if (import.meta.url === `file://${argv[1]}`) {
  void cmdProxy(argv.slice(2));
}
