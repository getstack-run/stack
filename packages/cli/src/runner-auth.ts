import { spawnSync } from 'node:child_process';
import { createPrivateKey, randomBytes, sign, type KeyObject } from 'node:crypto';
import { readFileSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { invokeHint } from './auth.js';

// How `runner` signs in: with the agent's own Ed25519 key file and nothing else.
//
// Security decision (fail closed): the runner never reads an operator API key, the `auth login` sign-in or any other
// credential. It refuses to start when STACK_API_KEY is set or a credential is given on its command line, and it never
// enrolls a key (enrolling needs an operator's sign-in): a missing, unreadable or foreign key file stops it. Every request
// carries a fresh 60-second agent JWT signed with the key, the same token the SDK's agent-runtime mode sends, plus the
// agent's Passport in `X-Passport-Token` where the route acts under a Mission.

const AGENT_JWT_TTL_SECONDS = 60;
const AGENT_JWT_ISSUER = 'stack-sdk';
const AGENT_JWT_AUDIENCE = 'stack:agent';
const REQUEST_TIMEOUT_MS = 30_000;

export const AGENT_ID_PATTERN = /^agt_[A-Za-z0-9_-]{1,124}$/;

/** Flags that would put a credential on the runner's command line. */
const CREDENTIAL_FLAGS = ['--api-key', '--key', '--private-key', '--token', '--passport', '--passport-token', '--passport-stdin', '--secret-stdin', '--key-stdin'];

export class RunnerAuthError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'RunnerAuthError';
  }
}

export interface AgentKey {
  readonly agentId: string;
  readonly privateKey: KeyObject;
}

export function agentKeyPath(agentId: string, home: string = homedir()): string {
  return join(home, '.stack', 'agents', `${agentId}.json`);
}

/** Refuses an operator credential in the runner's environment or a credential on its command line. */
export function refuseOtherCredentials(env: Record<string, string | undefined>, argv: readonly string[]): void {
  if (env['STACK_API_KEY']) {
    throw new RunnerAuthError(
      "STACK_API_KEY is set. The runner signs in only with the agent's own key and does not run beside an operator key: unset STACK_API_KEY for the runner.",
    );
  }
  const given = argv.find((arg) => CREDENTIAL_FLAGS.includes(arg.split('=')[0] ?? arg));
  if (given) {
    throw new RunnerAuthError(`The runner takes no credential on its command line (${given.split('=')[0]}). It signs in with the agent's own key file only.`);
  }
}

interface StoredKeyFile {
  agent_id?: unknown;
  privateKey?: { kty?: unknown; crv?: unknown; x?: unknown; d?: unknown };
}

/**
 * The agent's key, read from ~/.stack/agents/<agent-id>.json. Refused when the file is missing, belongs to another
 * agent, is not an Ed25519 private key, or (outside Windows) can be read by anyone but its owner.
 */
export function loadAgentKey(agentId: string, options: { home?: string; platform?: NodeJS.Platform } = {}): AgentKey {
  if (!AGENT_ID_PATTERN.test(agentId)) throw new RunnerAuthError('Invalid input: --agent takes the agent id (agt_...)');
  const path = agentKeyPath(agentId, options.home);
  let mode: number;
  try {
    const stats = statSync(path);
    if (!stats.isFile()) throw new Error('not a file');
    mode = stats.mode;
  } catch {
    throw new RunnerAuthError(
      `This machine has no key for ${agentId} (${path}). The runner signs in only with the agent's own key: enroll the agent on this machine first with \`${invokeHint(`agent enroll ${agentId}`)}\`.`,
    );
  }
  if ((options.platform ?? process.platform) !== 'win32' && (mode & 0o077) !== 0) {
    throw new RunnerAuthError(`${path} can be read by other users of this machine. Make it private first: chmod 600 ${path}`);
  }
  let stored: StoredKeyFile;
  try {
    stored = JSON.parse(readFileSync(path, 'utf8')) as StoredKeyFile;
  } catch {
    throw new RunnerAuthError(`${path} is not a key file the CLI or the SDK wrote. Enroll the agent again on this machine.`);
  }
  if (stored.agent_id !== agentId) throw new RunnerAuthError(`${path} holds the key of another agent. Enroll ${agentId} again on this machine.`);
  const jwk = stored.privateKey;
  if (!jwk || jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519' || typeof jwk.x !== 'string' || typeof jwk.d !== 'string') {
    throw new RunnerAuthError(`${path} holds no Ed25519 private key. Enroll the agent again on this machine.`);
  }
  try {
    return { agentId, privateKey: createPrivateKey({ key: { kty: 'OKP', crv: 'Ed25519', x: jwk.x, d: jwk.d }, format: 'jwk' }) };
  } catch {
    throw new RunnerAuthError(`${path} holds a key that cannot be read. Enroll the agent again on this machine.`);
  }
}

const base64url = (value: string | Buffer): string => Buffer.from(value).toString('base64url');

/** A 60-second agent JWT: what the SDK's agent-runtime mode signs for each request. */
export function agentJwt(key: AgentKey, nowSeconds: number = Math.floor(Date.now() / 1000)): string {
  const header = base64url(JSON.stringify({ alg: 'EdDSA' }));
  const payload = base64url(
    JSON.stringify({
      iss: AGENT_JWT_ISSUER,
      sub: key.agentId,
      aud: AGENT_JWT_AUDIENCE,
      iat: nowSeconds,
      nbf: nowSeconds,
      exp: nowSeconds + AGENT_JWT_TTL_SECONDS,
      jti: `aj_${randomBytes(16).toString('base64url')}`,
    }),
  );
  const signature = sign(null, Buffer.from(`${header}.${payload}`), key.privateKey).toString('base64url');
  return `${header}.${payload}.${signature}`;
}

export type RunnerMethod = 'GET' | 'POST' | 'PUT' | 'DELETE';

export interface RunnerCallOptions {
  body?: unknown;
  query?: Record<string, string | number | undefined>;
  /** The Passport the call acts under, sent as `X-Passport-Token`. */
  passport?: string;
  /** A person's approval of this exact request, sent as `X-Governance-Approval` on its retry. */
  approval?: string;
}

/** The runner's requests to STACK. Every call is signed with the agent's key. */
export interface RunnerApi {
  call<T = unknown>(method: RunnerMethod, path: string, options?: RunnerCallOptions): Promise<T>;
  /**
   * One call that blocks until it is answered or `timeoutMs` has passed, for a runner about to exit at once (a second signal).
   * Answers whether STACK accepted it. Best effort.
   */
  callSync?(method: RunnerMethod, path: string, options: RunnerCallOptions, timeoutMs: number): boolean;
}

/**
 * The runner stops for good and starts again only after a person looked: one of its Passports was revoked, or one expired so
 * long ago that STACK no longer says whether it was revoked. A new Passport is never issued behind a person's back.
 */
export class RunnerHaltError extends Error {
  constructor(
    readonly reason: 'revoked' | 'unchecked',
    message: string,
  ) {
    super(message);
    this.name = 'RunnerHaltError';
  }
}

/** The script a blocking call runs in a child process: the request comes on its stdin, so nothing of it is on a command line. */
const SYNC_CALL_SCRIPT =
  "let d='';process.stdin.on('data',(c)=>{d+=c;}).on('end',async()=>{try{const r=JSON.parse(d);" +
  'const a=await fetch(r.url,{method:r.method,headers:r.headers,body:r.body,signal:AbortSignal.timeout(r.ms)});' +
  'process.exit(a.ok?0:1);}catch{process.exit(1);}});';

export class RunnerApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string | undefined,
    message: string,
    /** STACK's `details`, such as the approval id of a request that waits for a person. */
    readonly details: Record<string, unknown> = {},
  ) {
    super(message);
    this.name = 'RunnerApiError';
  }
}

export function agentApi(key: AgentKey, baseUrl: string, fetchImpl: typeof fetch = fetch): RunnerApi {
  const base = baseUrl.replace(/\/$/, '');
  const request = (path: string, options: RunnerCallOptions): { url: URL; headers: Record<string, string>; body: string | undefined } => {
    const url = new URL(`${base}${path}`);
    for (const [name, value] of Object.entries(options.query ?? {})) {
      if (value !== undefined && value !== '') url.searchParams.set(name, String(value));
    }
    const headers: Record<string, string> = { Authorization: `Bearer ${agentJwt(key)}`, Accept: 'application/json' };
    if (options.passport) headers['X-Passport-Token'] = options.passport;
    if (options.approval) headers['X-Governance-Approval'] = options.approval;
    let body: string | undefined;
    if (options.body !== undefined) {
      headers['Content-Type'] = 'application/json';
      body = JSON.stringify(options.body);
    }
    return { url, headers, body };
  };
  return {
    callSync(method: RunnerMethod, path: string, options: RunnerCallOptions, timeoutMs: number): boolean {
      const { url, headers, body } = request(path, options);
      // The headers carry the agent JWT and the Passport: they go to the child on stdin, never in its arguments or environment.
      const child = spawnSync(process.execPath, ['-e', SYNC_CALL_SCRIPT], {
        input: JSON.stringify({ url: url.toString(), method, headers, body, ms: timeoutMs }),
        timeout: timeoutMs + 1_000,
        stdio: ['pipe', 'ignore', 'ignore'],
        env: { PATH: process.env['PATH'] ?? '', ...(process.env['SystemRoot'] ? { SystemRoot: process.env['SystemRoot'] } : {}) },
        windowsHide: true,
      });
      return child.status === 0;
    },
    async call<T>(method: RunnerMethod, path: string, options: RunnerCallOptions = {}): Promise<T> {
      const { url, headers, body } = request(path, options);
      const response = await fetchImpl(url.toString(), { method, headers, body, signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS) });
      if (response.status === 204) return undefined as T;
      const text = await response.text();
      let data: unknown;
      try {
        data = text ? JSON.parse(text) : undefined;
      } catch {
        data = undefined;
      }
      if (!response.ok) {
        const error = (data as { error?: { code?: unknown; message?: unknown; details?: unknown } } | undefined)?.error;
        const details = error?.details;
        throw new RunnerApiError(
          response.status,
          typeof error?.code === 'string' ? error.code : undefined,
          typeof error?.message === 'string' ? error.message : `HTTP ${response.status}`,
          details && typeof details === 'object' && !Array.isArray(details) ? (details as Record<string, unknown>) : {},
        );
      }
      return data as T;
    },
  };
}

// ─── Passports ──────────────────────────────────────────────────────

interface IssuedPassport {
  token: string;
  jti: string;
  expires_at: string;
}

interface MissionStart {
  mission_id: string;
  expires_at: string;
  passport: IssuedPassport;
}

/** Refresh a Passport this long before it expires, or a quarter of its life when that is shorter. */
const REFRESH_GRACE_MS = 2 * 60_000;
/** After a refresh that failed while the Passport is still valid, wait this long before the next try. */
const REFRESH_RETRY_MS = 15_000;
/** The longest wait before refreshing again a fresh Passport that is already inside its grace (STACK issued a short one). */
const REFRESH_BACKOFF_MAX_MS = 30_000;
/** Open the next Mission this long before the current one expires. */
const ROTATE_GRACE_MS = 5 * 60_000;
/** The longest Passport STACK issues. */
const PASSPORT_TTL_SECONDS = 3600;

/**
 * Where an agent's Passports come from. An agent with an open account acts under its account's own Mission (STACK
 * refuses a change the agent asks for on its account under any other), so its Passports are issued for that Mission and
 * revoked when done. Any other agent opens a Mission of its own, which is completed when done (that revokes its Passport).
 */
export type PassportPlan = { kind: 'account_mission'; missionId: string } | { kind: 'own_mission' };

/** The account Mission of the agent's open account, if it has one: read with the agent's key, no Passport needed. */
export async function passportPlanFor(api: RunnerApi, agentId: string): Promise<PassportPlan> {
  const answer = await api.call<unknown>('GET', '/v1/accounts');
  const list = Array.isArray(answer) ? answer : ((answer as { accounts?: unknown } | undefined)?.accounts ?? []);
  const open = (list as Array<{ agent_id?: unknown; status?: unknown; mission_id?: unknown }>).find(
    (account) => account.agent_id === agentId && account.status === 'open' && typeof account.mission_id === 'string',
  );
  return open ? { kind: 'account_mission', missionId: open.mission_id as string } : { kind: 'own_mission' };
}

/** What a Passport is opened for. `scopes` narrows it to those connections (STACK only ever narrows); absent: every grant. */
export interface PassportPurpose {
  summary: string;
  missionSeconds: number;
  scopes?: Array<{ service_connection_id: string; scopes: string[] }>;
}

/**
 * A Passport the runner keeps valid: refreshed before it expires, its own Mission replaced before that expires. The refresh starts a
 * quarter of the Passport's life before its end (two minutes at most), and a Passport that comes back already that close to its end is
 * not refreshed again at once, so a short Passport never turns into a loop of refreshes. A refresh that fails while the Passport is still
 * valid is tried again 15 seconds later.
 *
 * Security decision (fail closed): a new Passport is issued from the agent's key only for one that is known not to be revoked. A Mission
 * of its own is replaced only after STACK verified the current Passport. A Passport STACK calls revoked is replaced only when its own
 * Mission reads `terminal_state: completed_successful` with no `revoked_at` (completing a Mission ends its Passports, and a run's
 * command may complete its own; nobody revoked anything); any other revoked Passport halts, a Mission ended by a cap included. A refresh STACK answers PASSPORT_REVOKED in that case, or PASSPORT_EXPIRED
 * (an expired Passport past STACK's refresh window, which STACK answers before it looks at revocation, so nothing tells whether it was
 * revoked), halts the runner with a RunnerHaltError, and `onHalt` hears it first. Any other failure of an expired Passport's refresh is
 * thrown and tried again 15 seconds later; the expired Passport is not replaced meanwhile.
 */
export class HeldPassport {
  private current: IssuedPassport;
  private issuedAtMs: number;
  private notBeforeMs = 0;
  private missionId: string | null;
  private missionExpiresMs: number;
  private pending: Promise<void> | null = null;
  private closed = false;

  private constructor(
    private readonly api: RunnerApi,
    private readonly agentId: string,
    private readonly plan: PassportPlan,
    private readonly purpose: PassportPurpose,
    private readonly now: () => number,
    private readonly onHalt: ((error: RunnerHaltError) => void) | undefined,
    opened: { passport: IssuedPassport; missionId: string | null; missionExpiresMs: number },
  ) {
    this.current = opened.passport;
    this.issuedAtMs = now();
    this.missionId = opened.missionId;
    this.missionExpiresMs = opened.missionExpiresMs;
  }

  /** How long before the current Passport's end it is refreshed: a quarter of its life, two minutes at most, a second at least. */
  private get graceMs(): number {
    const life = Date.parse(this.current.expires_at) - this.issuedAtMs;
    return Math.max(1_000, Math.min(REFRESH_GRACE_MS, Math.floor(life / 4)));
  }

  private adopt(passport: IssuedPassport, at: number): void {
    this.current = passport;
    this.issuedAtMs = at;
    const left = Date.parse(passport.expires_at) - at;
    // A Passport that is already inside its grace is not refreshed again before this.
    this.notBeforeMs = left <= this.graceMs ? at + Math.min(REFRESH_BACKOFF_MAX_MS, Math.max(1_000, Math.floor(left / 4))) : 0;
  }

  static async open(
    api: RunnerApi,
    agentId: string,
    plan: PassportPlan,
    purpose: PassportPurpose,
    now: () => number = Date.now,
    onHalt?: (error: RunnerHaltError) => void,
  ): Promise<HeldPassport> {
    return new HeldPassport(api, agentId, plan, purpose, now, onHalt, await HeldPassport.issue(api, agentId, plan, purpose));
  }

  private static async issue(
    api: RunnerApi,
    agentId: string,
    plan: PassportPlan,
    purpose: PassportPurpose,
  ): Promise<{ passport: IssuedPassport; missionId: string | null; missionExpiresMs: number }> {
    if (plan.kind === 'account_mission') {
      const passport = await api.call<IssuedPassport>('POST', '/v1/passports/issue', {
        body: { agent_id: agentId, mission_ids: [plan.missionId], ttl_seconds: PASSPORT_TTL_SECONDS, intent: { summary: purpose.summary, services: [] }, ...(purpose.scopes ? { scopes: purpose.scopes } : {}) },
      });
      return { passport, missionId: null, missionExpiresMs: Number.POSITIVE_INFINITY };
    }
    const started = await api.call<MissionStart>('POST', '/v1/missions/start', {
      body: {
        agent_id: agentId,
        mission: { intent_summary: purpose.summary, expires_in_seconds: purpose.missionSeconds },
        passport: { ttl_seconds: PASSPORT_TTL_SECONDS, ...(purpose.scopes ? { scopes: purpose.scopes } : {}) },
      },
    });
    return { passport: started.passport, missionId: started.mission_id, missionExpiresMs: Date.parse(started.expires_at) };
  }

  /** The id of the Passport now in use. */
  get jti(): string {
    return this.current.jti;
  }

  /** The Passport now in use, as it is (no refresh): for a last call on the way out. Null once given back. */
  get currentToken(): string | null {
    return this.closed ? null : this.current.token;
  }

  private halt(reason: RunnerHaltError['reason'], message: string): RunnerHaltError {
    const error = new RunnerHaltError(reason, message);
    this.onHalt?.(error);
    return error;
  }

  /** A valid Passport, refreshed when it is near its end. */
  async token(): Promise<string> {
    for (;;) {
      if (this.closed) throw new Error('The Passport was given back.');
      if (this.pending) {
        await this.pending;
        continue;
      }
      const now = this.now();
      if (this.missionId !== null && this.missionExpiresMs - now <= ROTATE_GRACE_MS) {
        this.pending = this.rotate().finally(() => {
          this.pending = null;
        });
        continue;
      }
      const left = Date.parse(this.current.expires_at) - now;
      // The back-off holds even for a Passport that looks expired: a clock ahead of STACK's would otherwise refresh without end.
      if (left <= this.graceMs && now >= this.notBeforeMs) {
        const before = this.current.jti;
        this.pending = this.refresh().finally(() => {
          this.pending = null;
        });
        await this.pending;
        // A refresh that failed while the Passport is still valid leaves it in use until the next try.
        if (this.current.jti === before) return this.current.token;
        continue;
      }
      return this.current.token;
    }
  }

  private async refresh(): Promise<void> {
    const at = this.now();
    try {
      const next = await this.api.call<IssuedPassport>('POST', '/v1/passports/refresh', { body: { token: this.current.token, ttl_seconds: PASSPORT_TTL_SECONDS } });
      this.adopt(next, at);
    } catch (error) {
      // Revoked by a person: never replaced behind their back. Ended with its own completed Mission: replaced.
      if (error instanceof RunnerApiError && error.code === 'PASSPORT_REVOKED') {
        await this.handleRevoked();
        return;
      }
      if (Date.parse(this.current.expires_at) > this.now()) {
        this.notBeforeMs = this.now() + REFRESH_RETRY_MS;
        return;
      }
      if (error instanceof RunnerApiError && error.code === 'PASSPORT_EXPIRED') {
        throw this.halt(
          'unchecked',
          "A Passport of the runner expired longer ago than STACK renews one, and nothing STACK answers an agent says whether it was revoked meanwhile, so the runner does not issue a new one on its own.",
        );
      }
      this.notBeforeMs = this.now() + REFRESH_RETRY_MS;
      throw error;
    }
  }

  /**
   * Before a new Mission replaces the current one: the current Passport must still be live and not revoked. Answers whether it was
   * already replaced on the way (it ended with its own completed Mission, or its refresh gave a new one).
   */
  private async checkNotRevoked(): Promise<boolean> {
    const before = this.current.jti;
    if (Date.parse(this.current.expires_at) <= this.now()) {
      await this.refresh();
      if (this.current.jti === before) throw new Error('The Passport could not be renewed yet.');
      return true;
    }
    try {
      await this.api.call('POST', '/v1/passports/verify', { body: { token: this.current.token } });
      return false;
    } catch (error) {
      if (error instanceof RunnerApiError && error.code === 'PASSPORT_REVOKED') {
        await this.handleRevoked();
        return true;
      }
      throw error;
    }
  }

  /**
   * STACK called a Passport of the runner revoked, on a call made with it (`token`). Replaced when its own Mission was completed;
   * any other halts. A Passport already replaced meanwhile is left alone.
   */
  async afterRevoked(token: string): Promise<void> {
    if (this.closed || token !== this.current.token) return;
    if (this.pending) {
      await this.pending.catch(() => undefined);
      return;
    }
    this.pending = this.handleRevoked().finally(() => {
      this.pending = null;
    });
    await this.pending;
  }

  private async handleRevoked(): Promise<void> {
    if (this.missionId !== null) {
      let completed: boolean;
      try {
        const mission = await this.api.call<{ terminal_state?: unknown; revoked_at?: unknown }>('GET', `/v1/missions/${encodeURIComponent(this.missionId)}`);
        completed = mission?.terminal_state === 'completed_successful' && mission.revoked_at === null;
      } catch {
        // Unread: not known to be completed, so a halt.
        completed = false;
      }
      if (completed) {
        // Its own Mission was completed (by the run's command, for one): a new Mission and Passport, the old Mission left as it is.
        const at = this.now();
        const next = await HeldPassport.issue(this.api, this.agentId, this.plan, this.purpose);
        this.adopt(next.passport, at);
        this.missionId = next.missionId;
        this.missionExpiresMs = next.missionExpiresMs;
        return;
      }
    }
    throw this.halt('revoked', 'STACK says a Passport of the runner was revoked.');
  }

  private async rotate(): Promise<void> {
    if (await this.checkNotRevoked()) return;
    const previous = this.missionId;
    const at = this.now();
    const next = await HeldPassport.issue(this.api, this.agentId, this.plan, this.purpose);
    this.adopt(next.passport, at);
    this.missionId = next.missionId;
    this.missionExpiresMs = next.missionExpiresMs;
    if (previous) await this.api.call('POST', `/v1/missions/${encodeURIComponent(previous)}/complete`, { body: {} }).catch(() => undefined);
  }

  /** Gives the Passport back: its own Mission is completed, a Passport on the account's Mission is revoked. Idempotent. */
  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    if (this.pending) await this.pending.catch(() => undefined);
    if (this.missionId !== null) {
      await this.api.call('POST', `/v1/missions/${encodeURIComponent(this.missionId)}/complete`, { body: {} });
    } else {
      await this.api.call('POST', '/v1/passports/revoke', { body: { jti: this.current.jti, reason: 'runner: done with this Passport' } });
    }
  }
}
