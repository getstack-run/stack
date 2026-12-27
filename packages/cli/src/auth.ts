// CLI auth — Device Authorization Grant (RFC 8628).
//
// auth login → DCR-register a client (first run only), kick off
//   the device flow, print user_code + URL, open the browser, poll the
//   token endpoint, persist refresh_token to ~/.stack/credentials.json.
//   A run that ends before the approval leaves the code behind, and the
//   next one goes on with it (pending-sign-in.ts).
// auth status → read credentials, exchange refresh → access,
//   call /v1/operators/me, print operator + scope.
// auth logout → revoke refresh, delete credentials file.
//
// No native deps. Refresh tokens live in a file with mode 0600. macOS
// Keychain / Windows Credential Manager / libsecret integration is a
// follow-up — an earlier change closes the file-on-disk threat with passkey-rooted
// retrieval. Until then this matches the storage model of `aws cli`,
// `gcloud`, etc.

import { stdout, stderr, env, platform } from 'node:process';
import { exit, isCliExit } from './exit.js';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { unlink } from 'node:fs/promises';
import { beginRenewal, finishRenewal, readCredentialsFile, withCredentialsLock, writeCredentialsFile } from '@getstackrun/sdk/credentials-file';
import { fetchWithTimeout } from '@getstackrun/sdk/timeout';
import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { clearPendingSignIn, readPendingSignIn, writePendingSignIn, type PendingSignIn, type SignInRequest } from './pending-sign-in.js';

const API_URL = env['STACK_API_URL'] ?? 'https://api.getstack.run';
const RESOURCE = env['STACK_OAUTH_RESOURCE'] ?? `${API_URL}`;

// Default login scope: the same scopes, in the same order, as the default an
// MCP client requests for /mcp (OAUTH_MCP_DEFAULT_SCOPES in @stack/shared), so
// a person signed in from the CLI can do what a person signed in from a chat
// can. The scopes that stay explicit grants even when the CLI has a command for
// them are team mutation, raw credential retrieval, payout writes,
// OAuth-app/CMEK administration, authority and identity mutation, skill
// publishing, partner administration and platform admin. An operator can
// request an exact broader or narrower set for a deliberate session with
// STACK_OAUTH_SCOPE. Kept as a literal because the published CLI intentionally
// has no @stack/shared runtime dependency; auth.test.ts fails when this list
// and the shared one differ.
export const CLI_DEFAULT_OAUTH_SCOPES = [
  'account:read', 'account:write',
  'team:read',
  'passports:read', 'passports:write',
  'agents:read', 'agents:write',
  'accounts:read', 'accounts:write', 'accounts:act', 'accounts:manage',
  'services:read', 'services:write', 'services:connect',
  'inbound-webhooks:read', 'inbound-webhooks:write',
  'proxy:read', 'proxy:write',
  'audit:read',
  'billing:read', 'billing:write',
  'identity:read',
  'authority:read',
  'governance:read', 'governance:write', 'governance:decide',
  'intents:read', 'intents:write',
  'missions:read', 'missions:write',
  'reviews:read', 'reviews:write',
  'evidence:read', 'evidence:write',
  'dropoffs:read', 'dropoffs:write',
  'skills:read', 'skills:write', 'skills:invoke',
  'notifications:read', 'notifications:write',
  'security-events:read', 'security-events:write',
  'llm:read', 'llm:invoke',
  'scan:read', 'scan:write',
  'detectors:read', 'detectors:write',
  'pii:read', 'pii:write',
  'partner:read',
] as const;
export const DEFAULT_SCOPE = CLI_DEFAULT_OAUTH_SCOPES.join(' ');

// The scope the CLI requests at login. STACK_OAUTH_SCOPE overrides the
// least-privilege default (used to sign in read-only for monitoring). Read at
// call time, not frozen at import, so a programmatically-set env var still
// takes effect (and so auth.test.ts can exercise the override).
export function requestedScope(): string {
  return env['STACK_OAUTH_SCOPE'] ?? DEFAULT_SCOPE;
}

// The one command name the CLI prints. Every usage line, error, hint and
// help string must go through `invokeHint` (or `CLI_COMMAND` for the bare
// name); a test fails on any other spelling in the sources.
//
// It is a constant, not derived from how the process was started: the
// `npx @getstackrun/cli` form is copy-pasteable everywhere (npx finds a
// global install's bin as well as fetching from npm). An earlier "detect
// npx vs global" heuristic misjudged enough Windows path layouts that the
// hint told operators to run `stack-cli ...`, which their shell rejected
// with "the term 'stack-cli' is not recognized". The published bin is still
// named `stack-cli`; only the printed form is fixed.
export const CLI_COMMAND = 'npx @getstackrun/cli';

export function invokeHint(subcommand: string): string {
  return `${CLI_COMMAND} ${subcommand}`;
}

// Stringify whatever shape the API returns for an error so the CLI
// never prints "[object Object]". The OAuth spec wants {error,
// error_description} strings, but our wider API uses {error: {code,
// message}}; both can slip through this endpoint.
export function stringifyOAuthError(data: unknown): string {
  if (!data || typeof data !== 'object') return String(data ?? 'unknown');
  const d = data as { error?: unknown; error_description?: string; code?: string; message?: string };
  if (typeof d.error === 'string') {
    return d.error_description ? `${d.error}: ${d.error_description}` : d.error;
  }
  if (d.error && typeof d.error === 'object') {
    const e = d.error as { code?: string; message?: string };
    if (e.code || e.message) return e.message ? `${e.code ?? 'error'}: ${e.message}` : (e.code ?? 'error');
  }
  if (d.message) return d.message;
  try { return JSON.stringify(d).slice(0, 200); } catch { return 'unknown error'; }
}

const useColor = stdout.isTTY === true && !env['NO_COLOR'];
const color = (n: string) => (useColor ? `\x1b[${n}m` : '');
const C = {
  reset: color('0'), bold: color('1'), dim: color('2'),
  red: color('31'), green: color('32'), yellow: color('33'), cyan: color('36'), gray: color('90'), white: color('37'),
};

interface Credentials {
  client_id: string;
  refresh_token: string;
  issued_at: number;
  refresh_expires_at: number;
  operator_email?: string;
  scope: string;
}

const CREDS_DIR = join(homedir(), '.stack');
const CREDS_PATH = join(CREDS_DIR, 'credentials.json');

// A renewal rotates the refresh token, so two processes must never spend the same one. The lock that prevents it (spec/credentials-files,
// section 5) is the SDK's `withCredentialsLock`, the one implementation every client of this machine uses: an exclusive create of
// ~/.stack/credentials.lock (mode 0600), a stale lock taken over after 30 s, and no renewal at all when it cannot be taken.

// The file is read and written by the SDK's own helpers, the one implementation every client of this machine uses: a file with no
// client id or refresh token is no sign-in, and a write goes through a temporary file created 0600 and a rename, so a command that
// reads the file while another renews the sign-in never meets half a file and takes it for "not signed in".
async function readCreds(): Promise<Credentials | null> {
  return readCredentialsFile(CREDS_DIR);
}

async function writeCreds(creds: Credentials): Promise<void> {
  await writeCredentialsFile(creds, CREDS_DIR);
}

async function deleteCreds(): Promise<void> {
  try {
    await unlink(CREDS_PATH);
  } catch {
    /* already gone */
  }
}

export function openBrowser(url: string): void {
  // Best-effort. Failure is silent — the URL is also printed.
  try {
    const child = platform === 'darwin'
      ? spawn('open', [url], { stdio: 'ignore', detached: true })
      : platform === 'win32'
        ? spawn('cmd', ['/c', 'start', '', url], { stdio: 'ignore', detached: true })
        : spawn('xdg-open', [url], { stdio: 'ignore', detached: true });
    child.on('error', () => undefined);
    child.unref();
  } catch {
    /* user opens manually */
  }
}

async function ensureClientId(creds: Credentials | null): Promise<string> {
  if (creds?.client_id) return creds.client_id;
  // Dynamic Client Registration (RFC 7591). Public PKCE client; one
  // client_id per CLI install — better blast radius than a single
  // shared client_id.
  const res = await fetchWithTimeout(`${API_URL}/oauth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      client_name: 'STACK CLI',
      redirect_uris: ['http://127.0.0.1/callback'], // unused for device flow but required by spec
      grant_types: ['urn:ietf:params:oauth:grant-type:device_code', 'refresh_token'],
      software_id: 'getstack.cli',
      scope: requestedScope(),
    }),
  });
  if (!res.ok) {
    const data = await res.json().catch(() => ({})) as { error_description?: string; error?: string };
    throw new Error(`client registration failed: ${data.error_description ?? data.error ?? res.statusText}`);
  }
  const data = (await res.json()) as { client_id: string };
  return data.client_id;
}

interface SignInTokens { refresh_token: string; access_token: string; scope: string }

/** The code can no longer be collected: it lapsed, was collected already or is unknown to the API. A new sign-in is the only way on. */
class DeviceCodeSpentError extends Error {}

async function pollToken(pending: PendingSignIn, askAtOnce: boolean): Promise<SignInTokens> {
  let interval = pending.interval * 1000;
  let wait = askAtOnce ? 0 : interval;

  // Ends when the code does — the API will return expired_token once it lapses, but bail explicitly so the CLI doesn't loop
  // indefinitely if the API is unreachable.
  while (Date.now() < pending.expires_at) {
    await new Promise((r) => setTimeout(r, wait));
    wait = interval;
    let res: Response;
    try {
      res = await fetchWithTimeout(`${API_URL}/oauth/token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
          device_code: pending.device_code,
          client_id: pending.client_id,
        }),
      });
    } catch {
      // One dropped request does not end a sign-in that polls for 15 minutes: try again at the next interval.
      continue;
    }
    const data = (await res.json().catch(() => ({}))) as { access_token?: string; refresh_token?: string; scope?: string; error?: string | { code?: string; message?: string } };
    if (res.ok && data.access_token && data.refresh_token) {
      return { access_token: data.access_token, refresh_token: data.refresh_token, scope: data.scope ?? requestedScope() };
    }
    if (data.error === 'authorization_pending') continue;
    if (data.error === 'slow_down') {
      interval = Math.min(interval * 2, 60_000);
      wait = interval;
      continue;
    }
    if (data.error === 'access_denied') throw new Error('user denied the request');
    if (data.error === 'expired_token') throw new DeviceCodeSpentError(`device code expired — run \`${invokeHint('auth login')}\` again`);
    if (data.error === 'invalid_grant') throw new DeviceCodeSpentError(`token endpoint: ${stringifyOAuthError(data)}`);
    // Any other error shape — pass through stringifyOAuthError so we never
    // emit "[object Object]" (the 2026-05-11 bug where {error: {code,
    // message}} envelope leaked through the typed `data.error: string`).
    if (data.error || !res.ok) throw new Error(`token endpoint: ${stringifyOAuthError(data)}`);
  }
  throw new DeviceCodeSpentError('device code expired (CLI timeout)');
}

async function startSignIn(request: SignInRequest): Promise<PendingSignIn> {
  const clientId = await ensureClientId(await readCreds());
  const deviceRes = await fetchWithTimeout(`${API_URL}/oauth/device/authorize`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ client_id: clientId, scope: request.scope, resource: request.resource }),
  });
  if (!deviceRes.ok) {
    const data = (await deviceRes.json().catch(() => ({}))) as { error_description?: string; error?: string };
    stderr.write(`${C.red}error:${C.reset} ${data.error_description ?? data.error ?? `HTTP ${deviceRes.status}`}\n`);
    exit(1);
  }
  const device = (await deviceRes.json()) as {
    device_code: string;
    user_code: string;
    verification_uri_complete: string;
    expires_in: number;
    interval: number;
  };
  const pending: PendingSignIn = {
    ...request,
    client_id: clientId,
    device_code: device.device_code,
    user_code: device.user_code,
    verification_uri_complete: device.verification_uri_complete,
    interval: device.interval,
    expires_at: Date.now() + device.expires_in * 1000,
  };
  await writePendingSignIn(CREDS_DIR, pending);
  return pending;
}

function printSignIn(pending: PendingSignIn, goingOn: boolean): void {
  const minutes = Math.max(1, Math.floor((pending.expires_at - Date.now()) / 60_000));
  stdout.write(`
  ${C.bold}STACK CLI sign-in${C.reset}
  ${C.gray}─────────────────${C.reset}
${goingOn ? `
  Going on with the sign-in you started. If you already approved it, there is nothing more to do.
` : ''}
  ${C.dim}1.${C.reset} Open this URL in your browser:
       ${C.cyan}${pending.verification_uri_complete}${C.reset}

  ${C.dim}2.${C.reset} Confirm this code matches what your browser shows:
       ${C.bold}${C.green}${pending.user_code}${C.reset}

  ${C.gray}Waiting for approval. If this command stops first, run it again within ${minutes} minute${minutes === 1 ? '' : 's'}: the same code still works.${C.reset}

`);
}

async function signIn(request: SignInRequest): Promise<{ clientId: string; tokens: SignInTokens }> {
  const kept = await readPendingSignIn(CREDS_DIR, request);
  if (kept) {
    printSignIn(kept, true);
    try {
      return { clientId: kept.client_id, tokens: await pollToken(kept, true) };
    } catch (err) {
      if (!(err instanceof DeviceCodeSpentError)) throw err;
      stdout.write(`  ${C.gray}That code can no longer be used. Starting a new sign-in.${C.reset}\n`);
    }
  }
  const pending = await startSignIn(request);
  printSignIn(pending, false);
  openBrowser(pending.verification_uri_complete);
  return { clientId: pending.client_id, tokens: await pollToken(pending, false) };
}

export async function cmdLogin(): Promise<void> {
  let clientId: string;
  let tokens: SignInTokens;
  try {
    ({ clientId, tokens } = await signIn({ api_url: API_URL, resource: RESOURCE, scope: requestedScope() }));
  } catch (err) {
    if (isCliExit(err)) throw err;
    // Refused, lapsed or a request the API does not take: the next run starts afresh.
    await clearPendingSignIn(CREDS_DIR);
    stderr.write(`${C.red}error:${C.reset} ${(err as Error).message}\n`);
    exit(1);
  }

  // Fetch operator email for friendly status display. Best-effort.
  let operatorEmail: string | undefined;
  try {
    const meRes = await fetchWithTimeout(`${API_URL}/v1/operators/me`, {
      headers: { Authorization: `Bearer ${tokens.access_token}` },
    });
    if (meRes.ok) {
      const me = (await meRes.json()) as { email?: string };
      operatorEmail = me.email;
    }
  } catch {
    /* non-fatal */
  }

  await writeCreds({
    client_id: clientId,
    refresh_token: tokens.refresh_token,
    issued_at: Math.floor(Date.now() / 1000),
    refresh_expires_at: Math.floor(Date.now() / 1000) + 90 * 24 * 60 * 60,
    operator_email: operatorEmail,
    scope: tokens.scope,
  });
  await clearPendingSignIn(CREDS_DIR);

  stdout.write(`  ${C.green}✓${C.reset} Signed in${operatorEmail ? ` as ${C.bold}${operatorEmail}${C.reset}` : ''}
  ${C.gray}Credentials saved to ${CREDS_PATH}${C.reset}

`);
}

export async function cmdStatus(): Promise<void> {
  const creds = await readCreds();
  if (!creds) {
    stdout.write(`${C.gray}Not signed in.${C.reset} Run ${C.cyan}${invokeHint('auth login')}${C.reset}.\n`);
    exit(1);
  }
  const refreshExpiresIn = creds.refresh_expires_at - Math.floor(Date.now() / 1000);
  if (refreshExpiresIn <= 0) {
    stdout.write(`${C.yellow}Session expired.${C.reset} Run ${C.cyan}${invokeHint('auth login')}${C.reset} again.\n`);
    exit(1);
  }
  const days = Math.floor(refreshExpiresIn / 86400);
  stdout.write(`  ${C.green}✓${C.reset} Signed in${creds.operator_email ? ` as ${C.bold}${creds.operator_email}${C.reset}` : ''}
  ${C.gray}Scope:${C.reset}     ${creds.scope}
  ${C.gray}Client:${C.reset}    ${creds.client_id}
  ${C.gray}Expires:${C.reset}   in ${days} day${days === 1 ? '' : 's'}
  ${C.gray}File:${C.reset}      ${CREDS_PATH}
`);
}

export async function cmdLogout(): Promise<void> {
  const creds = await readCreds();
  if (!creds) {
    stdout.write(`${C.gray}Not signed in.${C.reset}\n`);
    return;
  }
  // Best-effort revoke. Failure on the network doesn't stop us deleting
  // the local file — that's the user's intent here.
  try {
    await fetchWithTimeout(`${API_URL}/oauth/revoke`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ token: creds.refresh_token, client_id: creds.client_id }),
    });
  } catch {
    /* network error — local file removal still succeeds */
  }
  await deleteCreds();
  stdout.write(`  ${C.green}✓${C.reset} Signed out\n`);
}

/**
 * Used by `monitor --follow` and any future authenticated command.
 * Returns a fresh access token by exchanging the stored refresh token.
 * Falls back to STACK_API_KEY env var for back-compat with existing
 * users who haven't migrated. Returns null when no auth source exists.
 *
 * Refresh rotation is single-flight per machine via a file lock at
 * ~/.stack/credentials.lock (the SDK's `withCredentialsLock`); see the note above for the
 * race this prevents.
 */
export interface AccessTokenOptions {
  /** How long to wait for the credentials lock (default 5 s). A caller with a local copy to fall back on waits less. */
  lockTimeoutMs?: number;
}

export async function getAccessToken(options: AccessTokenOptions = {}): Promise<string | null> {
  const agentId = env['STACK_AGENT_ID'];
  if (agentId) {
    const { createAgentTokenProvider } = await import('@getstackrun/sdk');
    return createAgentTokenProvider({ agentId, baseUrl: API_URL,
      bearerProvider: async () => (await getOperatorAccessToken(options)) ?? '' })();
  }
  return getOperatorAccessToken(options);
}

async function getOperatorAccessToken(options: AccessTokenOptions = {}): Promise<string | null> {
  const apiKey = env['STACK_API_KEY'];
  if (apiKey) return apiKey; // legacy path — no rotation, no lock needed

  // Early-exit when not signed in. Avoids acquiring a lock just to
  // discover there are no creds.
  const probe = await readCreds();
  if (!probe) return null;

  // Without the lock nothing is renewed: `withCredentialsLock` throws a CredentialsLockError ("Another STACK command is renewing the
  // sign-in. Run the command again."), which ends the command with a non-zero exit and leaves the credentials file as it is.
  return withCredentialsLock(async () => {
    // CRITICAL: re-read AFTER acquiring the lock. A peer process may
    // have rotated A→B while we waited; the disk now holds B and
    // posting the stale A would fire the server's family-reuse detector
    // and revoke everyone's refresh.
    const creds = await readCreds();
    if (!creds) return null;

    // On disk before the request: a command stopped halfway (Ctrl+C, a closed terminal) leaves the key behind, and the next one
    // finishes the renewal with it instead of losing the sign-in.
    const renewalKey = await beginRenewal(creds, CREDS_DIR);
    const res = await fetchWithTimeout(`${API_URL}/oauth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'refresh_token',
        refresh_token: creds.refresh_token,
        client_id: creds.client_id,
        renewal_key: renewalKey,
      }),
    });
    if (!res.ok) {
      const data = (await res.json().catch(() => ({}))) as { error?: string | { code?: string; message?: string } };
      // Surface the actual reason on stderr instead of silently returning
      // null. Previously a refresh failure produced just "not signed in"
      // downstream — impossible to diagnose. Now: print the OAuth error
      // code (invalid_grant, expired, reuse_detected, etc.) before falling
      // through. Caller still gets null so existing branches don't change.
      const reason = stringifyOAuthError(data);
      stderr.write(`${C.yellow}warning:${C.reset} refresh failed (${reason}). Re-authenticate with ${C.cyan}${invokeHint('auth login')}${C.reset}.\n`);
      const errorCode = typeof data.error === 'string'
        ? data.error
        : (typeof data.error === 'object' && data.error?.code) || '';
      if (errorCode === 'invalid_grant') {
        // Refresh revoked or family broken: wipe and force re-login, unless a new sign-in took the file's place meanwhile.
        if ((await readCreds())?.refresh_token === creds.refresh_token) await deleteCreds();
      }
      return null;
    }
    const data = (await res.json()) as { access_token: string; refresh_token: string };
    // Rotate stored refresh.
    await finishRenewal(creds.refresh_token, data.refresh_token, { dir: CREDS_DIR });
    return data.access_token;
  }, { dir: CREDS_DIR, refreshTokenSeen: probe.refresh_token, ...(options.lockTimeoutMs !== undefined ? { timeoutMs: options.lockTimeoutMs } : {}) });
}

// Suppress unused-import warnings for crypto helpers we may need in
// future SDK-keypair-style additions; safe no-op today.
void createHash; void randomBytes;
