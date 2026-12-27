import { readFileSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { beginRenewal, CredentialsLockError, finishRenewal, withCredentialsLock } from '@getstackrun/sdk/credentials-file';

export { LOCK_ACQUIRE_TIMEOUT_MS as LOCK_TIMEOUT_MS, LOCK_FILE_NAME, LOCK_RETRY_INTERVAL_MS as LOCK_RETRY_MS, LOCK_STALE_MS } from '@getstackrun/sdk/credentials-file';

/**
 * The watcher's and the importer's way to a bearer token. `getAccessToken()` in auth.ts exchanges the refresh token on
 * every call, and an exchange rotates it, so a process that makes many requests would spend one on each. This keeps the
 * access token in memory and renews it only when it is within a minute of expiry, under the lock of
 * `spec/credentials-files` section 5, with at most one renewal in flight. It never deletes the credentials file: a
 * refresh the server refuses stops the caller with a clear code and leaves the file for `auth login` to replace.
 */

export type TokenFailure = 'not_signed_in' | 'invalid_grant' | 'refresh_failed';

export class TokenSourceError extends Error {
  constructor(readonly code: TokenFailure, message: string) {
    super(message);
    this.name = 'TokenSourceError';
  }
}

interface StoredCredentials {
  client_id: string;
  refresh_token: string;
  issued_at?: number;
  refresh_expires_at?: number;
  [key: string]: unknown;
}

export interface TokenSourceOptions {
  /** `<home>/.stack`. */
  stackDir: string;
  apiUrl: string;
  fetchImpl?: typeof fetch;
  now?: () => number;
  env?: Record<string, string | undefined>;
  /** Renew when the token is within this many seconds of expiry (default 60). */
  marginSeconds?: number;
  lockTimeoutMs?: number;
}

export class TokenSource {
  private cached: { token: string; expiresAt: number } | null = null;
  private inflight: Promise<string> | null = null;
  /** How many times the refresh token was spent; tests read it. */
  refreshes = 0;
  private readonly fetchImpl: typeof fetch;
  private readonly now: () => number;
  private readonly env: Record<string, string | undefined>;

  constructor(private readonly options: TokenSourceOptions) {
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.now = options.now ?? Date.now;
    this.env = options.env ?? process.env;
  }

  private get credentialsPath(): string {
    return join(this.options.stackDir, 'credentials.json');
  }

  /** The bearer token for the next request. */
  async token(): Promise<string> {
    const apiKey = this.env['STACK_API_KEY'];
    if (apiKey) return apiKey;
    const margin = (this.options.marginSeconds ?? 60) * 1000;
    if (this.cached && this.cached.expiresAt - margin > this.now()) return this.cached.token;
    this.inflight ??= this.renew().finally(() => {
      this.inflight = null;
    });
    return this.inflight;
  }

  /** The refresh token in the file now, or null: a different one from the one that was refused is a new sign-in. */
  storedRefreshToken(): string | null {
    try {
      const parsed = JSON.parse(readFileSync(this.credentialsPath, 'utf8')) as Record<string, unknown> | null;
      const token = parsed?.['refresh_token'];
      return typeof token === 'string' && token !== '' ? token : null;
    } catch {
      return null;
    }
  }

  /** Forget the cached token, as after a 401, so the next call renews. */
  invalidate(): void {
    this.cached = null;
  }

  private async readCredentials(): Promise<StoredCredentials | null> {
    try {
      const parsed: unknown = JSON.parse(await readFile(this.credentialsPath, 'utf8'));
      if (parsed === null || typeof parsed !== 'object') return null;
      const { client_id: clientId, refresh_token: refreshToken } = parsed as Record<string, unknown>;
      if (typeof clientId !== 'string' || !clientId || typeof refreshToken !== 'string' || !refreshToken) return null;
      return parsed as StoredCredentials;
    } catch {
      return null;
    }
  }

  /** The SDK's lock, the one every client of this machine uses. Without it nothing is renewed: that is `refresh_failed`, tried again on the next pass. */
  private async withLock<T>(work: () => Promise<T>, refreshTokenSeen: string): Promise<T> {
    try {
      return await withCredentialsLock(work, { dir: this.options.stackDir, refreshTokenSeen, ...(this.options.lockTimeoutMs !== undefined ? { timeoutMs: this.options.lockTimeoutMs } : {}) });
    } catch (error) {
      if (error instanceof CredentialsLockError) throw new TokenSourceError('refresh_failed', error.message);
      throw error;
    }
  }

  private async renew(): Promise<string> {
    const first = await this.readCredentials();
    if (!first) throw new TokenSourceError('not_signed_in', 'Not signed in. Run `auth login`.');
    return this.withLock(async () => {
      // Read again with the lock held: a process that held it before may have rotated the token while this one waited.
      const credentials = await this.readCredentials();
      if (!credentials) throw new TokenSourceError('not_signed_in', 'Not signed in. Run `auth login`.');
      const renewalKey = await beginRenewal(credentials, this.options.stackDir);
      this.refreshes += 1;
      const response = await this.fetchImpl(`${this.options.apiUrl}/oauth/token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: credentials.refresh_token, client_id: credentials.client_id, renewal_key: renewalKey }),
      });
      if (!response.ok) {
        const data = (await response.json().catch(() => ({}))) as { error?: string | { code?: string } };
        const code = typeof data.error === 'string' ? data.error : (data.error?.code ?? '');
        if (code === 'invalid_grant') throw new TokenSourceError('invalid_grant', 'The sign-in was revoked or has expired. Run `auth login`.');
        throw new TokenSourceError('refresh_failed', `The sign-in could not be renewed (HTTP ${response.status}).`);
      }
      const data = (await response.json()) as { access_token: string; refresh_token: string; expires_in?: number };
      // Whole, through a rename, and 0600: a reader never meets half a file and takes it for "not signed in".
      await finishRenewal(credentials.refresh_token, data.refresh_token, { dir: this.options.stackDir, now: this.now() });
      this.cached = { token: data.access_token, expiresAt: this.now() + (data.expires_in ?? 300) * 1000 };
      return data.access_token;
    }, first.refresh_token);
  }
}
