/** The watcher's and the importer's requests: bearer tokens come from a `TokenSource`, never from a refresh per request. */

export type Method = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';

export interface WorkApi {
  call<T = unknown>(method: Method, path: string, options?: { body?: unknown; query?: Record<string, string | number | undefined> }): Promise<T>;
}

export class WorkApiError extends Error {
  constructor(readonly status: number, readonly code: string | undefined, message: string) {
    super(message);
    this.name = 'WorkApiError';
  }
}

export interface BearerSource {
  token(): Promise<string>;
  invalidate?(): void;
}

export function fetchApi(tokens: BearerSource, baseUrl: string, fetchImpl: typeof fetch = fetch): WorkApi {
  return {
    async call<T>(method: Method, path: string, options?: { body?: unknown; query?: Record<string, string | number | undefined> }): Promise<T> {
      const url = new URL(`${baseUrl.replace(/\/$/, '')}${path}`);
      for (const [key, value] of Object.entries(options?.query ?? {})) {
        if (value !== undefined && value !== '') url.searchParams.set(key, String(value));
      }
      const headers: Record<string, string> = { Authorization: `Bearer ${await tokens.token()}`, Accept: 'application/json' };
      let body: string | undefined;
      if (options?.body !== undefined) {
        headers['Content-Type'] = 'application/json';
        body = JSON.stringify(options.body);
      }
      const response = await fetchImpl(url.toString(), { method, headers, body });
      if (response.status === 401) tokens.invalidate?.();
      if (response.status === 204) return undefined as T;
      const text = await response.text();
      let data: unknown;
      try {
        data = text ? JSON.parse(text) : undefined;
      } catch {
        data = undefined;
      }
      if (!response.ok) {
        const error = (data as { error?: { code?: unknown; message?: unknown } } | undefined)?.error;
        throw new WorkApiError(response.status, typeof error?.code === 'string' ? error.code : undefined, typeof error?.message === 'string' ? error.message : `HTTP ${response.status}`);
      }
      return data as T;
    },
  };
}

/** Where transcripts and imported conversations go: a member-private drive file, then the brain. */
export interface Uploader {
  /** One drive file private to the person signed in (one metered action). Returns the file id. */
  uploadMarkdown(name: string, text: string): Promise<string>;
  /** Makes drive files searchable (one metered action per call). */
  addToBrain(fileIds: string[]): Promise<void>;
}

/** Brain additions are sent this many files at a time. */
export const BRAIN_BATCH = 25;
