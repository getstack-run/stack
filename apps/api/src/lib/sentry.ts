// Error tracking, loaded when a report is first made, or at boot where a DSN is configured.
//
// `@sentry/node` is a large package (about 0.6 s to load). A process that reports to it loads it at boot and hands it in with
// `provideSentry` (the server entry does, `start.ts`): from then on `withSentry` runs the report inline, before it returns, so the
// last reports before a crash or an exit are not lost. A process that never loaded it (a test, a script, a machine with no DSN)
// does not load it for nothing: its first report loads it and is made once it has, and a report that cannot be made is dropped.

import type * as SentryNode from '@sentry/node';

type Sentry = typeof SentryNode;
let loaded: Sentry | null = null;

/** Records the package a process has loaded (null forgets it, for a test). */
export function provideSentry(sentry: Sentry | null): void {
  loaded = sentry;
}

/** Runs `report` against Sentry: inline when it is loaded, else once it has loaded. Never throws. */
export function withSentry(report: (sentry: Sentry) => void): void {
  if (loaded) {
    try {
      report(loaded);
    } catch {
      // A report that cannot be made never fails the work that raised it.
    }
    return;
  }
  void import('@sentry/node')
    .then((sentry) => {
      loaded ??= sentry;
      report(sentry);
    })
    .catch(() => undefined);
}

/** Sends what Sentry has queued, for at most `timeoutMs`, when it was loaded; a process that never loaded it has nothing to send. */
export async function flushSentry(timeoutMs: number): Promise<void> {
  if (loaded) await loaded.flush(timeoutMs).catch(() => false);
}
