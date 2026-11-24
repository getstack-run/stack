// @ts-expect-error TS7016 The kit is plain JavaScript with no declarations.
import * as conformanceKit from '../../../../spec/conformance/src/index.mjs';
import { expect } from 'vitest';
import { isDedicatedStackTestDatabase } from './dedicated-test-database.js';
import { createOwnDatabase, type OwnDatabase } from './own-database.js';
import { startEngine, type EngineHandle } from './engine-process.js';

/**
 * What the identity conformance files share: the kit, the booted install and what counts as a conforming report. The run is
 * split over several files (agent key enrollment on its own, which makes the most calls against the server's rate limits)
 * so that they can run on different machines; each file boots its own install on a database of its own, and the
 * rate limit is held in each server's memory, so the files do not share a window. Where the kit would sleep for a window, the harness
 * empties the server's counters instead (the server still answers 429).
 */

const databaseUrl = process.env['DATABASE_URL'];
export const redisUrl = process.env['REDIS_URL'] ?? process.env['STACK_TEST_REDIS_URL'];
export const identityConformanceEnabled = isDedicatedStackTestDatabase(databaseUrl) && Boolean(redisUrl);

export type Report = { suite: string; conforms: boolean; failed: number; warnings: number; passed: number; skipped: number };
export type Kit = Record<string, (options: unknown) => Promise<Report>> & {
  formatReport: (report: Report) => string;
  setRateLimitWait: (waiter: ((seconds: number) => Promise<void>) | null) => (seconds: number) => Promise<void>;
};

export const kit = conformanceKit as unknown as Kit;

export interface Install {
  engine: EngineHandle;
  own: OwnDatabase;
  headers: Record<string, string>;
  approve: (id: string) => ReturnType<EngineHandle['approve']>;
}

/**
 * A person's approvals for a conformance run: the first is decided with the install's command line (`stack-engine approvals approve`,
 * so the command stays under test); the rest by the same decision from a process kept running, because the command builds every
 * service of the install on each call, and a run decides dozens.
 */
function quickApprover(engine: EngineHandle): (id: string) => ReturnType<EngineHandle['approve']> {
  let first = true;
  return (id) => {
    if (!first) return engine.approveQuickly(id);
    first = false;
    return engine.approve(id);
  };
}

/** Boots the built self-managed server on a database of its own (named by `label`) and returns what the suites need. */
export async function bootInstall(label: string): Promise<Install> {
  const own = await createOwnDatabase(databaseUrl, label);
  try {
    // The server answers 429 as it does in production, and the kit asks again once the window has passed; the harness ends the window
    // by emptying the limiter's counters in place of the kit sleeping up to a minute for it.
    const engine = await startEngine({ databaseUrl: own.url, redisUrl: redisUrl!, resettableRateLimits: true });
    kit.setRateLimitWait(() => engine.resetRateLimits());
    return { engine, own, headers: { authorization: `Bearer ${engine.apiKey}` }, approve: quickApprover(engine) };
  } catch (error) {
    await own.drop();
    throw error;
  }
}

export async function stopInstall(install: Install | undefined): Promise<void> {
  kit.setRateLimitWait(null);
  await install?.engine?.stop();
  await install?.own?.drop();
}

export const conforms = (report: Report, skipped = 0) => {
  expect(report.failed, kit.formatReport(report)).toBe(0);
  expect(report.warnings, kit.formatReport(report)).toBe(0);
  expect(report.skipped, kit.formatReport(report)).toBe(skipped);
  expect(report.passed).toBeGreaterThan(0);
};
