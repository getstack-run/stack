import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

// A killed drain must not strand the runners that only the lease holder runs (a call hung up past its paid time, a pending
// item ended, a wake delivered): the lease is handed over first, before the server waits for requests to finish.
describe('shutdown', () => {
  it('hands the runner lease over before it waits for requests to drain and for the runners to stop', () => {
    const source = readFileSync(fileURLToPath(new URL('./start.ts', import.meta.url)), 'utf8');
    const shutdown = source.slice(source.indexOf('const shutdown = async'));
    const lease = shutdown.indexOf('leader.stop()');
    expect(lease).toBeGreaterThan(-1);
    expect(lease).toBeLessThan(shutdown.indexOf('await app.close()'));
    expect(lease).toBeLessThan(shutdown.indexOf('await stopHostedRunners()'));
  });
});
