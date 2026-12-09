import { afterAll, describe, expect, it } from 'vitest';
import { sql } from 'drizzle-orm';
import { createDb, engineSchema } from './connection.js';

const DATABASE_URL = process.env['DATABASE_URL'];
const describeWithDb = DATABASE_URL ? describe : describe.skip;

type Row = Record<string, string>;

describeWithDb('database clocks on a real connection', () => {
  // The clocks are off until a deployment turns them on (its pooler must pass them); this test is that deployment.
  process.env['STACK_DB_TIMEOUTS'] = 'on';
  const db = createDb(DATABASE_URL!);
  const worker = createDb(DATABASE_URL!, engineSchema, { timeouts: { statementTimeoutMs: 600_000 } });
  afterAll(async () => {
    await db.$client.end();
    await worker.$client.end();
  });

  async function clocks(handle: typeof db): Promise<Row> {
    const rows = (await handle.execute(sql`
      select current_setting('statement_timeout') as statement_timeout,
             current_setting('lock_timeout') as lock_timeout,
             current_setting('idle_in_transaction_session_timeout') as idle
    `)) as unknown as Row[];
    return rows[0]!;
  }

  it('starts every connection with the default clocks', async () => {
    expect(await clocks(db)).toEqual({ statement_timeout: '30s', lock_timeout: '10s', idle: '1min' });
  });

  it('starts a handle opened with its own statement clock with that clock', async () => {
    expect((await clocks(worker)).statement_timeout).toBe('10min');
  });

  it('ends a statement that runs past its clock', async () => {
    await expect(
      db.transaction(async (tx) => {
        await tx.execute(sql`select set_config('statement_timeout', '50', true)`);
        await tx.execute(sql`select pg_sleep(1)`);
      }),
    ).rejects.toThrow();
  });

  it('lets a transaction raise its own clock without changing the connection', async () => {
    const inside = await db.transaction(async (tx) => {
      await tx.execute(sql`select set_config('statement_timeout', '600000', true)`);
      return ((await tx.execute(sql`select current_setting('statement_timeout') as v`)) as unknown as Row[])[0]!.v;
    });
    expect(inside).toBe('10min');
    expect((await clocks(db)).statement_timeout).toBe('30s');
  });
});
