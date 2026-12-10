import { afterAll, describe, expect, it } from 'vitest';
import { sql } from 'drizzle-orm';
import postgres from 'postgres';
import { createDb, engineSchema } from './connection.js';

const DATABASE_URL = process.env['DATABASE_URL'];
const describeWithDb = DATABASE_URL ? describe : describe.skip;

type Row = Record<string, string>;
const CLOCKS = sql`
  select current_setting('statement_timeout') as statement_timeout,
         current_setting('lock_timeout') as lock_timeout,
         current_setting('idle_in_transaction_session_timeout') as idle
`;

describeWithDb('database clocks behind a pooler that refuses startup parameters', () => {
  // This test is the deployment whose pooler refuses the clocks as startup parameters: none is sent, every transaction
  // sets its own, and a statement outside a transaction is cancelled from this side.
  process.env['STACK_DB_TIMEOUTS'] = 'pooled';
  const db = createDb(DATABASE_URL!);
  const worker = createDb(DATABASE_URL!, engineSchema, { timeouts: { statementTimeoutMs: 600_000 } });
  const quick = createDb(DATABASE_URL!, engineSchema, { timeouts: { statementTimeoutMs: 300 } });
  const plain = postgres(DATABASE_URL!, { max: 1, prepare: false });
  afterAll(async () => {
    await Promise.all([db.$client.end(), worker.$client.end(), quick.$client.end(), plain.end()]);
  });

  const first = (rows: unknown): Row => (rows as Row[])[0]!;
  const codeOf = async (work: Promise<unknown>): Promise<string> => {
    const failure = await work.then(() => null, (error: unknown) => error);
    const cause = (failure as { cause?: { code?: string } } | null)?.cause;
    return cause?.code ?? (failure as { code?: string } | null)?.code ?? (failure === null ? 'no error' : 'no code');
  };

  it('sends no startup parameter: a statement outside a transaction sees the server\'s own settings', async () => {
    const [server] = await plain<Row[]>`select current_setting('statement_timeout') as statement_timeout, current_setting('lock_timeout') as lock_timeout, current_setting('idle_in_transaction_session_timeout') as idle`;
    expect(first(await db.execute(CLOCKS))).toEqual(server);
  });

  it('starts every transaction with the three clocks, and leaves none behind', async () => {
    const before = first(await db.execute(CLOCKS));
    expect(first(await db.transaction((tx) => tx.execute(CLOCKS)))).toEqual({ statement_timeout: '30s', lock_timeout: '10s', idle: '1min' });
    expect(first(await db.execute(CLOCKS))).toEqual(before);
  });

  it('starts the transactions of a handle opened with its own statement clock with that clock', async () => {
    expect(first(await worker.transaction((tx) => tx.execute(CLOCKS))).statement_timeout).toBe('10min');
  });

  it('keeps the clocks inside a nested transaction', async () => {
    const nested = await db.transaction((tx) => tx.transaction((inner) => inner.execute(CLOCKS)));
    expect(first(nested)).toEqual({ statement_timeout: '30s', lock_timeout: '10s', idle: '1min' });
  });

  it('lets a transaction raise its own clock', async () => {
    const inside = await db.transaction(async (tx) => {
      await tx.execute(sql`select set_config('statement_timeout', '600000', true)`);
      return first(await tx.execute(sql`select current_setting('statement_timeout') as v`)).v;
    });
    expect(inside).toBe('10min');
    expect(first(await db.transaction((tx) => tx.execute(CLOCKS))).statement_timeout).toBe('30s');
  });

  it('has the server end a statement that runs past its clock inside a transaction', async () => {
    // 57014 is the proof: left alone the statement answers with no error. No time is measured, a loaded machine is slow.
    expect(await codeOf(quick.transaction((tx) => tx.execute(sql`select pg_sleep(8)`)))).toBe('57014');
  }, 30_000);

  it('cancels a statement that runs past its clock outside a transaction, and the handle works afterwards', async () => {
    expect(await codeOf(quick.execute(sql`select pg_sleep(8)`))).toBe('57014');
    expect(first(await quick.execute(sql`select 1 as ok`)).ok).toBe(1);
  }, 30_000);

  it('ends every statement of a burst that overruns on a small pool, and each later answer goes to its own statement', async () => {
    // More statements than connections, so the client writes several to one connection: the case where cancelling a
    // statement the server is not running yet would hand its answer to the next one.
    const before = process.env['STACK_DB_POOL_MAX'];
    process.env['STACK_DB_POOL_MAX'] = '3';
    const small = createDb(DATABASE_URL!, engineSchema, { timeouts: { statementTimeoutMs: 300 } });
    if (before === undefined) delete process.env['STACK_DB_POOL_MAX'];
    else process.env['STACK_DB_POOL_MAX'] = before;
    try {
      // Every statement ends: cancelled, or by itself where a loaded machine was slow to deliver its cancel. None hangs.
      const codes = await Promise.all(Array.from({ length: 12 }, () => codeOf(small.execute(sql`select pg_sleep(4)`))));
      expect(codes.filter((code) => code !== '57014' && code !== 'no error')).toEqual([]);
      expect(codes).toContain('57014');
      const ids = Array.from({ length: 12 }, (_, id) => id);
      const answers = await Promise.all(ids.map(async (id) => Number(first(await small.execute(sql`select ${id}::int as id`)).id)));
      expect(answers).toEqual(ids);
    } finally {
      await small.$client.end();
    }
  }, 90_000);

  it('cancels nothing once a statement has answered', async () => {
    expect(first(await quick.execute(sql`select 1 as ok`)).ok).toBe(1);
    // Longer than the statement clock: a timer left running would cancel the statement that is then on the connection.
    const slow = quick.transaction(async (tx) => {
      await tx.execute(sql`select set_config('statement_timeout', '0', true)`);
      return first(await tx.execute(sql`select pg_sleep(0.6), 1 as ok`)).ok;
    });
    expect(await slow).toBe(1);
  });
});
