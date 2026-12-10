import { describe, expect, it } from 'vitest';
import { DEFAULT_DB_TIMEOUTS, POOLED_CANCEL_RECHECK_MS, applyPooledClocks, dbTimeoutMode, dbTimeouts, timeoutConnectionParameters, transactionClockStatement } from './connection.js';

// Every pooled connection starts with a statement, a lock and an idle-in-transaction clock, so a runaway query or a
// transaction a stalled caller left open cannot hold a connection and its locks for ever.

const ON = { STACK_DB_TIMEOUTS: 'on' };

describe('database clocks', () => {
  it('defaults to 30 s per statement, 10 s per lock wait and 60 s idle in a transaction', () => {
    expect(DEFAULT_DB_TIMEOUTS).toEqual({ statementTimeoutMs: 30_000, lockTimeoutMs: 10_000, idleInTransactionTimeoutMs: 60_000 });
    expect(dbTimeouts({}, ON)).toEqual(DEFAULT_DB_TIMEOUTS);
  });

  it('sends no clock until STACK_DB_TIMEOUTS=on, since a pooler that refuses them would refuse every connection', () => {
    const none = { statementTimeoutMs: 0, lockTimeoutMs: 0, idleInTransactionTimeoutMs: 0 };
    expect(dbTimeouts({}, {})).toEqual(none);
    expect(dbTimeouts({ statementTimeoutMs: 600_000 }, { STACK_DB_TIMEOUTS: 'off' })).toEqual(none);
    expect(dbTimeouts({}, { STACK_DB_STATEMENT_TIMEOUT_MS: '45000' })).toEqual({ ...none, statementTimeoutMs: 45_000 });
    expect(() => dbTimeouts({}, { STACK_DB_TIMEOUTS: 'yes' })).toThrow(/STACK_DB_TIMEOUTS/);
  });

  it('reads the switch as off, on or pooled, and nothing else', () => {
    expect(dbTimeoutMode({})).toBe('off');
    expect(dbTimeoutMode({ STACK_DB_TIMEOUTS: ' off ' })).toBe('off');
    expect(dbTimeoutMode(ON)).toBe('on');
    expect(dbTimeoutMode({ STACK_DB_TIMEOUTS: 'pooled' })).toBe('pooled');
    expect(() => dbTimeoutMode({ STACK_DB_TIMEOUTS: 'transaction' })).toThrow(/on, pooled or off/);
  });

  it('gives a pooled deployment the same clocks as one that is on', () => {
    const pooled = { STACK_DB_TIMEOUTS: 'pooled' };
    expect(dbTimeouts({}, pooled)).toEqual(DEFAULT_DB_TIMEOUTS);
    expect(dbTimeouts({ statementTimeoutMs: 600_000 }, { ...pooled, STACK_DB_LOCK_TIMEOUT_MS: '0' })).toEqual({
      statementTimeoutMs: 600_000,
      lockTimeoutMs: 0,
      idleInTransactionTimeoutMs: 60_000,
    });
  });

  it('sets a transaction\'s clocks in one statement, and none when every clock is off', () => {
    expect(transactionClockStatement(DEFAULT_DB_TIMEOUTS)).toBe(
      'set local statement_timeout = 30000; set local lock_timeout = 10000; set local idle_in_transaction_session_timeout = 60000',
    );
    expect(transactionClockStatement({ statementTimeoutMs: 0, lockTimeoutMs: 5, idleInTransactionTimeoutMs: 0 })).toBe('set local lock_timeout = 5');
    expect(transactionClockStatement({ statementTimeoutMs: 0, lockTimeoutMs: 0, idleInTransactionTimeoutMs: 0 })).toBe('');
  });

  // A statement shaped as the client's own: `active` while the server runs it, `state` its server connection.
  type Fake = Promise<unknown> & { active: boolean; state: unknown; canceller: unknown };
  const fake = (promise: Promise<unknown>, running: boolean, canceller: () => unknown): Fake =>
    Object.assign(promise, { active: running, state: running ? {} : null, canceller });
  const bound = (statement: Fake, statementTimeoutMs: number): void => {
    const client = { unsafe: () => statement, begin: () => Promise.resolve() };
    applyPooledClocks(client as never, { statementTimeoutMs, lockTimeoutMs: 0, idleInTransactionTimeoutMs: 0 });
    void client.unsafe();
  };
  const wait = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

  it('cancels a running statement past its clock, and a reset of the connection the cancel travels on is not an unhandled rejection', async () => {
    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown): void => { unhandled.push(reason); };
    process.on('unhandledRejection', onUnhandled);
    try {
      let cancels = 0;
      bound(fake(new Promise(() => undefined), true, () => {
        cancels += 1;
        return Promise.reject(Object.assign(new Error('read ECONNRESET'), { code: 'ECONNRESET' }));
      }), 20);
      await wait(150);
      expect(cancels).toBe(1);
      expect(unhandled).toEqual([]);
    } finally {
      process.off('unhandledRejection', onUnhandled);
    }
  });

  it('never cancels a statement the server is not running yet, and cancels it once it runs', async () => {
    let cancels = 0;
    const waiting = fake(new Promise(() => undefined), false, () => { cancels += 1; });
    bound(waiting, 20);
    await wait(150);
    expect(cancels).toBe(0);
    waiting.active = true;
    waiting.state = {};
    await wait(POOLED_CANCEL_RECHECK_MS + 100);
    expect(cancels).toBe(1);
  });

  it('sends the cancel again while the statement still runs', async () => {
    let cancels = 0;
    bound(fake(new Promise(() => undefined), true, () => { cancels += 1; }), 20);
    await wait(POOLED_CANCEL_RECHECK_MS + 200);
    expect(cancels).toBe(2);
  });

  it('sends no second cancel while the first is still on its way', async () => {
    let cancels = 0;
    let arrive: () => void = () => undefined;
    bound(fake(new Promise(() => undefined), true, () => {
      cancels += 1;
      return new Promise<void>((resolve) => { arrive = resolve; });
    }), 20);
    await wait(POOLED_CANCEL_RECHECK_MS + 300);
    expect(cancels).toBe(1);
    arrive();
    await wait(POOLED_CANCEL_RECHECK_MS + 300);
    expect(cancels).toBe(2);
  });

  it('stops looking when a statement answers, so nothing is cancelled afterwards', async () => {
    let cancels = 0;
    const answered = fake(Promise.resolve([]), true, () => { cancels += 1; });
    bound(answered, 20);
    await answered;
    await wait(120);
    expect(cancels).toBe(0);
  });

  it('takes what the opener asks for over the defaults', () => {
    expect(dbTimeouts({ statementTimeoutMs: 600_000 }, ON)).toEqual({ ...DEFAULT_DB_TIMEOUTS, statementTimeoutMs: 600_000 });
  });

  it('lets each variable win over the opener and the defaults, 0 turning a clock off', () => {
    const env = {
      ...ON,
      STACK_DB_STATEMENT_TIMEOUT_MS: '45000',
      STACK_DB_LOCK_TIMEOUT_MS: '0',
      STACK_DB_IDLE_IN_TRANSACTION_TIMEOUT_MS: ' ',
    };
    expect(dbTimeouts({ statementTimeoutMs: 600_000 }, env)).toEqual({
      statementTimeoutMs: 45_000,
      lockTimeoutMs: 0,
      idleInTransactionTimeoutMs: 60_000,
    });
  });

  it('refuses a variable that is not a whole number of milliseconds', () => {
    for (const bad of ['30s', '-1', '1.5', 'abc']) {
      expect(() => dbTimeouts({}, { STACK_DB_STATEMENT_TIMEOUT_MS: bad })).toThrow(/STACK_DB_STATEMENT_TIMEOUT_MS/);
    }
  });

  it('sends each clock as its Postgres parameter, and leaves out one that is off', () => {
    expect(timeoutConnectionParameters(DEFAULT_DB_TIMEOUTS)).toEqual({
      statement_timeout: '30000',
      lock_timeout: '10000',
      idle_in_transaction_session_timeout: '60000',
    });
    expect(timeoutConnectionParameters({ statementTimeoutMs: 0, lockTimeoutMs: 5, idleInTransactionTimeoutMs: 0 })).toEqual({
      lock_timeout: '5',
    });
  });
});
