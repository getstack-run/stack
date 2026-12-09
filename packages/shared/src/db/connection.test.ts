import { describe, expect, it } from 'vitest';
import { DEFAULT_DB_TIMEOUTS, dbTimeouts, timeoutConnectionParameters } from './connection.js';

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
