import { drizzle } from 'drizzle-orm/postgres-js';
import postgres from 'postgres';
import * as engineSchema from './schema/index.js';

/** The tables the engine owns. A hosted build passes these merged with its own (see `@stack/shared/hosted`). */
export { engineSchema };
export type EngineSchema = typeof engineSchema;

/**
 * The most connections one handle opens: 20 unless STACK_DB_POOL_MAX says otherwise. A deployment sets it in each app's configuration so that
 * all processes together stay under the managed database's pooler. A test run on one shared Postgres server sets it lower, so that its
 * many workers, each with several handles, stay under the server's connection limit instead of being refused ("too many connections").
 */
function poolMax(): number {
  const wanted = Number(process.env['STACK_DB_POOL_MAX']);
  return Number.isInteger(wanted) && wanted >= 1 ? wanted : 20;
}

/**
 * The server-side clocks every connection of a handle starts with, in milliseconds (0 sends none, and the server's
 * own setting applies):
 * - `statementTimeoutMs`: the longest one statement runs (`statement_timeout`), so a runaway query cannot hold a
 *   pooled connection and its locks for ever;
 * - `lockTimeoutMs`: the longest a statement waits for a lock, advisory locks included (`lock_timeout`);
 * - `idleInTransactionTimeoutMs`: the longest a transaction sits open with nothing running
 *   (`idle_in_transaction_session_timeout`), so a transaction left open by a stalled caller releases its locks.
 * A path that legitimately runs longer raises its own clock for its transaction with `SET LOCAL` (or
 * `set_config(..., true)`), never by changing these.
 */
export interface DbTimeouts {
  statementTimeoutMs: number;
  lockTimeoutMs: number;
  idleInTransactionTimeoutMs: number;
}

export const DEFAULT_DB_TIMEOUTS: Readonly<DbTimeouts> = {
  statementTimeoutMs: 30_000,
  lockTimeoutMs: 10_000,
  idleInTransactionTimeoutMs: 60_000,
};

/** The variable that overrides each clock for the whole process, in milliseconds (0 sends none). */
const DB_TIMEOUT_ENV: Record<keyof DbTimeouts, string> = {
  statementTimeoutMs: 'STACK_DB_STATEMENT_TIMEOUT_MS',
  lockTimeoutMs: 'STACK_DB_LOCK_TIMEOUT_MS',
  idleInTransactionTimeoutMs: 'STACK_DB_IDLE_IN_TRANSACTION_TIMEOUT_MS',
};

/**
 * How the clocks reach the server (`STACK_DB_TIMEOUTS`):
 * - `off` (or unset): none, unless a per-clock variable sets one, which is then a startup parameter;
 * - `on`: startup parameters on every connection. A direct connection takes them. A transaction-pooling PgBouncer
 *   must pass them (`track_extra_parameters`), or it refuses every connection;
 * - `pooled`: for a pooler that refuses startup parameters. No startup parameter is sent. Every transaction sets the
 *   three clocks for itself as its first statement, and a statement outside a transaction is cancelled from this side
 *   once it has run for the statement clock (see `applyPooledClocks`).
 */
export type DbTimeoutMode = 'off' | 'on' | 'pooled';

export function dbTimeoutMode(env: Record<string, string | undefined> = process.env): DbTimeoutMode {
  const value = (env['STACK_DB_TIMEOUTS'] ?? '').trim();
  if (value === '' || value === 'off') return 'off';
  if (value === 'on' || value === 'pooled') return value;
  throw new Error('STACK_DB_TIMEOUTS must be on, pooled or off');
}

/**
 * The clocks a handle opens with. With `STACK_DB_TIMEOUTS` `on` or `pooled`: each variable that is set to a whole number
 * of milliseconds (0 or more) wins, then what the opener asked for, then `DEFAULT_DB_TIMEOUTS`. Without it every clock is
 * 0 (none sent) unless its own variable sets one. A variable that is set but not such a number throws, so a
 * typing slip cannot quietly leave a process with no clock.
 */
export function dbTimeouts(requested: Partial<DbTimeouts> = {}, env: Record<string, string | undefined> = process.env): DbTimeouts {
  // As startup parameters the clocks are refused, with every connection, by a transaction-pooling pgbouncer that does
  // not accept them. So they are off until the deployment turns them on: `on` after checking its pooler passes them
  // (`track_extra_parameters`), `pooled` where it does not; a per-clock variable then still wins.
  const out = dbTimeoutMode(env) !== 'off'
    ? { ...DEFAULT_DB_TIMEOUTS, ...requested }
    : { statementTimeoutMs: 0, lockTimeoutMs: 0, idleInTransactionTimeoutMs: 0 };
  for (const key of Object.keys(DB_TIMEOUT_ENV) as Array<keyof DbTimeouts>) {
    const raw = env[DB_TIMEOUT_ENV[key]];
    if (raw === undefined || raw.trim() === '') continue;
    const value = Number(raw);
    if (!Number.isSafeInteger(value) || value < 0) {
      throw new Error(`${DB_TIMEOUT_ENV[key]} must be a whole number of milliseconds (0 for none)`);
    }
    out[key] = value;
  }
  return out;
}

/** The connection parameters postgres.js sends at connect for the clocks: a clock of 0 is left out. */
export function timeoutConnectionParameters(timeouts: DbTimeouts): Record<string, string> {
  const params: Record<string, string> = {};
  if (timeouts.statementTimeoutMs > 0) params['statement_timeout'] = String(timeouts.statementTimeoutMs);
  if (timeouts.lockTimeoutMs > 0) params['lock_timeout'] = String(timeouts.lockTimeoutMs);
  if (timeouts.idleInTransactionTimeoutMs > 0) {
    params['idle_in_transaction_session_timeout'] = String(timeouts.idleInTransactionTimeoutMs);
  }
  return params;
}

/** The statement that sets a transaction's own clocks (`set local`, gone when it ends); empty when every clock is 0. */
export function transactionClockStatement(timeouts: DbTimeouts): string {
  // Each value is the decimal form of a whole number `dbTimeouts` checked, so nothing a caller wrote is in the text.
  return Object.entries(timeoutConnectionParameters(timeouts))
    .map(([name, milliseconds]) => `set local ${name} = ${milliseconds}`)
    .join('; ');
}

/** How often a statement past its clock is looked at again: until the server is running it, and after a cancel was sent. */
export const POOLED_CANCEL_RECHECK_MS = 1_000;

/** What this file reads of the client's own statement object (postgres.js `Query`). */
interface HeldStatement {
  /** True only while the server is running the statement. */
  active: boolean;
  /** The server connection it was written to; null while it waits for one. */
  state: unknown;
  canceller: ((statement: unknown) => unknown) | null;
}

/**
 * Ends a statement outside a transaction once `milliseconds` have passed since it was sent.
 *
 * Only a statement the server is running is cancelled, and never through the client's own `query.cancel()`:
 * - a statement written to a connection behind another one (the client pipelines) and cancelled there is dropped from
 *   the client's list while the server still answers it, so its answer goes to the next statement on the connection,
 *   and a statement cancelled while its connection is still opening leaves that connection out of the pool. A statement
 *   that is not running yet is therefore looked at again every `POOLED_CANCEL_RECHECK_MS` and cancelled when it runs;
 * - the cancel travels on a connection of its own, which the server resets once it has read it, and `query.cancel()`
 *   drops the promise that reset rejects: an unhandled rejection, which ends a Node process. The canceller is called
 *   here and its outcome is taken.
 * One cancel is on its way at a time: the next look comes only after the cancel's own connection has closed, so a
 * second cancel can never arrive after the first has ended the statement and end the one that follows it. A cancel that
 * did not arrive is sent again at that look. A cancel that arrives just as its statement ends by itself can still end
 * the statement that follows it on that server connection, which then fails with 57014 as if it had run too long.
 */
function boundStatement(query: postgres.PendingQuery<postgres.Row[]>, milliseconds: number): void {
  const held = query as unknown as HeldStatement;
  let timer: ReturnType<typeof setTimeout>;
  let answered = false;
  const lookAgain = (): void => {
    if (answered) return;
    timer = setTimeout(look, POOLED_CANCEL_RECHECK_MS);
    timer.unref();
  };
  const look = (): void => {
    if (!(held.active && held.state && held.canceller)) return lookAgain();
    const cancel = held.canceller;
    void Promise.resolve()
      .then(() => cancel(query))
      .catch(() => undefined)
      .then(lookAgain);
  };
  timer = setTimeout(look, milliseconds);
  timer.unref();
  const stop = (): void => {
    answered = true;
    clearTimeout(timer);
  };
  // The caller awaits the query itself and gets its result or its error; this only stops the timer.
  query.then(stop, stop);
}

/**
 * The clocks for a client whose connections go through a pooler that refuses startup parameters (`pooled`):
 * - every transaction the client begins sets the three clocks for itself. The statement is sent without waiting for
 *   its answer, so it travels with the transaction's first statement and costs no round trip; the server then enforces
 *   them, and a nested transaction (a savepoint) is inside the same clocks;
 * - a statement sent outside a transaction has no server clock (the pooler hands it to any server connection), so it
 *   is cancelled from this side once the statement clock has passed since it was sent, its wait for a connection
 *   included (`boundStatement`). The server ends it with 57014, as its own clock would. A lock wait outside a
 *   transaction is bounded by the same clock, not the lock clock.
 * Only statements sent through `unsafe` and `begin` are covered, which is every statement drizzle sends.
 */
export function applyPooledClocks(client: postgres.Sql, timeouts: DbTimeouts): void {
  const statement = transactionClockStatement(timeouts);
  if (statement !== '') {
    type Scope = (tx: postgres.TransactionSql) => unknown;
    const begin = client.begin.bind(client) as unknown as (...args: unknown[]) => Promise<unknown>;
    const withClocks = (run: Scope): Scope => (tx) => {
      // A failure of this statement fails the transaction through the client's own error path.
      void tx.unsafe(statement).execute();
      return run(tx);
    };
    (client as unknown as { begin: unknown }).begin = (first: unknown, second?: unknown) =>
      typeof first === 'function' ? begin(withClocks(first as Scope)) : begin(first, withClocks(second as Scope));
  }
  if (timeouts.statementTimeoutMs > 0) {
    const unsafe = client.unsafe.bind(client) as unknown as (...args: unknown[]) => postgres.PendingQuery<postgres.Row[]>;
    (client as unknown as { unsafe: unknown }).unsafe = (...args: unknown[]) => {
      const query = unsafe(...args);
      boundStatement(query, timeouts.statementTimeoutMs);
      return query;
    };
  }
}

/** What an opener may set besides the schema. */
export interface OpenDbOptions {
  /** This handle's clocks; the `STACK_DB_*_TIMEOUT_MS` variables still win. */
  timeouts?: Partial<DbTimeouts>;
}

function open<TSchema extends Record<string, unknown>>(connectionString: string, schema: TSchema, options: OpenDbOptions = {}) {
  const timeouts = dbTimeouts(options.timeouts);
  const pooled = dbTimeoutMode() === 'pooled';
  const client = postgres(connectionString, {
    max: poolMax(),
    idle_timeout: 30,
    connect_timeout: 10,
    // Sent as startup parameters on every connection. Behind a transaction-pooling pgbouncer the bouncer must accept
    // them (`ignore_startup_parameters` drops them, `track_extra_parameters` passes them on); each can be turned off
    // with its variable set to 0. `pooled` sends none: the clocks are applied below instead.
    connection: pooled ? {} : timeoutConnectionParameters(timeouts),
    // A managed Postgres service fronts the DB with pgbouncer in transaction-pooling
    // mode. prepare:false is required there (prepared statements aren't
    // supported and trigger connection errors). max_lifetime recycles client
    // connections so we never reuse a server connection pgbouncer has already
    // closed — the cause of `write CONNECTION_CLOSED ... pgbouncer` errors
    // (Sentry STACK-API-H, 2026-06).
    max_lifetime: 60 * 30,
    prepare: false,
  });
  if (pooled) applyPooledClocks(client, timeouts);

  return drizzle(client, { schema });
}

/** A database handle that can read the tables of `TSchema` relationally (`db.query.<table>`). */
export type DbHandle<TSchema extends Record<string, unknown>> = ReturnType<typeof open<TSchema>>;

/** The engine's handle: `db.query` knows the engine's tables only. */
export type Database = DbHandle<EngineSchema>;

/**
 * Opens the database. Without a schema the handle knows the engine's tables; a
 * build that has more tables passes its own schema, which must contain the
 * engine's (the hosted build has its own opener).
 */
export function createDb<TSchema extends Record<string, unknown>>(connectionString: string, schema: TSchema, options?: OpenDbOptions): DbHandle<TSchema>;
export function createDb(connectionString: string): Database;
export function createDb(connectionString: string, schema?: Record<string, unknown>, options?: OpenDbOptions): unknown {
  return open(connectionString, schema ?? engineSchema, options);
}
