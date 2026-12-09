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
 * The clocks a handle opens with. With `STACK_DB_TIMEOUTS=on`: each variable that is set to a whole number of
 * milliseconds (0 or more) wins, then what the opener asked for, then `DEFAULT_DB_TIMEOUTS`. Without it every clock is
 * 0 (none sent) unless its own variable sets one. A variable that is set but not such a number throws, so a
 * typing slip cannot quietly leave a process with no clock.
 */
export function dbTimeouts(requested: Partial<DbTimeouts> = {}, env: Record<string, string | undefined> = process.env): DbTimeouts {
  // The clocks are sent as startup parameters, and a transaction-pooling pgbouncer that does not accept them refuses
  // every connection. So they are off until the deployment turns them on with STACK_DB_TIMEOUTS=on, after checking its
  // pooler passes them (`track_extra_parameters`); a per-clock variable then still wins.
  const switchedOn = (env['STACK_DB_TIMEOUTS'] ?? '').trim();
  if (switchedOn !== '' && switchedOn !== 'on' && switchedOn !== 'off') {
    throw new Error('STACK_DB_TIMEOUTS must be on or off');
  }
  const out = switchedOn === 'on'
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

/** What an opener may set besides the schema. */
export interface OpenDbOptions {
  /** This handle's clocks; the `STACK_DB_*_TIMEOUT_MS` variables still win. */
  timeouts?: Partial<DbTimeouts>;
}

function open<TSchema extends Record<string, unknown>>(connectionString: string, schema: TSchema, options: OpenDbOptions = {}) {
  const client = postgres(connectionString, {
    max: poolMax(),
    idle_timeout: 30,
    connect_timeout: 10,
    // Sent as startup parameters on every connection. Behind a transaction-pooling pgbouncer the bouncer must accept
    // them (`ignore_startup_parameters` drops them, `track_extra_parameters` passes them on); each can be turned off
    // with its variable set to 0.
    connection: timeoutConnectionParameters(dbTimeouts(options.timeouts)),
    // A managed Postgres service fronts the DB with pgbouncer in transaction-pooling
    // mode. prepare:false is required there (prepared statements aren't
    // supported and trigger connection errors). max_lifetime recycles client
    // connections so we never reuse a server connection pgbouncer has already
    // closed — the cause of `write CONNECTION_CLOSED ... pgbouncer` errors
    // (Sentry STACK-API-H, 2026-06).
    max_lifetime: 60 * 30,
    prepare: false,
  });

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
