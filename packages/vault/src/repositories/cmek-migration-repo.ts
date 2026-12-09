import { and, eq, sql } from 'drizzle-orm';
import { type Database, cmekMigrations } from '@stack/shared';

type DbTransaction = Parameters<Parameters<Database['transaction']>[0]>[0];

export type MigrationDirection = 'enable' | 'disable';
export type MigrationStatus = 'pending' | 'running' | 'completed' | 'failed';

export interface CmekMigrationRow {
  id: string;
  operator_id: string;
  direction: MigrationDirection;
  table_name: string;
  rows_total: number;
  rows_done: number;
  status: MigrationStatus;
  error: string | null;
  started_at: Date | null;
  completed_at: Date | null;
  created_at: Date;
  updated_at: Date;
  /** Failed attempts since the row was last asked for. */
  attempts: number;
  /** When a failed row is tried again; null on a failed row is a final failure (CMEK_REVOKED). */
  next_attempt_at: Date | null;
  /** The key of the last row the current pass finished, which the next tick goes on after. */
  resume_after: string | null;
  /** Rows the current pass re-encrypted; a pass that ends with none proves the store is under the target key. */
  pass_rewritten: number;
}

/**
 * Persistence for the CMEK migration worker's per-table progress.
 * The (operator_id, direction, table_name) unique index makes the worker
 * idempotent: re-running an enable after a crash UPSERTs into the same row.
 */
export class CmekMigrationRepository {
  constructor(private db: Database) {}

  async upsertPending(
    id: string,
    operatorId: string,
    direction: MigrationDirection,
    tableName: string,
    transaction?: DbTransaction,
  ): Promise<CmekMigrationRow> {
    const executor = transaction ?? this.db;
    const [row] = await executor
      .insert(cmekMigrations)
      .values({
        id,
        operator_id: operatorId,
        direction,
        table_name: tableName,
        rows_total: 0,
        rows_done: 0,
        status: 'pending',
      })
      .onConflictDoUpdate({
        target: [cmekMigrations.operator_id, cmekMigrations.direction, cmekMigrations.table_name],
        // Asking again restarts a store that failed, from the beginning and with its attempts cleared. A store that is
        // pending, running (a worker is on it, with its place kept) or completed is left as it is.
        set: {
          status: sql`case when ${cmekMigrations.status} = 'failed' then 'pending' else ${cmekMigrations.status} end`,
          rows_done: sql`case when ${cmekMigrations.status} = 'failed' then 0 else ${cmekMigrations.rows_done} end`,
          error: sql`case when ${cmekMigrations.status} = 'failed' then null else ${cmekMigrations.error} end`,
          attempts: sql`case when ${cmekMigrations.status} = 'failed' then 0 else ${cmekMigrations.attempts} end`,
          next_attempt_at: sql`case when ${cmekMigrations.status} = 'failed' then null else ${cmekMigrations.next_attempt_at} end`,
          resume_after: sql`case when ${cmekMigrations.status} = 'failed' then null else ${cmekMigrations.resume_after} end`,
          pass_rewritten: sql`case when ${cmekMigrations.status} = 'failed' then 0 else ${cmekMigrations.pass_rewritten} end`,
          updated_at: new Date(),
        },
      })
      .returning();
    return row as CmekMigrationRow;
  }

  async markRunning(id: string, rowsTotal: number, transaction?: DbTransaction): Promise<void> {
    const executor = transaction ?? this.db;
    await executor
      .update(cmekMigrations)
      .set({
        status: 'running',
        rows_total: rowsTotal,
        started_at: new Date(),
        updated_at: new Date(),
      })
      .where(eq(cmekMigrations.id, id));
  }

  /** Begin a pass over the store from its first row: running, its count, nothing done or re-encrypted yet. */
  async startPass(id: string, rowsTotal: number): Promise<void> {
    await this.db
      .update(cmekMigrations)
      .set({
        status: 'running',
        rows_total: rowsTotal,
        rows_done: 0,
        resume_after: null,
        pass_rewritten: 0,
        error: null,
        next_attempt_at: null,
        started_at: sql`coalesce(${cmekMigrations.started_at}, now())`,
        updated_at: new Date(),
      })
      .where(eq(cmekMigrations.id, id));
  }

  /** One page of the pass is done: the key it ended on, how many rows it read and how many it re-encrypted. */
  async savePage(id: string, page: { resumeAfter: string; rows: number; rewritten: number }): Promise<void> {
    await this.db
      .update(cmekMigrations)
      .set({
        resume_after: page.resumeAfter,
        rows_done: sql`${cmekMigrations.rows_done} + ${page.rows}`,
        pass_rewritten: sql`${cmekMigrations.pass_rewritten} + ${page.rewritten}`,
        updated_at: new Date(),
      })
      .where(eq(cmekMigrations.id, id));
  }

  /** A failed store whose retry is due goes on from where it stopped. */
  async resumeRunning(id: string): Promise<void> {
    await this.db
      .update(cmekMigrations)
      .set({ status: 'running', next_attempt_at: null, updated_at: new Date() })
      .where(and(eq(cmekMigrations.id, id), eq(cmekMigrations.status, 'failed')));
  }

  async bumpProgress(id: string, delta: number): Promise<void> {
    await this.db
      .update(cmekMigrations)
      .set({
        rows_done: sql`${cmekMigrations.rows_done} + ${delta}`,
        updated_at: new Date(),
      })
      .where(eq(cmekMigrations.id, id));
  }

  async markCompleted(id: string, transaction?: DbTransaction): Promise<void> {
    const executor = transaction ?? this.db;
    await executor
      .update(cmekMigrations)
      .set({
        status: 'completed',
        completed_at: new Date(),
        resume_after: null,
        error: null,
        next_attempt_at: null,
        updated_at: new Date(),
      })
      .where(eq(cmekMigrations.id, id));
  }

  /**
   * The store failed. `retryAt` is when the worker tries it again (from where it stopped); null makes the failure final
   * until the migration is asked for again (a CMEK_REVOKED key).
   */
  async markFailed(id: string, error: string, retryAt: Date | null = null): Promise<void> {
    await this.db
      .update(cmekMigrations)
      .set({
        status: 'failed',
        error: error.slice(0, 2000),
        attempts: sql`${cmekMigrations.attempts} + 1`,
        next_attempt_at: retryAt,
        updated_at: new Date(),
      })
      .where(eq(cmekMigrations.id, id));
  }

  async listByOperator(operatorId: string): Promise<CmekMigrationRow[]> {
    const rows = await this.db
      .select()
      .from(cmekMigrations)
      .where(eq(cmekMigrations.operator_id, operatorId));
    return rows as CmekMigrationRow[];
  }

  async listByOperatorAndDirection(
    operatorId: string,
    direction: MigrationDirection,
    transaction?: DbTransaction,
  ): Promise<CmekMigrationRow[]> {
    const executor = transaction ?? this.db;
    const rows = await executor
      .select()
      .from(cmekMigrations)
      .where(
        and(eq(cmekMigrations.operator_id, operatorId), eq(cmekMigrations.direction, direction)),
      );
    return rows as CmekMigrationRow[];
  }

  async deleteByOperator(operatorId: string, transaction?: DbTransaction): Promise<void> {
    const executor = transaction ?? this.db;
    await executor.delete(cmekMigrations).where(eq(cmekMigrations.operator_id, operatorId));
  }
}
