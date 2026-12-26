import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { readMigrationFiles } from 'drizzle-orm/migrator';
import type postgres from 'postgres';

// drizzle's migrate() applies only the journal entries whose `when` is later than the newest row it has recorded. Two branches
// that each add a migration interleave their `when` values when they are merged, and a database that already ran the later
// branch's files then skips the earlier one for good, with no message: the release reports success and the schema lacks it.
// Before drizzle runs, every journal entry older than the newest recorded row is looked for in the record, by its file's hash or
// by its `when` (an edited file keeps its `when`; a renumbered one keeps its hash). One that is in neither was skipped. It is run
// now, in journal order, when its file says it can run twice; otherwise nothing is run and the release stops, naming it.

/** The words a migration file carries when every statement in it can run again on a database that already has it. */
export const GUARDED_MARKER = /Guarded, so the file can run twice\./;

export interface JournalMigration {
  tag: string;
  /** The journal entry's `when`, which drizzle records as the row's `created_at`. */
  folderMillis: number;
  /** drizzle's hash of the file, recorded as the row's `hash`. */
  hash: string;
  guarded: boolean;
}

export interface RecordedMigration {
  hash: string;
  createdAt: number;
}

/** The journal entries drizzle will never apply on a database with this record: older than its newest row and not in it. */
export function skippedMigrations<T extends JournalMigration>(journal: readonly T[], recorded: readonly RecordedMigration[]): T[] {
  if (recorded.length === 0) return [];
  const newest = Math.max(...recorded.map((row) => row.createdAt));
  const hashes = new Set(recorded.map((row) => row.hash));
  const times = new Set(recorded.map((row) => row.createdAt));
  return journal.filter((entry) => entry.folderMillis <= newest && !hashes.has(entry.hash) && !times.has(entry.folderMillis));
}

/** The journal entries this database has yet to run, in journal order: those later than its newest recorded row. */
export function pendingMigrations<T extends JournalMigration>(journal: readonly T[], recorded: readonly RecordedMigration[]): T[] {
  if (recorded.length === 0) return [];
  const newest = Math.max(...recorded.map((row) => row.createdAt));
  return journal.filter((entry) => entry.folderMillis > newest);
}

/** A skipped migration whose file does not say it can run twice: nothing was run, and a person decides. */
export class SkippedMigrationError extends Error {
  constructor(readonly tags: readonly string[]) {
    super(`skipped migrations that cannot run twice: ${tags.join(', ')}`);
    this.name = 'SkippedMigrationError';
  }
}

interface FolderMigration extends JournalMigration {
  statements: string[];
}

function readFolder(folder: string): FolderMigration[] {
  const journal = JSON.parse(readFileSync(join(folder, 'meta', '_journal.json'), 'utf-8')) as { entries: Array<{ tag: string }> };
  const files = readMigrationFiles({ migrationsFolder: folder });
  return journal.entries.map((entry, index) => {
    const file = files[index];
    if (!file) throw new Error(`the journal entry ${entry.tag} has no migration file`);
    return {
      tag: entry.tag,
      folderMillis: file.folderMillis,
      hash: file.hash,
      guarded: GUARDED_MARKER.test(readFileSync(join(folder, `${entry.tag}.sql`), 'utf-8')),
      statements: file.sql,
    };
  });
}

/** Postgres codes of a lock clash with a running query: a deadlock, and a lock wait past the file's own lock_timeout. */
const LOCK_CLASH = new Set(['40P01', '55P03']);
const ATTEMPTS = 10;

/** What this database recorded, or null when drizzle has never migrated it. */
async function readRecord(client: postgres.Sql): Promise<RecordedMigration[] | null> {
  const [table] = await client<Array<{ present: boolean }>>`select to_regclass('drizzle.__drizzle_migrations') is not null as present`;
  if (!table?.present) return null;
  const rows = await client<Array<{ hash: string; created_at: string | number }>>`select hash, created_at from drizzle.__drizzle_migrations`;
  return rows.map((row) => ({ hash: row.hash, createdAt: Number(row.created_at) }));
}

/**
 * Runs one migration in its own transaction with its record row. When it clashes with a running query over a lock, Postgres has
 * undone all of it, so it is run again after a pause; any other error is thrown at once.
 */
async function runOne(client: postgres.Sql, migration: FolderMigration, pauseMs: number): Promise<void> {
  for (let attempt = 1; ; attempt += 1) {
    try {
      await client.begin(async (tx) => {
        for (const statement of migration.statements) await tx.unsafe(statement);
        await tx.unsafe('insert into drizzle.__drizzle_migrations (hash, created_at) values ($1, $2)', [migration.hash, migration.folderMillis]);
      });
      return;
    } catch (error) {
      const code = (error as { code?: unknown } | null)?.code;
      if (attempt >= ATTEMPTS || typeof code !== 'string' || !LOCK_CLASH.has(code)) throw error;
      await new Promise((resolve) => setTimeout(resolve, pauseMs * attempt));
    }
  }
}

/**
 * Runs the migrations drizzle skipped on this database (see the header), each in its own transaction with its record row, and
 * returns their tags. A database drizzle has never migrated has no record and nothing skipped. Throws `SkippedMigrationError`
 * before running anything when one of them is not guarded.
 */
export async function runSkippedMigrations(client: postgres.Sql, folder: string, pauseMs = 500): Promise<string[]> {
  const recorded = await readRecord(client);
  if (!recorded) return [];
  const skipped = skippedMigrations(readFolder(folder), recorded);
  const unguarded = skipped.filter((migration) => !migration.guarded);
  if (unguarded.length > 0) throw new SkippedMigrationError(unguarded.map((migration) => migration.tag));
  for (const migration of skipped) await runOne(client, migration, pauseMs);
  return skipped.map((migration) => migration.tag);
}

/**
 * Runs this release's migrations one transaction each, in journal order, and returns their tags. drizzle runs them all in one
 * transaction, which keeps every table lock until the last file is done: a running query that reads two of those tables in the
 * other order then deadlocks with the release. One at a time, a lock lasts as long as its own file. When a file fails, the ones
 * before it stay, recorded, and the next release goes on from there; the running version already has to work with each of them,
 * because it serves until the new one is up. An empty or never migrated database has no queries to clash with and is left to drizzle.
 */
export async function runPendingMigrations(client: postgres.Sql, folder: string, pauseMs = 500): Promise<string[]> {
  const pending = pendingMigrations(readFolder(folder), (await readRecord(client)) ?? []);
  for (const migration of pending) await runOne(client, migration, pauseMs);
  return pending.map((migration) => migration.tag);
}
