import { describe, expect, it } from 'vitest';
import { GUARDED_MARKER, pendingMigrations, skippedMigrations, type JournalMigration } from './migration-order.js';

const entry = (tag: string, folderMillis: number, guarded = true): JournalMigration => ({ tag, folderMillis, hash: `hash-${tag}`, guarded });
const row = (migration: JournalMigration, overrides: Partial<{ hash: string; createdAt: number }> = {}) => ({
  hash: migration.hash,
  createdAt: migration.folderMillis,
  ...overrides,
});

describe('the migrations drizzle would skip', () => {
  const first = entry('0265_first', 1000);
  const merged = entry('0266_from_main', 1100);
  const later = entry('0267_from_branch', 2000);
  const latest = entry('0268_from_branch', 3000);

  it('finds an entry older than the newest recorded row that is not in the record', () => {
    expect(skippedMigrations([first, merged, later, latest], [row(first), row(later), row(latest)])).toEqual([merged]);
  });

  it('leaves entries newer than the newest recorded row to drizzle', () => {
    expect(skippedMigrations([first, merged, later, latest], [row(first)])).toEqual([]);
  });

  it('finds nothing on a database drizzle has never migrated', () => {
    expect(skippedMigrations([first, merged], [])).toEqual([]);
  });

  it('counts an entry whose file was edited after it ran as recorded, by its time', () => {
    expect(skippedMigrations([first, merged, later], [row(first), row(merged, { hash: 'an older hash' }), row(later)])).toEqual([]);
  });

  it('counts an entry renumbered after it ran as recorded, by its hash', () => {
    expect(skippedMigrations([first, merged, later], [row(first), row(merged, { createdAt: 900 }), row(later)])).toEqual([]);
  });

  it('returns them in journal order', () => {
    const second = entry('0266_second', 1200);
    expect(skippedMigrations([first, merged, second, later], [row(first), row(later)]).map((m) => m.tag)).toEqual(['0266_from_main', '0266_second']);
  });
});

describe('the migrations a release runs', () => {
  const first = entry('0265_first', 1000);
  const second = entry('0266_second', 2000, false);
  const third = entry('0267_third', 3000);

  it('are the entries later than the newest recorded row, in journal order, guarded or not', () => {
    expect(pendingMigrations([first, second, third], [row(first)])).toEqual([second, third]);
    expect(pendingMigrations([first, second, third], [row(first), row(third)])).toEqual([]);
  });

  it('are none on a database drizzle has never migrated: drizzle runs the whole chain there', () => {
    expect(pendingMigrations([first, second], [])).toEqual([]);
  });
});

describe('the guarded marker', () => {
  it('is the sentence the guarded migration files carry', () => {
    expect(GUARDED_MARKER.test('-- Additive: one nullable column and one partial index. Guarded, so the file can run twice.')).toBe(true);
    expect(GUARDED_MARKER.test('-- Not guarded.')).toBe(false);
  });
});
