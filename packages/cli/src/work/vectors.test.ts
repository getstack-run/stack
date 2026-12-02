import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { checkHash, folderRepositoryKey, repositoryKeyFromLocator, unitSetHash, canonicalUnitSet, type HashedUnitSet } from './repository.js';

// The shared vectors in spec/work-units/vectors/hashes.json define the hashes; the CLI must reproduce every one.
const root = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..', '..', '..');

interface Vectors {
  repository_key: Array<{ locator: string; canonical: string; key: string; label: string }>;
  folder_key: Array<{ name: string; key: string; label: string }>;
  check_hash: Array<{ command: string; sha256: string }>;
  unit_set_hash: Array<{ name: string; set: HashedUnitSet; canonical: string; sha256: string }>;
}

const vectors = JSON.parse(readFileSync(resolve(root, 'spec', 'work-units', 'vectors', 'hashes.json'), 'utf8')) as Vectors;

describe('work-unit hash vectors', () => {
  it('has vectors of every kind', () => {
    for (const list of [vectors.repository_key, vectors.folder_key, vectors.check_hash, vectors.unit_set_hash]) expect(list.length).toBeGreaterThan(0);
  });

  for (const v of vectors.repository_key) {
    it(`repository key of ${v.locator}`, () => {
      expect(repositoryKeyFromLocator(v.locator)).toEqual({ key: v.key, label: v.label, canonical: v.canonical });
    });
  }

  for (const v of vectors.folder_key) {
    it(`folder key of ${JSON.stringify(v.name)}`, () => {
      expect(folderRepositoryKey(v.name)).toEqual({ key: v.key, label: v.label, canonical: null });
    });
  }

  for (const v of vectors.check_hash) {
    it(`check hash of ${JSON.stringify(v.command)}`, () => {
      expect(checkHash(v.command)).toBe(v.sha256);
    });
  }

  for (const v of vectors.unit_set_hash) {
    it(`unit set hash: ${v.name}`, () => {
      expect(canonicalUnitSet(v.set)).toBe(v.canonical);
      expect(unitSetHash(v.set)).toBe(v.sha256);
    });
  }
});
