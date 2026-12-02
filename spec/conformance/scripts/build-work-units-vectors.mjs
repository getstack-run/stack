#!/usr/bin/env node
// Copies the test vectors of the work-units specification (spec/work-units/vectors) into fixtures/work-units, which is
// what the published kit carries, so the `work-units` suite runs wherever the kit is installed. The specification's
// folder is the source: edit the vectors there. `--check` fails if the copy on disk differs from a fresh one.

import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const SOURCE = join(HERE, '..', '..', 'work-units', 'vectors');
const OUT = join(HERE, '..', 'fixtures', 'work-units');
const check = process.argv.includes('--check');

const names = readdirSync(SOURCE).filter((name) => name.endsWith('.json')).sort();
const stale = [];
for (const name of names) {
  const content = readFileSync(join(SOURCE, name), 'utf8').replaceAll('\r\n', '\n');
  const target = join(OUT, name);
  const current = existsSync(target) ? readFileSync(target, 'utf8').replaceAll('\r\n', '\n') : null;
  if (current === content) continue;
  stale.push(name);
  if (!check) {
    mkdirSync(OUT, { recursive: true });
    writeFileSync(target, content, 'utf8');
  }
}
if (existsSync(OUT)) {
  for (const name of readdirSync(OUT)) if (!names.includes(name)) stale.push(`${name} (no longer in the specification)`);
}
if (check && stale.length > 0) {
  console.error(`fixtures/work-units differs from spec/work-units/vectors: ${stale.join(', ')}. Run node scripts/build-work-units-vectors.mjs.`);
  process.exit(1);
}
console.log(check ? 'fixtures/work-units is current' : `fixtures/work-units: ${stale.length} file(s) written`);
