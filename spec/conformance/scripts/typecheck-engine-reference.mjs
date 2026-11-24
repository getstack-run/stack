#!/usr/bin/env node
// Type-checks the reference tests that need a deployment's own layer, when there are
// any. Without them there is nothing to check and the script succeeds, so a
// repository that holds only the open parts still passes.

import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
if (!existsSync(join(root, 'reference', 'hosted'))) {
  console.log('no hosted reference tests here; nothing to type-check');
  process.exit(0);
}
const tsc = join(root, '..', '..', 'node_modules', 'typescript-native', 'bin', 'tsc');
const run = spawnSync(process.execPath, [tsc, '--noEmit', '-p', 'reference/tsconfig.json'], { cwd: root, stdio: 'inherit' });
process.exit(run.status ?? 1);
