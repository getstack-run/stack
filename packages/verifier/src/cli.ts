#!/usr/bin/env node
// stack-verify CLI — `npx @getstackrun/verify pack.json [flags]`.
//
// Reads a manifest JSON from disk (or stdin via `-`), runs the full
// verifier, prints a human-friendly or `--json` summary, and exits
// with 0 (valid) or 1 (invalid). Designed for grep-friendly output
// in CI pipelines + auditor scripts.

import { readFileSync } from 'node:fs';
import { argv, stdin, stdout, stderr, exit } from 'node:process';
import { verifyPack } from './verify.js';
import { fetchTrustRootList } from './trust.js';
import type { EvidencePackManifest, VerifyOptions, VerifyResult } from './types.js';

function printUsage(): void {
  stderr.write(
    [
      'stack-verify — offline STACK evidence-pack verifier',
      '',
      'usage:',
      '  stack-verify <pack.json> [flags]',
      '  stack-verify - < pack.json',
      '',
      'flags:',
      '  --air-gap          use embedded material only; unavailable external',
      '                     trust checks make the result incomplete.',
      '  --strict           fail on any claim_type without an inline schema.',
      '  --ignore-unknown   skip unknown claim_types with one warning. Mutually',
      '                     exclusive with --strict.',
      '',
      'trust (every signature must chain to a trusted root; the key sets inside',
      'the pack are never trusted on their own):',
      '  --trust-anchor <file>      a JWK Set of root keys you trust. Replaces the',
      '                             roots pinned in this build (repeatable). A',
      '                             self-managed deployment passes its own key here.',
      '  --include-pinned-roots     keep the pinned roots alongside --trust-anchor.',
      '  --trust-roots <file>       a signed trust root list (repeatable). Its keys',
      '                             count only if a trusted root signed it and it',
      '                             has not expired.',
      '  --fetch-trust-roots <url>  fetch a signed trust root list over https. TLS',
      '                             is not trust: the root signature is checked.',
      '  --activity         reconstruct mission activity from signed claim envelopes.',
      '  --replay           compatibility alias for --activity.',
      '  --json             machine-readable output.',
      '  --help             this text.',
      '',
      'examples:',
      '  npx @getstackrun/verify pack.json --air-gap',
      '  npx @getstackrun/verify pack.json --strict --json | jq',
      '  npx @getstackrun/verify pack.json --trust-anchor my-deployment-jwks.json',
      '',
    ].join('\n'),
  );
}

/** A trust anchor file is a JWK Set (`{"keys": [...]}`), an array of JWKs or one JWK. */
function readJwksFile(file: string): Array<Record<string, unknown>> {
  const parsed = JSON.parse(readFileSync(file, 'utf8')) as unknown;
  if (Array.isArray(parsed)) return parsed as Array<Record<string, unknown>>;
  if (parsed && typeof parsed === 'object') {
    const keys = (parsed as { keys?: unknown }).keys;
    if (Array.isArray(keys)) return keys as Array<Record<string, unknown>>;
    if (keys === undefined) return [parsed as Record<string, unknown>];
  }
  throw new Error(`${file} is not a JWK Set`);
}

async function readStdin(): Promise<string> {
  return new Promise((resolve, reject) => {
    let data = '';
    stdin.setEncoding('utf8');
    stdin.on('data', (chunk: string) => {
      data += chunk;
    });
    stdin.on('end', () => resolve(data));
    stdin.on('error', reject);
  });
}

async function main(): Promise<void> {
  const args = argv.slice(2);
  if (args.includes('--help') || args.length === 0) {
    printUsage();
    exit(args.length === 0 ? 2 : 0);
  }

  if (args.includes('--fresh-jwks')) {
    stderr.write(
      'error: --fresh-jwks was removed. Keys are trusted only through the pinned roots, ' +
        '--trust-anchor, --trust-roots or --fetch-trust-roots.\n',
    );
    exit(2);
  }

  // Flags that take a value, and the positional pack path.
  const VALUE_FLAGS = new Set(['--trust-anchor', '--trust-roots', '--fetch-trust-roots']);
  const values = new Map<string, string[]>();
  let positional: string | undefined;
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i]!;
    if (VALUE_FLAGS.has(arg)) {
      const value = args[i + 1];
      if (value === undefined || value.startsWith('--')) {
        stderr.write(`error: ${arg} needs a value\n`);
        exit(2);
      }
      values.set(arg, [...(values.get(arg) ?? []), value]);
      i += 1;
    } else if (!arg.startsWith('--') && positional === undefined) {
      positional = arg;
    }
  }

  const airGap = args.includes('--air-gap');
  const options: VerifyOptions = {
    airGap,
    strict: args.includes('--strict'),
    ignoreUnknown: args.includes('--ignore-unknown'),
    activity: args.includes('--activity'),
    replay: args.includes('--replay'),
  };
  const jsonOut = args.includes('--json');

  try {
    const anchorFiles = values.get('--trust-anchor') ?? [];
    if (anchorFiles.length > 0) {
      options.trustAnchors = anchorFiles.flatMap((file) => readJwksFile(file));
      if (args.includes('--include-pinned-roots')) options.includePinnedRoots = true;
    }
    const lists: unknown[] = (values.get('--trust-roots') ?? []).map((file) =>
      JSON.parse(readFileSync(file, 'utf8')) as unknown);
    const urls = values.get('--fetch-trust-roots') ?? [];
    if (urls.length > 0 && airGap) {
      stderr.write('error: --fetch-trust-roots needs the network; it cannot be used with --air-gap\n');
      exit(2);
    }
    for (const url of urls) lists.push(await fetchTrustRootList(url));
    if (lists.length > 0) options.trustRootLists = lists;
  } catch (err) {
    stderr.write(`error: cannot load trust material: ${(err as Error).message}\n`);
    exit(2);
  }

  // Positional: pack path or '-' for stdin.
  if (!positional) {
    stderr.write('error: pack path required (or pass `-` to read stdin)\n');
    exit(2);
  }

  let raw: string;
  try {
    raw = positional === '-' ? await readStdin() : readFileSync(positional, 'utf8');
  } catch (err) {
    stderr.write(`error: cannot read pack: ${(err as Error).message}\n`);
    exit(2);
  }

  let manifest: EvidencePackManifest;
  try {
    manifest = JSON.parse(raw) as EvidencePackManifest;
  } catch (err) {
    stderr.write(`error: pack is not valid JSON: ${(err as Error).message}\n`);
    exit(2);
  }

  let result: VerifyResult;
  try {
    result = await verifyPack(manifest, options);
  } catch (err) {
    stderr.write(`error: verifier threw: ${(err as Error).message}\n`);
    exit(1);
  }

  if (jsonOut) {
    stdout.write(JSON.stringify(result, null, 2) + '\n');
  } else {
    printHumanReport(result);
  }

  exit(result.valid ? 0 : 1);
}

function printHumanReport(result: VerifyResult): void {
  for (const check of result.checks) {
    const mark =
      check.outcome === 'pass'
        ? '✓'
        : check.outcome === 'fail'
          ? '✗'
          : check.outcome === 'warn'
            ? '⚠'
            : '•';
    stdout.write(`${mark} ${check.name}${check.detail ? ' — ' + check.detail : ''}\n`);
  }
  stdout.write('\n');
  stdout.write(`valid: ${result.valid}\n`);
  stdout.write(`anchored: ${result.anchored}\n`);
  stdout.write(`complete: ${result.complete}\n`);
  stdout.write(`pack_id: ${result.pack_id ?? '-'}\n`);
  stdout.write(
    `scope: ${result.scope ? `${result.scope.kind}:${result.scope.ref}` : '-'}\n`,
  );
  stdout.write(`claim_count: ${result.claim_count}\n`);
  if (result.timespan) {
    stdout.write(
      `timespan: ${new Date(result.timespan[0]).toISOString()} → ${new Date(result.timespan[1]).toISOString()}\n`,
    );
  }
  stdout.write(`revoked_at_export: ${result.revoked_at_export}\n`);
  stdout.write(`unknown_claim_types: ${result.unknown_claim_types}\n`);
  stdout.write(`external_anchors_verified: ${result.external_anchors_verified}\n`);
  if (result.activity) {
    stdout.write('\nactivity:\n');
    stdout.write(JSON.stringify(result.activity, null, 2) + '\n');
  }
  if (result.errors.length > 0) {
    stdout.write('\nerrors:\n');
    for (const e of result.errors) {
      stdout.write(`  [${e.code}] ${e.message}\n`);
    }
  }
  if (result.warnings.length > 0) {
    stdout.write('\nwarnings:\n');
    for (const w of result.warnings) {
      stdout.write(`  [${w.code}] ${w.message}\n`);
    }
  }
}

main().catch((err) => {
  stderr.write(`unhandled: ${(err as Error).stack ?? (err as Error).message}\n`);
  exit(1);
});
