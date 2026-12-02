// Best-effort sample params for catalog intents. Used by the intent smoke and
// effect-classification tests, and at runtime by the send-bound check
// (utils/send-bounds.ts) to learn which method and path each send intent
// binds. It lives in a subdirectory so the registry-completeness test never
// mistakes it for a provider catalogue.
//
// Params generation is best-effort. For intents whose params have bespoke
// regex constraints (e.g., github requires "owner/repo"), an override map
// provides a known-good sample. Everything else is walked generically from
// the zod definition.

import type { z } from 'zod';
import type { Intent } from '../types.js';

// Overrides for intents where the auto-generator can't produce valid
// params because the schema uses complex regex / custom validation.
// Key is intent name; value is the params object.
export const SAMPLE_PARAM_OVERRIDES: Record<string, Record<string, unknown>> = {
  'github.create_issue':      { repo: 'acme/foo' },
  'github.comment_issue':     { repo: 'acme/foo' },
  'github.create_pr':         { repo: 'acme/foo' },
  'github.merge_pr':          { repo: 'acme/foo' },
  'github.read_repo':         { repo: 'acme/foo' },
};

// Recursively synthesize a minimal value that satisfies a zod schema.
// Returns undefined when it can't — caller decides whether to skip.
export function minimalValue(schema: z.ZodTypeAny): unknown {
  const def = (schema as unknown as { _zod: { def: ZodDef } })._zod.def;

  switch (def.type) {
    case 'string': {
      // Handle string modifiers: min length, regex, etc.
      const checks = (def.checks ?? []).map((check) => check._zod.def);
      const minCheck = checks.find((c) => c.check === 'min_length');
      const min = (minCheck?.minimum as number | undefined) ?? 1;
      const regexCheck = checks.find((c) => c.check === 'string_format' && c.format === 'regex') as { pattern: RegExp } | undefined;
      if (regexCheck) {
        // Try a battery of candidate strings covering the most common
        // patterns across the catalog. First match wins.
        for (const c of REGEX_CANDIDATES) {
          if (regexCheck.pattern.test(c) && c.length >= min) return c;
        }
        return undefined;
      }
      return 'x'.repeat(Math.max(min, 1));
    }
    case 'number':
      return 1;
    case 'boolean':
      return false;
    case 'literal':
      return (def.values as readonly unknown[])[0];
    case 'enum':
      return Object.values(def.entries as Record<string, unknown>)[0];
    case 'optional':
    case 'nullable':
    case 'default':
    case 'prefault':
      return minimalValue(def.innerType as z.ZodTypeAny);
    case 'array': {
      const minLen = (def.checks ?? []).map((check) => check._zod.def).find((c) => c.check === 'min_length')?.minimum as number | undefined;
      const count = Math.max(minLen ?? 0, 1);
      const item = minimalValue(def.element as z.ZodTypeAny);
      if (item === undefined) return undefined;
      return Array(count).fill(item);
    }
    case 'object': {
      const shape = def.shape as Record<string, z.ZodTypeAny>;
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(shape)) {
        const val = minimalValue(v);
        if (val !== undefined) out[k] = val;
        // Don't add keys that we couldn't synthesize for - optional
        // fields are fine to omit; required fields will fail safeParse
        // which the caller catches.
      }
      return out;
    }
    case 'union': {
      for (const opt of def.options as z.ZodTypeAny[]) {
        const v = minimalValue(opt);
        if (v !== undefined) return v;
      }
      return undefined;
    }
    case 'record':
      return {};
    case 'tuple': {
      const out: unknown[] = [];
      for (const item of def.items as z.ZodTypeAny[]) {
        const v = minimalValue(item);
        if (v === undefined) return undefined;
        out.push(v);
      }
      return out;
    }
    case 'pipe': {
      // A transform reads what its input schema takes; a preprocess (a transform into a schema) what the schema takes.
      const input = def.in as z.ZodTypeAny;
      const inputType = (input as unknown as { _zod: { def: ZodDef } })._zod.def.type;
      return minimalValue(inputType === 'transform' ? (def.out as z.ZodTypeAny) : input);
    }
    case 'any':
    case 'unknown':
      return 'x';
    default:
      return undefined;
  }
}

/** The parts of a Zod schema's definition this walk reads. */
interface ZodDef {
  type: string;
  checks?: Array<{ _zod: { def: { check: string; format?: string; minimum?: unknown } } }>;
  [key: string]: unknown;
}

const REGEX_CANDIDATES = [
  'x', 'foo', 'foo-bar', 'foo_bar', 'abc123',
  'owner/repo', 'acme/foo', 'acme/foo-bar',
  'workspace/repo-slug',
  'appXXXXXXXXXXXXXX', 'tblXXXXXXXXXXXXXX', 'recXXXXXXXXXXXXXX',
  'C01234567', 'U01234567',
  '123', '12345', '1234567890',
  '12345678901', '123456789012345', '1234567890123456', '12345678901234567890',
  'user@example.com', 'example.com',
  'cus_1234567890', 'pi_1234567890', 'ch_1234567890',
  '00000000-0000-4000-8000-000000000000',
  '01234567-89ab-cdef-0123-456789abcdef',
  '+14155550123', '+447700900123',
  'us-east-1', 'eu-west-1',
  // Cloudflare zone / account / object IDs: 32-char lowercase hex
  '0123456789abcdef0123456789abcdef',
  // PagerDuty: P + 6 alphanumeric uppercase
  'PABC123', 'PXYZ789',
  // Generic 16/24/32-char alphanumerics, uppercase variants
  'ABCDEF1234567890',
  'ABCDEF1234567890ABCDEF12',
  // NanoID-style
  'V1StGXR8_Z5jdHi6B-myT',
  // Coinbase product_id: BASE-QUOTE (e.g., BTC-USD)
  'BTC-USD', 'ETH-USD', 'BTC-EUR',
  // Shopify shop host: <shop>.myshopify.com
  'acme.myshopify.com', 'foo-bar.myshopify.com',
];

/** Sample params for an intent that pass its own schema, or undefined. */
export function sampleParams(intent: Intent): Record<string, unknown> | undefined {
  const params = SAMPLE_PARAM_OVERRIDES[intent.name]
    ?? (minimalValue(intent.params as z.ZodTypeAny) as Record<string, unknown> | undefined);
  if (params === undefined) return undefined;
  return intent.params.safeParse(params).success ? params : undefined;
}
