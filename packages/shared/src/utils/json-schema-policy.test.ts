import { describe, expect, it } from 'vitest';
import {
  JSON_SCHEMA_LIMITS,
  SchemaCompileCache,
  assertBoundedJsonValue,
  assertSafeJsonSchema,
  stripLegacySchemaIds,
} from './json-schema-policy.js';

describe('safe JSON Schema policy', () => {
  it('accepts and bounds the supported structural subset', () => {
    expect(() => assertSafeJsonSchema({
      $schema: 'http://json-schema.org/draft-07/schema#',
      type: 'object',
      properties: {
        name: { type: 'string', maxLength: 64, pattern: '^[a-z0-9_-]+$' },
        count: { type: 'integer', minimum: 0, maximum: 100 },
        tags: { type: 'array', maxItems: 10, items: { type: 'string', maxLength: 32 } },
      },
      required: ['name'],
      additionalProperties: false,
    })).not.toThrow();
  });

  it.each(['$ref', 'anyOf', 'oneOf', 'allOf', 'not', 'patternProperties']) (
    'rejects the unbounded keyword %s',
    (keyword) => {
      expect(() => assertSafeJsonSchema({ type: 'object', [keyword]: [] }))
        .toThrow("safe JSON Schema subset");
    },
  );

  it('rejects excessive nesting and node counts', () => {
    let deep: Record<string, unknown> = { type: 'string' };
    for (let i = 0; i <= JSON_SCHEMA_LIMITS.maxSchemaDepth; i++) {
      deep = { type: 'array', items: deep };
    }
    expect(() => assertSafeJsonSchema(deep)).toThrow('depth limit');

    const properties = Object.fromEntries(
      Array.from({ length: JSON_SCHEMA_LIMITS.maxPropertiesPerObject + 1 }, (_, i) => [
        `field_${i}`,
        { type: 'string' },
      ]),
    );
    expect(() => assertSafeJsonSchema({ type: 'object', properties })).toThrow('property limit');
  });

  it('rejects regex features that can create pathological match work', () => {
    expect(() => assertSafeJsonSchema({
      type: 'string',
      maxLength: 4096,
      pattern: '^(a+)+$',
    })).toThrow('unsupported regular-expression features');
    expect(() => assertSafeJsonSchema({ type: 'string', pattern: '^a+$' }))
      .toThrow('requires maxLength');
  });

  it('rejects oversized schemas', () => {
    expect(() => assertSafeJsonSchema({
      type: 'object',
      description: 'x'.repeat(JSON_SCHEMA_LIMITS.maxSchemaBytes),
    })).toThrow('byte limit');
  });
});

describe('bounded JSON values', () => {
  it('accepts ordinary JSON and rejects cycles and excessive depth', () => {
    expect(() => assertBoundedJsonValue({ value: ['synthetic', 1, true, null] })).not.toThrow();

    const cyclic: Record<string, unknown> = {};
    cyclic.self = cyclic;
    expect(() => assertBoundedJsonValue(cyclic)).toThrow('acyclic');

    let deep: Record<string, unknown> = {};
    for (let i = 0; i <= JSON_SCHEMA_LIMITS.maxInstanceDepth; i++) deep = { child: deep };
    expect(() => assertBoundedJsonValue(deep)).toThrow('depth limit');
  });

  it('rejects values over the byte ceiling', () => {
    expect(() => assertBoundedJsonValue({ value: 'x'.repeat(JSON_SCHEMA_LIMITS.maxInstanceBytes) }))
      .toThrow('byte limit');
  });
});

describe('schemas that name themselves', () => {
  it('refuses $id, $anchor and $dynamicAnchor on a new schema, at the root and nested', () => {
    expect(() => assertSafeJsonSchema({ $id: 'https://example.test/s', type: 'object' })).toThrow(/may not name itself/);
    expect(() => assertSafeJsonSchema({ type: 'object', properties: { a: { $anchor: 'a', type: 'string' } } })).toThrow(/may not name itself/);
    expect(() => assertSafeJsonSchema({ type: 'array', items: { $dynamicAnchor: 'x', type: 'string' } })).toThrow(/may not name itself/);
  });

  it('strips the $id a stored schema may carry, everywhere the policy reads a schema, and nothing else', () => {
    const stored = {
      $id: 'https://example.test/root',
      type: 'object',
      properties: {
        $id: { $id: 'inner', type: 'string', maxLength: 10, default: '$id' },
        list: { type: 'array', items: { $id: 'item', type: 'object', additionalProperties: { $id: 'ap', type: 'number' } } },
      },
      const: { $id: 'kept as a value' },
    };
    const stripped = stripLegacySchemaIds(stored);
    expect(stripped).toEqual({
      type: 'object',
      properties: {
        $id: { type: 'string', maxLength: 10, default: '$id' },
        list: { type: 'array', items: { type: 'object', additionalProperties: { type: 'number' } } },
      },
      const: { $id: 'kept as a value' },
    });
    // The stored row is not changed.
    expect(stored.$id).toBe('https://example.test/root');
    expect(() => assertSafeJsonSchema(stripped)).not.toThrow();
  });
});

describe('SchemaCompileCache', () => {
  it('keeps at most its size, evicts the least recently used and releases the exact schema object it compiled', () => {
    const released: Array<Record<string, unknown>> = [];
    const cache = new SchemaCompileCache<number>((schema) => released.push(schema), 2);
    const a = { n: 1 };
    const b = { n: 2 };
    const c = { n: 3 };
    let compiles = 0;
    const compile = () => ++compiles;
    cache.getOrCompile('a', a, compile);
    cache.getOrCompile('b', b, compile);
    expect(cache.getOrCompile('a', { n: 1 }, compile)).toBe(1); // a hit, and now the most recent
    cache.getOrCompile('c', c, compile);
    expect(cache.size).toBe(2);
    expect(released).toEqual([b]);
    expect(released[0]).toBe(b);
    expect(compiles).toBe(3);
  });

  it('stays bounded when the release throws', () => {
    const cache = new SchemaCompileCache<number>(() => { throw new Error('cannot forget'); }, 3);
    for (let i = 0; i < 50; i++) cache.getOrCompile(String(i), { i }, () => i);
    expect(cache.size).toBe(3);
  });
});
