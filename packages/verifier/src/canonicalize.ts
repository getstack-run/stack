/**
 * Recursive canonical JSON serialiser. Mirrors the producer-side
 * helper in `@stack/shared/utils/json-canonicalize.ts` — duplicated
 * here intentionally so this package has zero STACK runtime deps.
 *
 * Object keys sorted lexicographically at every depth; arrays
 * preserve order; primitives use `JSON.stringify` for natural
 * quoting/encoding. Output is a single-line string with no
 * whitespace.
 *
 * RFC 8785 JCS approximation for the value shapes STACK emits
 * (integers + strings + booleans + nulls + arrays + objects). Floats
 * would need additional ECMAScript ToString handling per JCS Section
 * 3.2.2.3; not used in any STACK claim payload schema today.
 *
 * It must produce exactly what the producer's copy produces, including for
 * values JSON has no form for (an `undefined` property is left out;
 * `undefined` in an array is written as nothing, not JSON's `null`; a
 * function or symbol is written `null`; a top-level `undefined` returns
 * `undefined`): see the producer's header. A parity test holds the two to
 * the same output.
 */
export function canonicalize(value: unknown): string {
  if (value === null || value === undefined) return JSON.stringify(value);
  const t = typeof value;
  if (t === 'number' || t === 'string' || t === 'boolean') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map(canonicalize).join(',') + ']';
  }
  if (t === 'object') {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj).sort();
    const parts: string[] = [];
    for (const k of keys) {
      const v = obj[k];
      if (v === undefined) continue;
      parts.push(JSON.stringify(k) + ':' + canonicalize(v));
    }
    return '{' + parts.join(',') + '}';
  }
  return 'null';
}
