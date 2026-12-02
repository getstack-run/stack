import { toJSONSchema, type ZodType } from 'zod';

// The one place a Zod schema becomes JSON Schema: the MCP tool listing, the generated specification, the OpenAPI
// documents and the published claim schemas all go through it. Zod 4 renders JSON Schema itself; this fixes the options
// every surface uses and keeps the shape the schemas have always been published in, so a Zod upgrade never changes a
// published contract (the claim schemas are pinned by content hash and are additive-only).

/** How a schema that is used in more than one place is written. */
export type JsonSchemaRefs =
  /** Every use is written out in full; a schema that contains itself says `{}` where it recurs. */
  | 'inline'
  /** The first use is written out and each later one is a `$ref` to its place in the document (what a tool listing says). */
  | 'root';

export interface ZodJsonSchemaOptions {
  refs?: JsonSchemaRefs;
}

type Json = Record<string, unknown>;

interface Def {
  type?: string;
  catchall?: { _zod?: { def?: Def } };
  shape?: Record<string, ZodType>;
  checks?: Array<{ _zod?: { def?: Json } }>;
}

const SAFE = Number.MAX_SAFE_INTEGER;

const defOf = (schema: unknown): Def | undefined => (schema as { _zod?: { def?: Def } } | undefined)?._zod?.def;

function namesBound(def: Def, check: string, value: number): boolean {
  return (def.checks ?? []).some((c) => c._zod?.def?.['check'] === check && c._zod.def['value'] === value);
}

/** Whether a field may be left out: the schema takes `undefined`. (A schema that cannot be asked synchronously is not optional.) */
function takesUndefined(field: ZodType): boolean {
  try {
    return field.safeParse(undefined).success;
  } catch {
    return false;
  }
}

const STRING_KEYS: Record<string, string[]> = { min_length: ['minLength'], max_length: ['maxLength'], length_equals: ['minLength', 'maxLength'] };
/** The text checks that are a pattern the schema names (`.regex()`, `.startsWith()` and the like), not a format. */
const PATTERN_FORMATS = new Set(['regex', 'starts_with', 'ends_with', 'includes', 'lowercase', 'uppercase']);
/** The `format` a text check says, where it is not the check's own name. */
const FORMAT_NAMES: Record<string, string> = { url: 'uri', datetime: 'date-time' };

function replaceContents(node: Json, entries: Array<[string, unknown]>): void {
  for (const key of Object.keys(node)) delete node[key];
  for (const [key, value] of entries) node[key] = value;
}

function plainString(def: Def, node: Json): void {
  const checks = (def.checks ?? []).map((check) => check._zod?.def).filter((c): c is Json => c !== undefined);
  const patterned = (c: Json): boolean => c['check'] === 'string_format' && PATTERN_FORMATS.has(String(c['format']));
  const textFormats = checks.filter((c) => c['check'] === 'string_format' && !patterned(c));
  const named = new Set(checks.filter(patterned).map((c) => (c['pattern'] as RegExp | undefined)?.source));
  // Zod 4 names a `.startsWith()` (and the like) as a `format` beside its pattern, and writes the pattern to match the whole
  // text (`^\/.*`). The pattern alone says it, with every character but a letter or a digit escaped: `^\/` (`.endsWith()`
  // is the text then `$`, `.includes()` the text alone).
  if (PATTERN_FORMATS.has(String(node['format']))) delete node['format'];
  for (const c of checks.filter(patterned)) {
    const source = (c['pattern'] as RegExp | undefined)?.source;
    if (source === undefined || node['pattern'] !== source) continue;
    const literal = (value: unknown): string => String(value).replace(/[^a-zA-Z0-9]/g, '\\$&');
    if (c['format'] === 'starts_with') node['pattern'] = `^${literal(c['prefix'])}`;
    if (c['format'] === 'ends_with') node['pattern'] = `${literal(c['suffix'])}$`;
    if (c['format'] === 'includes') node['pattern'] = literal(c['includes']);
    named.add(node['pattern'] as string);
  }
  const last = textFormats[textFormats.length - 1];
  if (node['format'] === undefined && last) node['format'] = FORMAT_NAMES[String(last['format'])] ?? String(last['format']);
  if (typeof node['pattern'] === 'string' && node['format'] !== undefined && !named.has(node['pattern'])) delete node['pattern'];
  const order: string[] = ['type'];
  for (const c of checks) {
    const keys = STRING_KEYS[String(c['check'])];
    if (keys) order.push(...keys);
    else if (c['check'] === 'string_format') order.push(patterned(c) ? 'pattern' : 'format');
  }
  const present = order.filter((key, i) => key in node && order.indexOf(key) === i);
  const entries = Object.entries(node);
  const rest = entries.filter(([key]) => !present.includes(key));
  replaceContents(node, [...present.map((key) => [key, node[key]] as [string, unknown]), ...rest]);
}

function literalsToEnum(node: Json): void {
  const key = Array.isArray(node['anyOf']) ? 'anyOf' : Array.isArray(node['oneOf']) ? 'oneOf' : undefined;
  if (!key) return;
  const options = node[key] as unknown[];
  if (options.length < 2) return;
  const literal = (o: unknown): o is Json => !!o && typeof o === 'object' && 'const' in o && typeof (o as Json)['type'] === 'string' && Object.keys(o).length === 2;
  if (!options.every(literal) || new Set(options.map((o) => (o as Json)['type'])).size !== 1) return;
  delete node[key];
  node['type'] = (options[0] as Json)['type'];
  node['enum'] = options.map((o) => (o as Json)['const']);
}

function renameKey(node: Json, from: string, to: string): void {
  replaceContents(node, Object.entries(node).map(([key, value]) => [key === from ? to : key, value] as [string, unknown]));
}

/** Moves the keys named, in that order, behind every other key of a node (the ones it does not have are skipped). */
function moveToEnd(node: Json, keys: string[]): void {
  for (const key of keys) {
    if (!(key in node)) continue;
    const value = node[key];
    delete node[key];
    node[key] = value;
  }
}

/** Marks, while a document is written, a schema that is a copy of another (see `isOwnCopy`); never left in a document. */
const COPY = '\u0000copy';

/** The kinds of schema that only wrap another and are not written as anything of their own. */
const WRAPPERS = new Set(['optional', 'nullable', 'default', 'prefault', 'readonly', 'nonoptional', 'catch']);

/**
 * Whether a schema is a copy of another made to carry a note (`.describe()`, `.meta()`), and so a schema of its own: Zod 4
 * writes it as a reference to the schema it copied, but it has always been written out in full, and a later use of the
 * schema it copied does not refer to it. A copy of a wrapper is not one: the wrapper is not written, and what it wraps is
 * the same schema wherever it is used.
 */
function isOwnCopy(schema: ZodType): boolean {
  const parent = (schema as { _zod?: { parent?: unknown } })._zod?.parent;
  const parentType = defOf(parent)?.type;
  return parentType !== undefined && !WRAPPERS.has(parentType);
}

/**
 * Called for every schema as it is rendered.
 *
 *  - An object that drops keys it does not know says `additionalProperties: false`; one that keeps them says `true`.
 *    (Zod 4 leaves the first out when rendering what a caller may send, and renders the second as an empty schema.)
 *  - A field is required when its schema does not take `undefined`: a field that may hold anything may be left out.
 *  - An integer has no bounds of its own: Zod 4 adds the safe-integer range, which no schema asked for. A bound the
 *    schema names itself stays.
 *  - A text format (`email`, `uuid`, `date-time`) says its `format` and no `pattern`: the pattern is Zod's own way of
 *    checking it, not a rule of the schema. A `.regex()` the schema names stays. The keys of a text schema follow its
 *    checks, in the order they were written.
 *  - A date is a `date-time` text, which is what a client sends and `z.coerce.date()` reads.
 *  - A choice is `anyOf`, discriminated or not, and a choice between literals of one kind is one `enum`.
 */
function override({ zodSchema, jsonSchema }: { zodSchema: ZodType; jsonSchema: Json }): void {
  const def = defOf(zodSchema);
  if (!def) return;
  if (isOwnCopy(zodSchema)) jsonSchema[COPY] = true;
  // `.catch()` is what the server does with a wrong value, not a value a caller is told it may leave out.
  if (def.type === 'catch') delete jsonSchema['default'];
  if (def.type === 'object' && jsonSchema['type'] === 'object') {
    if (def.catchall === undefined) jsonSchema['additionalProperties'] = false;
    else if (defOf(def.catchall)?.type === 'unknown') jsonSchema['additionalProperties'] = true;
    const shape = def.shape ?? {};
    const required = Object.keys(shape).filter((key) => !takesUndefined(shape[key] as ZodType));
    if (required.length > 0) jsonSchema['required'] = required;
    else delete jsonSchema['required'];
  }
  if (def.type === 'number') {
    if (jsonSchema['minimum'] === -SAFE && !namesBound(def, 'greater_than', -SAFE)) delete jsonSchema['minimum'];
    if (jsonSchema['maximum'] === SAFE && !namesBound(def, 'less_than', SAFE)) delete jsonSchema['maximum'];
  }
  if (def.type === 'string' && jsonSchema['type'] === 'string') plainString(def, jsonSchema);
  if (def.type === 'date') {
    jsonSchema['type'] = 'string';
    jsonSchema['format'] = 'date-time';
  }
  if (def.type === 'union') {
    literalsToEnum(jsonSchema);
    if (Array.isArray(jsonSchema['oneOf'])) renameKey(jsonSchema, 'oneOf', 'anyOf');
  }
}

const SCHEMA_MAPS = ['properties', 'patternProperties', 'definitions', '$defs'];
const SCHEMA_OR_LIST = ['items', 'additionalProperties', 'additionalItems', 'propertyNames', 'not', 'contains', 'anyOf', 'oneOf', 'allOf'];

/** Every place a node holds a schema (its map of schemas, its schemas, the lists of them), with where in the node it is. */
function schemaChildren(node: Json): Array<[string[], Json]> {
  const out: Array<[string[], Json]> = [];
  for (const key of Object.keys(node)) {
    const value = node[key];
    if (!value || typeof value !== 'object') continue;
    if (SCHEMA_MAPS.includes(key)) {
      for (const [name, child] of Object.entries(value as Json)) if (child && typeof child === 'object') out.push([[key, name], child as Json]);
    } else if (SCHEMA_OR_LIST.includes(key)) {
      if (Array.isArray(value)) value.forEach((child, i) => { if (child && typeof child === 'object') out.push([[key, String(i)], child as Json]); });
      else out.push([[key], value as Json]);
    }
  }
  return out;
}

const DEFINITION = /^#\/(?:definitions|\$defs)\/(.+)$/;

/**
 * Zod 4 writes a schema that is used again with a note on it as `{ allOf: [the schema], note }`. A schema with one
 * thing in its `allOf` is that thing: the note goes beside what it says (or beside the `$ref` to it).
 */
function flatten(node: Json): void {
  const all = node['allOf'];
  if (Array.isArray(all) && all.length === 1 && all[0] && typeof all[0] === 'object') {
    const only = all[0] as Json;
    delete node['allOf'];
    replaceContents(node, [...Object.entries(only), ...Object.entries(node)]);
  }
  for (const [, child] of schemaChildren(node)) flatten(child);
}

/**
 * Writes the schemas Zod 4 gathered into `definitions` the way the schemas have always been written. In `root` mode the
 * first use of a schema is written out and each later one is a `$ref` to the place of the first, as a JSON pointer; in
 * `inline` mode every use is written out and a schema that contains itself says `{}` where it recurs. A copy of a schema
 * made to carry a note is a schema of its own and is always written out (`isOwnCopy`). A definition that is only a
 * reference to another is followed to its end.
 */
function writeReferences(root: Json, refs: JsonSchemaRefs): void {
  const definitions = ((root['definitions'] ?? root['$defs']) as Record<string, Json> | undefined) ?? {};
  delete root['definitions'];
  delete root['$defs'];
  flatten(root);
  for (const definition of Object.values(definitions)) flatten(definition);
  const firstAt = new Map<string, string>();

  /** What is written where a schema refers to the definition `name`, with the keys written beside the reference. */
  const place = (name: string, siblings: Json, here: string[], open: string[]): Json => {
    const { [COPY]: copied, ...rest } = siblings;
    // A copy of a schema (see `isOwnCopy`), and the schema of a record's keys, are written out where they are, and are
    // not where the schema is first written.
    const own = copied === true || here[here.length - 1] === 'propertyNames';
    const first = firstAt.get(name);
    if (open.includes(name)) return refs === 'root' && first !== undefined ? { $ref: `#/${first}`, ...rest } : {};
    if (!own && refs === 'root' && first !== undefined) return { $ref: `#/${first}`, ...rest };
    if (!own && first === undefined) firstAt.set(name, here.join('/'));
    return expand(name, rest, here, open);
  };

  const expand = (name: string, siblings: Json, here: string[], open: string[]): Json => {
    const expanded = structuredClone(definitions[name] as Json);
    // A definition that is only a reference to another is that other one: Zod 4 writes the `.optional()` of a reused
    // schema that way, and the reference has to be followed to its end, not written out as a reference.
    const inner = typeof expanded['$ref'] === 'string' ? DEFINITION.exec(expanded['$ref']) : null;
    if (inner && definitions[inner[1] as string]) {
      const { $ref: _ref, ...own } = expanded;
      return place(inner[1] as string, { ...own, ...siblings }, here, [...open, name]);
    }
    const out = Object.keys(siblings).length > 0 ? Object.assign(expanded, siblings) : expanded;
    visit(out, here, [...open, name]);
    return out;
  };

  const visit = (node: Json, path: string[], open: string[]): void => {
    for (const [at, child] of schemaChildren(node)) {
      const here = [...path, ...at];
      const ref = typeof child['$ref'] === 'string' ? DEFINITION.exec(child['$ref']) : null;
      if (!ref) {
        visit(child, here, open);
        continue;
      }
      const name = ref[1] as string;
      if (!definitions[name]) continue;
      const holder = (at.length === 2 ? node[at[0] as string] : node) as Record<string, unknown>;
      const slot = at.length === 2 ? (at[1] as string) : (at[0] as string);
      const { $ref: _ref, ...siblings } = child;
      holder[slot] = place(name, siblings, here, open);
    }
  };

  // A root that is itself a reference to a definition (a schema that contains itself) is written out once, following
  // a reference to a reference to its end.
  const rootOpen: string[] = [];
  for (;;) {
    const rootRef = typeof root['$ref'] === 'string' ? DEFINITION.exec(root['$ref']) : null;
    const name = rootRef?.[1];
    if (name === undefined || !definitions[name] || rootOpen.includes(name)) break;
    rootOpen.push(name);
    delete root['$ref'];
    Object.assign(root, structuredClone(definitions[name] as Json));
  }
  visit(root, [], rootOpen);
}

/**
 * What is done to the finished document, once, because Zod 4 decides it after the schemas have been rendered:
 *
 *  - An integer joined with another type is `anyOf`, as ever (`type: ["integer", "null"]` is how Zod 4 folds it).
 *  - The keys of a node are in the order the schemas have always been published in: an array's `items` before its size
 *    bounds, a record's value schema before the schema of its keys (an enum of them, with no `type`; none when they are
 *    plain text), a `default` last.
 */
function settle(node: Json): void {
  delete node[COPY];
  if (Array.isArray(node['type']) && (node['type'] as unknown[]).includes('integer')) {
    const types = node['type'] as string[];
    replaceContents(node, Object.entries(node).map(([key, value]) => (key === 'type' ? ['anyOf', types.map((type) => ({ type }))] : [key, value]) as [string, unknown]));
  }
  const names = node['propertyNames'];
  if (names && typeof names === 'object' && !Array.isArray(names)) {
    const keys = names as Json;
    if ('enum' in keys || keys['type'] === 'string') delete keys['type'];
    if (Object.keys(keys).length === 0) delete node['propertyNames'];
    if (node['propertyNames']) moveToEnd(node, ['propertyNames']);
  }
  if (node['type'] === 'array') moveToEnd(node, ['minItems', 'maxItems']);
  for (const [, child] of schemaChildren(node)) settle(child);
  if ('default' in node) moveToEnd(node, ['default']);
}

/**
 * A Zod schema as a draft-07 JSON Schema of what a caller may send (the document carries its `$schema`).
 */
export function zodToJsonSchema(schema: ZodType | { _zod: unknown }, options: ZodJsonSchemaOptions = {}): Json {
  const rendered = toJSONSchema(schema as ZodType, {
    target: 'draft-7',
    io: 'input',
    reused: 'ref',
    cycles: 'ref',
    unrepresentable: 'any',
    override: override as never,
  }) as Json;
  writeReferences(rendered, options.refs ?? 'inline');
  settle(rendered);
  return rendered;
}
