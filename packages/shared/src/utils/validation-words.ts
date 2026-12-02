// A schema refusal in words, for every surface that validates input with Zod: the REST API's error handler and the MCP
// tools' argument check. `ZodError.message` is the raw JSON of its issues and the SDK's own rendering is
// "<message> at <path>" ("Invalid at approval_id"); neither tells a person or a model what to send instead.

/** The part of a Zod issue these words read; structural so any Zod 4 copy's issues fit. */
export interface IssueLike {
  code: string;
  path: ReadonlyArray<PropertyKey>;
  message: string;
}

/** One refused field in words: the field's path (empty for the whole body) and what is wrong with it. */
export interface ValidationProblem {
  field: string;
  problem: string;
}

const MAX_PROBLEMS_IN_MESSAGE = 5;

/** The message Zod gives a pattern or a custom check that has none of its own. */
const GENERIC_MESSAGES = new Set(['Invalid', 'Invalid input']);

/** The text formats that are a pattern of the schema's own, not a named format. */
const PATTERN_FORMATS = new Set(['regex', 'starts_with', 'ends_with', 'includes', 'lowercase', 'uppercase']);

/** Zod's own text for a pattern that did not match: it names a regular expression, which says nothing to a person. */
const DEFAULT_PATTERN_MESSAGE = /^Invalid string: must match pattern /;

function article(type: string): string {
  return /^[aeiou]/.test(type) ? `an ${type}` : `a ${type}`;
}

/** A Zod type name as a person says it. */
function typeWords(type: string): string {
  switch (type) {
    case 'string': return 'text';
    case 'number':
    case 'integer':
    case 'float': return 'a number';
    case 'boolean': return 'true or false';
    case 'array': return 'a list';
    case 'object': return 'an object';
    case 'undefined': return 'nothing';
    case 'null': return 'null';
    case 'nan': return 'a value that is not a number';
    case 'date': return 'a date';
    default: return article(type);
  }
}

function count(n: number, noun: string): string {
  return `${n} ${noun}${n === 1 ? '' : 's'}`;
}

/** A message that is a sentence of its own (it starts with a capital) is shown as written; one that completes "<field> ..." is not. */
function isSentence(message: string): boolean {
  return /^[A-Z]/.test(message);
}

/** A message that already starts with the field it is about ("subject is required unless thread_id is set") stands alone. */
function names(field: string, message: string): boolean {
  return field !== '' && (message === field || message.startsWith(`${field} `));
}

function sentence(text: string): string {
  const trimmed = text.trim();
  return /[.!?]$/.test(trimmed) ? trimmed : `${trimmed}.`;
}

/** Zod's own text for a size or range check, which says nothing a field's own words do not say better. */
const DEFAULT_SIZE_MESSAGE = /^(?:(?:Number|String|Array|Set|Date|BigInt) must |Too (?:big|small))/;

/**
 * A size check the schema gave its own words ("at most 100 files a page: use next_cursor for the rest") keeps them: they
 * carry what to do instead. Null for Zod's default text and for a message that is not about a size.
 */
function ownSizeWords(field: string, message: string): { field: string; problem: string; whole?: string } | null {
  if (DEFAULT_SIZE_MESSAGE.test(message) || GENERIC_MESSAGES.has(message)) return null;
  if (names(field, message)) return { field, problem: '', whole: message };
  if (isSentence(message)) return { field, problem: '', whole: field === '' ? message : `${field}: ${message}` };
  return { field, problem: /^(?:at most|at least|less than|greater than)\b/.test(message) ? `must be ${message}` : message };
}

function problemOf(source: IssueLike): { field: string; problem: string; whole?: string } {
  // The fields beyond these three depend on the issue's code.
  const issue = source as IssueLike & Record<string, unknown>;
  const field = issue.path.map(String).join('.');
  const message = issue.message;
  const usable = !GENERIC_MESSAGES.has(message) && !DEFAULT_PATTERN_MESSAGE.test(message);
  switch (issue.code) {
    case 'invalid_type': {
      // Zod 4 names what was received only in its default text ("..., received undefined"), and `received` itself only for NaN.
      const wasNan = issue['received'] === 'NaN';
      const received = wasNan ? 'nan' : /received (\w+)$/.exec(message)?.[1] ?? 'unknown';
      // `.int()` fails as a type issue that expects "int"; a number was received, which is a float.
      const isInt = issue['expected'] === 'int';
      const expected = isInt ? 'integer' : String(issue['expected']);
      if (isInt && received === 'number') return { field, problem: `must be ${typeWords(expected)}, not ${typeWords('float')}` };
      if (received === 'undefined') {
        return field === ''
          ? { field, problem: '', whole: `Send ${typeWords(expected)} as the request body.` }
          : { field, problem: `is required: send ${typeWords(expected)}` };
      }
      if (field === '') return { field, problem: '', whole: `Send ${typeWords(expected)} as the request body, not ${typeWords(received)}.` };
      if (received === 'nan') return { field, problem: 'must be a number, but what was sent is not one: send digits only' };
      return { field, problem: `must be ${typeWords(expected)}, not ${typeWords(received)}` };
    }
    case 'invalid_format': {
      // A named format (`email`, `uuid`, `url`) is said by its name; a pattern (`.regex()`, `.startsWith()` and the like) by
      // the schema's own words, as below.
      const format = issue['format'];
      if (typeof format === 'string' && !PATTERN_FORMATS.has(format)) return { field, problem: `must be a valid ${format}` };
      if (usable && names(field, message)) return { field, problem: '', whole: message };
      if (usable && !isSentence(message)) return { field, problem: message };
      if (usable) return { field, problem: '', whole: field === '' ? message : `${field}: ${message}` };
      return { field, problem: 'is not in the expected form: send the exact value a list or create call returned, with nothing added or removed' };
    }
    case 'invalid_value': {
      // An enum and a literal are one code in Zod 4: a literal has one value and its own default text.
      const values = issue['values'] as unknown[];
      if (values.length === 1 && !message.startsWith('Invalid option')) return { field, problem: `must be ${JSON.stringify(values[0])}` };
      return { field, problem: `must be one of ${values.map((option) => `"${String(option)}"`).join(', ')}` };
    }
    case 'unrecognized_keys': {
      // A schema that refuses unknown keys with its own words (for one that must never echo a secret) is shown as written.
      if (!message.startsWith('Unrecognized key')) return { field, problem: '', whole: message };
      const keys = (issue['keys'] as unknown[]).map((key) => `"${String(key)}"`);
      const many = keys.length !== 1;
      return field === ''
        ? { field, problem: '', whole: `${many ? 'Unknown fields' : 'Unknown field'} ${keys.join(', ')}: remove ${many ? 'them' : 'it'}.` }
        : { field, problem: `has unknown ${many ? 'fields' : 'field'} ${keys.join(', ')}: remove ${many ? 'them' : 'it'}` };
    }
    case 'too_small': {
      const own = ownSizeWords(field, message);
      if (own) return own;
      const type = String(issue['origin']);
      const minimum = Number(issue['minimum']);
      if (type === 'string') return { field, problem: minimum <= 1 ? 'must not be empty: send at least one character' : `must be at least ${count(minimum, 'character')} long` };
      if (type === 'array') return { field, problem: minimum <= 1 ? 'must hold at least one item' : `must hold at least ${count(minimum, 'item')}` };
      return { field, problem: `must be ${issue['inclusive'] === false ? 'greater than' : 'at least'} ${minimum}` };
    }
    case 'too_big': {
      const own = ownSizeWords(field, message);
      if (own) return own;
      const type = String(issue['origin']);
      const maximum = Number(issue['maximum']);
      if (type === 'string') return { field, problem: `must be at most ${count(maximum, 'character')} long` };
      if (type === 'array') return { field, problem: `must hold at most ${count(maximum, 'item')}` };
      return { field, problem: `must be ${issue['inclusive'] === false ? 'less than' : 'at most'} ${maximum}` };
    }
    case 'invalid_union':
      return { field, problem: usable ? message : 'matches none of the accepted forms: check the tool or route description for the forms it takes' };
    default:
      if (!usable) return { field, problem: 'is not in the expected form: check the description for what to send' };
      if (names(field, message)) return { field, problem: '', whole: message };
      if (isSentence(message)) return { field, problem: '', whole: field === '' ? message : `${field}: ${message}` };
      return { field, problem: message };
  }
}

/**
 * Issues in words. Each issue becomes the field it names and what is wrong with it: a missing field, a value of the
 * wrong type or size, text that is not in the expected form (a pattern carries no description, so the text says where
 * such an id comes from), or the schema's own message. A field with several issues is told once, by the first, so one
 * wrong value never reads as two messages glued together.
 */
export function issueProblems(issues: readonly IssueLike[]): ValidationProblem[] {
  const seen = new Set<string>();
  const problems: ValidationProblem[] = [];
  for (const issue of issues) {
    const { field, problem, whole } = problemOf(issue);
    const key = `${field}|${issue.code === 'unrecognized_keys' ? 'keys' : ''}`;
    if (seen.has(key) && field !== '') continue;
    seen.add(key);
    // A whole sentence is kept in `problem` as the full text, with the empty field marking it as standing alone.
    problems.push(whole !== undefined ? { field: '', problem: whole } : { field, problem });
  }
  return problems;
}

/** The message of a validation refusal: the first few problems, each ending where its own sentence ends. */
export function problemsMessage(problems: readonly ValidationProblem[]): string {
  const shown = problems.slice(0, MAX_PROBLEMS_IN_MESSAGE).map((p) => (p.field === '' ? sentence(p.problem) : sentence(`${p.field} ${p.problem}`)));
  const more = problems.length > shown.length ? ` And ${problems.length - shown.length} more.` : '';
  return `${shown.join(' ')}${more}`;
}
