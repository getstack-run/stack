import { z } from 'zod';
import { issueProblems, problemsMessage, type IssueLike } from '@stack/shared';

// The one place a tool's arguments are read, for every registered tool (`createStackMcpServer` builds each tool's schema
// through `toolInputSchema`). Two things are decided here and nowhere per tool:
//
//  - a number or a boolean written as text is accepted ("3", "true"), as every client that can only send strings needs;
//  - a refusal says in one sentence what is wrong and what to send, never the SDK's "<message> at <field>" ("Invalid at
//    approval_id") nor the raw list of Zod issues.

const NUMBER_TEXT = /^[+-]?(\d+\.?\d*|\.\d+)(e[+-]?\d+)?$/i;
const BOOLEAN_TEXT = /^(true|false)$/i;

type Kind = 'number' | 'boolean';

interface ZodLike {
  _zod?: { def?: { type?: string; innerType?: ZodLike; in?: ZodLike } };
}

/** Whether a field's schema, under any optional, nullable, default or refinement, is a number or a boolean. */
function kindOf(schema: ZodLike): Kind | null {
  let current: ZodLike | undefined = schema;
  for (let depth = 0; current && depth < 12; depth += 1) {
    const def: { type?: string; innerType?: ZodLike; in?: ZodLike } | undefined = current._zod?.def;
    switch (def?.type) {
      case 'number': return 'number';
      case 'boolean': return 'boolean';
      case 'optional':
      case 'nullable':
      case 'default':
      case 'prefault':
      case 'readonly':
        current = def.innerType;
        break;
      case 'pipe':
        current = def.in;
        break;
      default:
        return null;
    }
  }
  return null;
}

/** The value a number or boolean written as text stands for; anything else is left for the field's own check. */
function readTextValue(kind: Kind, value: unknown): unknown {
  if (typeof value !== 'string') return value;
  const text = value.trim();
  if (kind === 'number') return NUMBER_TEXT.test(text) ? Number(text) : value;
  return BOOLEAN_TEXT.test(text) ? text.toLowerCase() === 'true' : value;
}

/** The fields of a shape that are a number or a boolean, with which of the two. */
function textFields(shape: z.ZodRawShape): Array<[string, Kind]> {
  const out: Array<[string, Kind]> = [];
  for (const [key, field] of Object.entries(shape)) {
    const kind = kindOf(field as unknown as ZodLike);
    if (kind) out.push([key, kind]);
  }
  return out;
}

/** The arguments with each number and boolean field read from its text form. */
function readTextValues(fields: ReadonlyArray<[string, Kind]>, value: unknown): unknown {
  if (fields.length === 0 || typeof value !== 'object' || value === null || Array.isArray(value)) return value;
  const out: Record<string, unknown> = { ...(value as Record<string, unknown>) };
  for (const [key, kind] of fields) {
    if (Object.hasOwn(out, key)) out[key] = readTextValue(kind, out[key]);
  }
  return out;
}

/**
 * The fields that are optional around a default (`.default(x).optional()`, or a `.partial()` of a field with one). A tool
 * sends nothing for such a field the caller left out, so the API applies its own default: Zod 4 would fill in the default
 * under the `optional`, and a tool would then send a value the caller never gave (and an endpoint may not take).
 */
function optionalDefaults(shape: z.ZodRawShape): string[] {
  return Object.entries(shape)
    .filter(([, field]) => {
      const def = (field as unknown as ZodLike)._zod?.def;
      const inner = (def?.innerType as ZodLike | undefined)?._zod?.def?.type;
      return def?.type === 'optional' && (inner === 'default' || inner === 'prefault');
    })
    .map(([key]) => key);
}

function dropUnsentDefaults(keys: readonly string[], input: unknown, output: unknown): void {
  if (typeof output !== 'object' || output === null) return;
  const sent = typeof input === 'object' && input !== null ? (input as Record<string, unknown>) : {};
  for (const key of keys) {
    if (sent[key] === undefined) delete (output as Record<string, unknown>)[key];
  }
}

/** The arguments as a tool reads them before they are checked: each number and boolean field read from its text form. */
export function readArgumentText(shape: z.ZodRawShape, value: unknown): unknown {
  return readTextValues(textFields(shape), value);
}

/** A refusal in words: the tool, then each problem, then (always) a pointer to the arguments the tool takes. */
export function refusalText(toolName: string, issues: readonly IssueLike[]): string {
  return `${toolName} was not run. ${problemsMessage(issueProblems(issues))}`;
}

/**
 * The argument schema of one tool: its fields accept text for numbers and booleans, and its refusals are worded.
 * The SDK reads a failed parse as `{ error: { issues } }`, so the refusal is handed back as one issue that is the
 * whole sentence (it adds only its own "Invalid arguments for tool" prefix, which `tidyRefusal` removes).
 */
export function toolInputSchema(
  toolName: string,
  shape: z.ZodRawShape,
  refuseUnknownArguments: string | undefined,
): z.ZodTypeAny {
  // The schema is the plain object of the tool's fields, so the JSON schema it publishes is the fields' own: the reading
  // of text values and the wording of a refusal both happen in the run of the object, not in a wrapper type.
  const schema = refuseUnknownArguments
    ? z.strictObject(shape, { error: (issue) => (issue.code === 'unrecognized_keys' ? refuseUnknownArguments : undefined) })
    : z.object(shape);
  const fields = textFields(shape);
  const leftOutStaysOut = optionalDefaults(shape);
  const run = schema._zod.run;
  schema._zod.run = (payload, ctx) => {
    payload.value = readTextValues(fields, payload.value);
    const input = payload.value;
    const worded = (result: typeof payload): typeof payload => {
      if (result.issues.length > 0) {
        // The issues of a run are not finished yet (no message, and no path for the object's own): finish them as a
        // parse would, so the words read what the caller will be told.
        const issues = result.issues.map((issue) => z.core.util.finalizeIssue(issue, ctx, z.core.config()));
        const message = refusalText(toolName, issues as unknown as IssueLike[]);
        result.issues = [{ code: 'custom', path: [], message, input }];
      } else if (leftOutStaysOut.length > 0) {
        dropUnsentDefaults(leftOutStaysOut, input, result.value);
      }
      return result;
    };
    const result = run(payload, ctx);
    return result instanceof Promise ? result.then(worded) : worded(result);
  };
  return schema;
}

const SDK_REFUSAL_PREFIX = /^(?:MCP error -32602: )?(?:Input validation error: )?Invalid arguments for tool \S+: /;

/** The SDK's own wrapper around a refusal is noise once the refusal says the tool and the problem itself. */
export function tidyRefusal(text: string): string {
  return text.replace(SDK_REFUSAL_PREFIX, '');
}
