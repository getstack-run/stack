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
  _def?: { typeName?: string; innerType?: ZodLike; schema?: ZodLike; type?: ZodLike };
}

/** Whether a field's schema, under any optional, nullable, default or refinement, is a number or a boolean. */
function kindOf(schema: ZodLike): Kind | null {
  let current: ZodLike | undefined = schema;
  for (let depth = 0; current && depth < 12; depth += 1) {
    const typeName = current._def?.typeName;
    switch (typeName) {
      case 'ZodNumber': return 'number';
      case 'ZodBoolean': return 'boolean';
      case 'ZodOptional':
      case 'ZodNullable':
      case 'ZodDefault':
      case 'ZodReadonly':
        current = current._def?.innerType;
        break;
      case 'ZodEffects':
        current = current._def?.schema;
        break;
      case 'ZodBranded':
        current = current._def?.type;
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

/** The shape with each number and boolean field reading its text form. The published JSON schema is unchanged. */
function acceptingTextValues(shape: z.ZodRawShape): z.ZodRawShape {
  const out: z.ZodRawShape = {};
  for (const [key, field] of Object.entries(shape)) {
    const kind = kindOf(field as unknown as ZodLike);
    out[key] = kind ? z.preprocess((value) => readTextValue(kind, value), field) : field;
  }
  return out;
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
  const fields = acceptingTextValues(shape);
  const schema = refuseUnknownArguments ? z.object(fields).strict(refuseUnknownArguments) : z.object(fields);
  const parse = schema.safeParseAsync.bind(schema);
  schema.safeParseAsync = (async (data: unknown, params?: Parameters<typeof parse>[1]) => {
    const result = await parse(data, params);
    if (result.success) return result;
    const error = new z.ZodError([{ code: 'custom', path: [], message: refusalText(toolName, result.error.issues as unknown as IssueLike[]) }]);
    return { success: false as const, error };
  }) as typeof schema.safeParseAsync;
  return schema;
}

const SDK_REFUSAL_PREFIX = /^(?:MCP error -32602: )?(?:Input validation error: )?Invalid arguments for tool \S+: /;

/** The SDK's own wrapper around a refusal is noise once the refusal says the tool and the problem itself. */
export function tidyRefusal(text: string): string {
  return text.replace(SDK_REFUSAL_PREFIX, '');
}
