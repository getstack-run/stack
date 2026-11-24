import type { Constraint } from '../../schemas/passport.js';

// What the provider catalogues share when they turn a one-or-many parameter into a constraint. It lives in a subdirectory so
// the registry-completeness test never mistakes it for a provider catalogue.

/** A parameter that takes one value or a list, as a list. */
export const toList = (v: string | string[]): string[] => (Array.isArray(v) ? v : [v]);

/** `path` equal to the one value, or one of the values. */
export function eqOrIn(path: string, values: string | string[]): Constraint {
  const list = toList(values);
  return list.length === 1
    ? { path, op: 'eq', value: list[0]! }
    : { path, op: 'in', value: list };
}

/** `body.model` equal to the one model, or one of the models. */
export function modelConstraint(model: string | string[]): Constraint {
  return eqOrIn('body.model', model);
}

export function escapeRegex(s: string): string {
  return s.replace(/[.\\+*?()|[\]{}^$]/g, (m) => `\\${m}`);
}
