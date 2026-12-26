// Google Gemini API generateContent request schema (a Google AI Studio key).
//
// Mirrors https://aistudio.google.com/api-reference/generate-content:
//   POST /v1beta/models/{model}:generateContent
//   POST /v1beta/models/{model}:streamGenerateContent   (with ?alt=sse, server-sent events)
// Google puts the model and whether the answer streams in the PATH, not the body. The gateway route reads both from its
// own path (POST /v1/llm/google/models/{model}:{method}) and adds them to the body it validates as `model` and `stream`,
// so every stage reads a Google call the way it reads the others; they are taken out again before the body goes upstream.
//
// Same light validation as the other providers: accept what Google accepts, fail fast on what is plainly malformed, and
// let Google judge the rest. Every object is .passthrough(), so a field Google adds is forwarded as the agent sent it.

import { z } from 'zod';

/**
 * A Gemini model id as it goes in the path: lowercase letters, digits, dots and hyphens (`gemini-helium`,
 * `gemini-2.5-flash`). No slash, so a model can never name another path on Google's host.
 */
export const GOOGLE_MODEL_ID_PATTERN = /^[a-z0-9][a-z0-9.-]{0,127}$/;

/** The two calls of the route: one answer, or the same answer streamed. */
export const GOOGLE_GENERATE_METHODS = ['generateContent', 'streamGenerateContent'] as const;
export type GoogleGenerateMethod = (typeof GOOGLE_GENERATE_METHODS)[number];

/**
 * The model and method of a route path's tail (`gemini-helium:streamGenerateContent`), or null when it is anything else.
 * The one parser of that tail: the API route and the local proxy both use it.
 */
export function parseGoogleModelPath(tail: string): { model: string; method: GoogleGenerateMethod } | null {
  const at = tail.lastIndexOf(':');
  if (at <= 0) return null;
  const model = tail.slice(0, at);
  const method = tail.slice(at + 1);
  if (!GOOGLE_MODEL_ID_PATTERN.test(model)) return null;
  if (!(GOOGLE_GENERATE_METHODS as readonly string[]).includes(method)) return null;
  return { model, method: method as GoogleGenerateMethod };
}

/**
 * Google reads a request in proto3 JSON, which takes every field under its lowerCamelCase name or its original
 * snake_case one (`generation_config` is `generationConfig`, `inline_data` is `inlineData`). The gateway's checks read
 * the camelCase names, so a body is rewritten to them once, before it is validated, and the rewritten body is the one
 * forwarded: a check and Google always read the same field. What the caller wrote as its own data keeps its keys: a
 * function call's `args`, a function answer's `response`, the schemas of `functionDeclarations` and
 * `generationConfig.responseSchema` / `responseJsonSchema`, and the top-level `labels`. A body that names one field in
 * both spellings in the same object is refused (`conflict`): which one Google would take is not ours to guess.
 */
export function normalizeGoogleRequest(body: Record<string, unknown>): { body: Record<string, unknown> } | { conflict: string } {
  try {
    return { body: normalizeObject(body, null, true) };
  } catch (error) {
    if (error instanceof GoogleFieldConflict) return { conflict: error.field };
    throw error;
  }
}

class GoogleFieldConflict extends Error {
  constructor(readonly field: string) {
    super(field);
  }
}

const SNAKE_KEY = /^[a-z][a-z0-9]*(?:_[a-z0-9]+)+$/;

function camelOf(key: string): string {
  return SNAKE_KEY.test(key) ? key.replace(/_([a-z0-9])/g, (_m, c: string) => c.toUpperCase()) : key;
}

/** Whether the value under `key` (camelCase) of an object under `parent` is the caller's own data, kept as written. */
function opaque(parent: string | null, key: string, top: boolean): boolean {
  if (top && key === 'labels') return true;
  if (parent === 'functionCall' && key === 'args') return true;
  if (parent === 'functionResponse' && key === 'response') return true;
  if (parent === 'functionDeclarations') return ['parameters', 'parametersJsonSchema', 'response', 'responseJsonSchema'].includes(key);
  if (parent === 'generationConfig') return ['responseSchema', 'responseJsonSchema'].includes(key);
  return false;
}

function normalizeValue(value: unknown, parent: string | null): unknown {
  if (Array.isArray(value)) return value.map((item) => normalizeValue(item, parent));
  if (value && typeof value === 'object') return normalizeObject(value as Record<string, unknown>, parent, false);
  return value;
}

function normalizeObject(object: Record<string, unknown>, parent: string | null, top: boolean): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(object)) {
    const name = camelOf(key);
    if (Object.prototype.hasOwnProperty.call(out, name)) throw new GoogleFieldConflict(name);
    // Defined, not assigned, so a key such as `__proto__` is a plain field like any other.
    Object.defineProperty(out, name, { value: opaque(parent, name, top) ? value : normalizeValue(value, name), enumerable: true, writable: true, configurable: true });
  }
  return out;
}

const GooglePart = z.object({
  text: z.string().optional(),
  thought: z.boolean().optional(),
  inlineData: z.object({ mimeType: z.string(), data: z.string() }).passthrough().optional(),
  fileData: z.object({ fileUri: z.string(), mimeType: z.string().optional() }).passthrough().optional(),
  functionCall: z.object({ name: z.string() }).passthrough().optional(),
  functionResponse: z.object({ name: z.string() }).passthrough().optional(),
}).passthrough();

const GoogleContent = z.object({
  // `user` or `model` (Google's own words); anything that is not `model` is read as the caller's side.
  role: z.string().optional(),
  parts: z.array(GooglePart),
}).passthrough();

export const GoogleGenerateContentRequest = z.object({
  /** From the route path, never from the caller's body. */
  model: z.string().regex(GOOGLE_MODEL_ID_PATTERN),
  /** From the route path: true for streamGenerateContent. */
  stream: z.boolean(),
  contents: z.array(GoogleContent).min(1),
  systemInstruction: GoogleContent.partial({ parts: true }).optional(),
  generationConfig: z.object({
    maxOutputTokens: z.number().int().positive().optional(),
    candidateCount: z.number().int().positive().optional(),
    responseModalities: z.array(z.string()).optional(),
  }).passthrough().optional(),
  tools: z.array(z.unknown()).optional(),
  toolConfig: z.unknown().optional(),
  safetySettings: z.array(z.unknown()).optional(),
  cachedContent: z.string().optional(),
}).passthrough();

export type GoogleGenerateContentRequest = z.infer<typeof GoogleGenerateContentRequest>;
