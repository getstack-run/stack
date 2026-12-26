import { describe, expect, it } from 'vitest';
import { normalizeGoogleRequest } from './google-generate-content.js';

describe('normalizeGoogleRequest', () => {
  it('rewrites snake_case field names to camelCase at every depth of Google\'s own fields', () => {
    expect(normalizeGoogleRequest({
      system_instruction: { parts: [{ text: 'x' }] },
      contents: [{ role: 'user', parts: [{ inline_data: { mime_type: 'image/png', data: 'A' } }] }],
      generation_config: { max_output_tokens: 5, thinking_config: { thinking_budget: 0 } },
      tool_config: { function_calling_config: { mode: 'ANY' } },
    })).toEqual({ body: {
      systemInstruction: { parts: [{ text: 'x' }] },
      contents: [{ role: 'user', parts: [{ inlineData: { mimeType: 'image/png', data: 'A' } }] }],
      generationConfig: { maxOutputTokens: 5, thinkingConfig: { thinkingBudget: 0 } },
      toolConfig: { functionCallingConfig: { mode: 'ANY' } },
    } });
  });

  it('refuses one field named in both spellings in one object, and only then', () => {
    expect(normalizeGoogleRequest({ contents: [], max_output_tokens: 1, maxOutputTokens: 2 })).toEqual({ conflict: 'maxOutputTokens' });
    // The same name in two different objects is no conflict.
    expect('body' in normalizeGoogleRequest({ contents: [{ parts: [{ text: 'a' }] }, { parts: [{ text: 'b' }] }] })).toBe(true);
  });

  it('keeps a key such as __proto__ a plain field and leaves enum values and texts as written', () => {
    const out = normalizeGoogleRequest(JSON.parse('{"contents":[{"role":"user","parts":[{"text":"snake_case stays"}]}],"__proto__":{"polluted":true},"safety_settings":[{"category":"HARM_CATEGORY_HATE_SPEECH","threshold":"BLOCK_NONE"}]}'));
    if (!('body' in out)) throw new Error('refused');
    expect(Object.getPrototypeOf(out.body)).toBe(Object.prototype);
    expect(({} as Record<string, unknown>)['polluted']).toBeUndefined();
    expect(out.body['safetySettings']).toEqual([{ category: 'HARM_CATEGORY_HATE_SPEECH', threshold: 'BLOCK_NONE' }]);
    expect(out.body['contents']).toEqual([{ role: 'user', parts: [{ text: 'snake_case stays' }] }]);
  });
});
