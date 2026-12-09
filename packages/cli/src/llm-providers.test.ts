import { describe, expect, it } from 'vitest';
import { LLM_PROVIDER_IDS } from '@stack/shared';
import { LLM_PROVIDERS, isLlmProvider } from './llm.js';

// The published CLI has no runtime dependency on @stack/shared, so its list of gateway providers is a literal; this
// holds it to the shared one.
describe('the LLM providers the CLI knows', () => {
  it('are exactly the shared list, in the shared order', () => {
    expect([...LLM_PROVIDERS]).toEqual([...LLM_PROVIDER_IDS]);
  });

  it('accepts each of them and nothing else', () => {
    for (const provider of LLM_PROVIDER_IDS) expect(isLlmProvider(provider)).toBe(true);
    for (const other of ['', 'Anthropic', 'gemini', 'usage']) expect(isLlmProvider(other)).toBe(false);
  });
});
