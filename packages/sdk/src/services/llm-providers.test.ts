import { describe, expect, it } from 'vitest';
// By path: the published SDK has no runtime dependency on @stack/shared, and the test alias reads its schemas only.
import { LLM_PROVIDER_IDS } from '../../../shared/src/constants/llm-pricing.js';
import type { LlmProvider } from './llm.js';

// Every member of the SDK's `LlmProvider`, and only those (a missing or extra key is a type error).
const SDK_PROVIDERS: Record<LlmProvider, true> = { anthropic: true, openai: true, openrouter: true, google: true, bedrock: true };

describe('the SDK LlmProvider type', () => {
  it('names exactly the providers of the shared list', () => {
    expect(Object.keys(SDK_PROVIDERS).sort()).toEqual([...LLM_PROVIDER_IDS].sort());
  });
});
