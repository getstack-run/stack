import { describe, it, expect } from 'vitest';
import { OpenAIChatCompletionsRequest } from './openai-chat-completions.js';
import { AnthropicMessagesRequest } from './anthropic-messages.js';

// The gateway forwards parsed.data upstream (routes/llm.ts), so any field the
// schema doesn't pass through is silently DELETED from what the provider sees.
// These tests pin the passthrough contract at every nesting level — a bare
// z.object on a content part once stripped Anthropic `cache_control`, killing
// prompt caching for every gateway caller.

describe('OpenAIChatCompletionsRequest passthrough', () => {
  it('preserves cache_control on a text content part (system message)', () => {
    const body = {
      model: 'anthropic/claude-haiku-4.5',
      messages: [
        {
          role: 'system',
          content: [
            {
              type: 'text',
              text: 'big cached corpus',
              cache_control: { type: 'ephemeral' },
            },
          ],
        },
        { role: 'user', content: 'hi' },
      ],
      provider: { order: ['anthropic'], allow_fallbacks: false },
    };
    const parsed = OpenAIChatCompletionsRequest.parse(body);
    expect(parsed).toEqual(body);
  });
});

describe('AnthropicMessagesRequest takes what Claude Code sends', () => {
  // The shape Claude Code 2.1.355 sent to a model that thinks and calls tools, with its text cut short.
  const conversation = () => ({
    model: 'claude-sonnet-5-6',
    max_tokens: 32_000,
    stream: true,
    system: [{ type: 'text', text: 'You are Claude Code.' }],
    metadata: { user_id: 'u' },
    thinking: { type: 'adaptive' },
    output_config: { effort: 'medium' },
    messages: [
      { role: 'user', content: [{ type: 'text', text: 'Fix the test.' }] },
      { role: 'system', content: 'The working folder is /work.' },
      {
        role: 'assistant',
        content: [
          { type: 'thinking', thinking: '', signature: 'c2ln' },
          { type: 'redacted_thinking', data: 'b3BhcXVl' },
          { type: 'tool_use', id: 'toolu_1', name: 'Bash', input: { command: 'ls' } },
        ],
      },
      { role: 'user', content: [{ type: 'tool_result', tool_use_id: 'toolu_1', content: 'a.ts', is_error: false, cache_control: { type: 'ephemeral' } }] },
    ],
  });

  it('carries thinking, hidden thinking and a system message in the conversation, unchanged', () => {
    expect(AnthropicMessagesRequest.parse(conversation())).toEqual(conversation());
  });

  it('still refuses a thinking block with no signature, a block it does not know and a role there is none of', () => {
    const withMessage = (message: unknown) => AnthropicMessagesRequest.safeParse({ ...conversation(), messages: [message] }).success;
    expect(withMessage({ role: 'assistant', content: [{ type: 'thinking', thinking: 'x' }] })).toBe(false);
    expect(withMessage({ role: 'assistant', content: [{ type: 'made_up' }] })).toBe(false);
    expect(withMessage({ role: 'tool', content: 'x' })).toBe(false);
  });
});

describe('AnthropicMessagesRequest passthrough', () => {
  it('preserves cache_control on system blocks and message content blocks', () => {
    const body = {
      model: 'claude-haiku-4-5',
      max_tokens: 400,
      system: [
        {
          type: 'text',
          text: 'big cached corpus',
          cache_control: { type: 'ephemeral' },
        },
      ],
      messages: [
        {
          role: 'user',
          content: [
            { type: 'text', text: 'hi', cache_control: { type: 'ephemeral' } },
          ],
        },
        {
          role: 'assistant',
          content: [
            {
              type: 'tool_use',
              id: 'tu_1',
              name: 'lookup',
              input: { q: 'x' },
              cache_control: { type: 'ephemeral' },
            },
          ],
        },
        {
          role: 'user',
          content: [
            {
              type: 'tool_result',
              tool_use_id: 'tu_1',
              content: 'result',
              cache_control: { type: 'ephemeral' },
            },
          ],
        },
      ],
    };
    const parsed = AnthropicMessagesRequest.parse(body);
    expect(parsed).toEqual(body);
  });
});
