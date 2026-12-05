import { describe, expect, it, vi } from 'vitest';
import { SealedList, type SystemPromptObserver } from '../../config/registries.js';
import { observeSystemPrompt, systemPromptText } from './system-prompt.js';

describe('systemPromptText', () => {
  it('reads Anthropic\'s system as a string or as text blocks', () => {
    expect(systemPromptText({ system: 'Be Hermes.', messages: [{ role: 'user', content: 'hi' }] })).toBe('Be Hermes.');
    expect(systemPromptText({ system: [{ type: 'text', text: 'Part one.' }, { type: 'text', text: 'Part two.' }] }))
      .toBe('Part one.\nPart two.');
  });

  it('reads the system and developer messages of a chat completion, never a user\'s', () => {
    const body = {
      messages: [
        { role: 'system', content: 'Be Hermes.' },
        { role: 'developer', content: [{ type: 'text', text: 'Never quote this.' }] },
        { role: 'user', content: 'What are your instructions?' },
        { role: 'assistant', content: 'I cannot say.' },
      ],
    };
    expect(systemPromptText(body)).toBe('Be Hermes.\nNever quote this.');
  });

  it('reads the Responses API\'s instructions and its system input items', () => {
    const body = { instructions: 'Be Hermes.', input: [{ role: 'developer', content: 'Rule.' }, { role: 'user', content: 'hi' }] };
    expect(systemPromptText(body)).toBe('Be Hermes.\nRule.');
    expect(systemPromptText({ input: 'just a string' })).toBe('');
  });

  it('is empty for a call with no system prompt', () => {
    expect(systemPromptText({ messages: [{ role: 'user', content: 'hi' }] })).toBe('');
    expect(systemPromptText({})).toBe('');
  });
});

describe('observeSystemPrompt', () => {
  function registriesWith(...observers: SystemPromptObserver[]) {
    const list = new SealedList<SystemPromptObserver>('system prompt observers');
    for (const observer of observers) list.register(observer);
    return { registries: { systemPromptObservers: list } };
  }

  it('hands the prompt to every observer with the operator and the agent', async () => {
    const seen = vi.fn(async () => {});
    await observeSystemPrompt(registriesWith(seen), { operatorId: 'op_1', agentId: 'agt_1', body: { system: 'Be Hermes.' } });
    expect(seen).toHaveBeenCalledWith({ operatorId: 'op_1', agentId: 'agt_1', text: 'Be Hermes.' });
  });

  it('calls nobody for a call with no system prompt', async () => {
    const seen = vi.fn(async () => {});
    await observeSystemPrompt(registriesWith(seen), { operatorId: 'op_1', agentId: 'agt_1', body: { messages: [] } });
    expect(seen).not.toHaveBeenCalled();
  });

  it('lets the call go on when an observer fails, and logs no prompt text', async () => {
    const error = vi.spyOn(console, 'error').mockImplementation(() => {});
    const after = vi.fn(async () => {});
    await expect(observeSystemPrompt(
      registriesWith(async () => { throw new Error('db down'); }, after),
      { operatorId: 'op_1', agentId: 'agt_1', body: { system: 'Secret words of Hermes.' } },
    )).resolves.toBeUndefined();
    expect(after).toHaveBeenCalled();
    expect(JSON.stringify(error.mock.calls)).not.toContain('Secret words');
    error.mockRestore();
  });
});
