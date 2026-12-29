import { describe, expect, it } from 'vitest';
import { cappedCallRefusal } from './capped-body.js';

// What Claude Code sends (the shape of a body it sent on the runner, with its text cut short): custom tools, thinking,
// cache_control on system and message blocks, metadata.user_id, and a stream.
const claudeCode = () => ({
  model: 'claude-sonnet-5-6',
  max_tokens: 32_000,
  stream: true,
  metadata: { user_id: '{"session_id":"s"}' },
  thinking: { type: 'enabled', budget_tokens: 31_999 },
  output_config: { effort: 'high' },
  context_management: { edits: [{ type: 'clear_tool_uses_20250919' }, { type: 'clear_thinking_20251015', keep: 'all' }] },
  system: [
    { type: 'text', text: 'You are Claude Code.' },
    { type: 'text', text: 'Rules.', cache_control: { type: 'ephemeral' } },
  ],
  tools: [
    { name: 'Bash', description: 'Run a command', input_schema: { type: 'object', properties: {} } },
    { name: 'Read', description: 'Read a file', input_schema: { type: 'object' }, cache_control: { type: 'ephemeral' } },
  ],
  messages: [
    { role: 'user', content: [{ type: 'text', text: 'Fix the test.', cache_control: { type: 'ephemeral' } }] },
    {
      role: 'assistant',
      content: [
        { type: 'thinking', thinking: 'Look first.', signature: 'sig' },
        { type: 'redacted_thinking', data: 'opaque' },
        { type: 'tool_use', id: 'toolu_1', name: 'Bash', input: { command: 'ls' } },
      ],
    },
    { role: 'user', content: [{ type: 'tool_result', tool_use_id: 'toolu_1', content: [{ type: 'text', text: 'a.ts' }] }] },
    { role: 'user', content: 'Go on.' },
    { role: 'system', content: 'The working folder is /work.' },
  ],
});

describe('what a call held to a spend cap may carry', () => {
  it('takes what Claude Code sends', () => {
    expect(cappedCallRefusal('anthropic', claudeCode())).toBeNull();
    expect(cappedCallRefusal('anthropic', { ...claudeCode(), thinking: { type: 'adaptive' }, service_tier: 'standard_only' })).toBeNull();
    expect(cappedCallRefusal('anthropic', { ...claudeCode(), tool_choice: { type: 'auto', disable_parallel_tool_use: true } })).toBeNull();
  });

  it('takes Bedrock\'s version and the betas that cost no more than their tokens, only on Bedrock', () => {
    const { model: _model, stream: _stream, ...rest } = claudeCode();
    const bedrock = { ...rest, anthropic_version: 'bedrock-2023-05-31', anthropic_beta: ['interleaved-thinking-2025-05-14', 'context-1m-2025-08-07'] };
    expect(cappedCallRefusal('bedrock', bedrock)).toBeNull();
    expect(cappedCallRefusal('anthropic', bedrock)).toMatch(/anthropic_version/);
    expect(cappedCallRefusal('bedrock', { ...bedrock, anthropic_beta: ['files-api-2025-04-14'] })).toMatch(/beta "files-api/);
    expect(cappedCallRefusal('bedrock', { ...bedrock, anthropic_beta: ['computer-use-2025-01-24'] })).toMatch(/beta/);
  });

  const withMessage = (content: unknown) => ({ ...claudeCode(), messages: [{ role: 'user', content }] });

  it('refuses content given by reference: a URL, a file id, a container upload, a search result', () => {
    expect(cappedCallRefusal('anthropic', withMessage([{ type: 'image', source: { type: 'url', url: 'https://x.example/a.png' } }]))).toMatch(/image/);
    expect(cappedCallRefusal('anthropic', withMessage([{ type: 'document', source: { type: 'file', file_id: 'file_1' } }]))).toMatch(/document/);
    expect(cappedCallRefusal('anthropic', withMessage([{ type: 'container_upload', file_id: 'file_1' }]))).toMatch(/container_upload/);
    expect(cappedCallRefusal('anthropic', withMessage([{ type: 'search_result', source: 'x', title: 't', content: [] }]))).toMatch(/search_result/);
    expect(cappedCallRefusal('anthropic', withMessage([{ type: 'text', text: 'x', file_id: 'file_1' }]))).toMatch(/file_id/);
  });

  it('refuses images and PDFs even inline, since their tokens are not their bytes, and in a tool result too', () => {
    expect(cappedCallRefusal('anthropic', withMessage([{ type: 'image', source: { type: 'base64', media_type: 'image/png', data: 'iVBO' } }]))).toMatch(/an image/);
    expect(cappedCallRefusal('anthropic', withMessage([{ type: 'document', source: { type: 'base64', media_type: 'application/pdf', data: 'JVBE' } }]))).toMatch(/a document/);
    expect(cappedCallRefusal('anthropic', withMessage([{
      type: 'tool_result', tool_use_id: 't', content: [{ type: 'image', source: { type: 'base64', media_type: 'image/png', data: 'iVBO' } }],
    }]))).toMatch(/an image/);
  });

  it('refuses everything Anthropic runs on its side: server tools, MCP servers, a container, compaction', () => {
    for (const tool of [
      { type: 'web_search_20250305', name: 'web_search' },
      { type: 'web_fetch_20250910', name: 'web_fetch' },
      { type: 'code_execution_20250825', name: 'code_execution' },
      { type: 'tool_search_tool_regex_20251119', name: 'tool_search' },
      { type: 'bash_20250124', name: 'bash' },
      { type: 'text_editor_20250728', name: 'str_replace_based_edit_tool' },
      { type: 'computer_20250124', name: 'computer', display_width_px: 1, display_height_px: 1 },
      { type: 'memory_20250818', name: 'memory' },
      { type: 'mcp_toolset', mcp_server_name: 'x' },
      { type: 'a_tool_anthropic_adds_next_year', name: 'x' },
    ]) {
      expect(cappedCallRefusal('anthropic', { ...claudeCode(), tools: [tool] }), tool.type).toMatch(/Anthropic defines or runs/);
    }
    expect(cappedCallRefusal('anthropic', { ...claudeCode(), mcp_servers: [{ type: 'url', url: 'https://x.example', name: 'x' }] })).toMatch(/mcp_servers/);
    expect(cappedCallRefusal('anthropic', { ...claudeCode(), container: 'container_1' })).toMatch(/container/);
    expect(cappedCallRefusal('anthropic', { ...claudeCode(), context_management: { edits: [{ type: 'compact_20260112' }] } })).toMatch(/compact/);
    expect(cappedCallRefusal('anthropic', withMessage([{ type: 'server_tool_use', id: 's', name: 'web_search', input: {} }]))).toMatch(/server_tool_use/);
  });

  it('refuses options that cost more than the standard price, and any field it does not know', () => {
    expect(cappedCallRefusal('anthropic', { ...claudeCode(), inference_geo: 'us' })).toMatch(/inference_geo/);
    expect(cappedCallRefusal('anthropic', { ...claudeCode(), speed: 'fast' })).toMatch(/speed/);
    expect(cappedCallRefusal('anthropic', { ...claudeCode(), service_tier: 'auto' })).toMatch(/service_tier/);
    expect(cappedCallRefusal('anthropic', { ...claudeCode(), a_field_added_later: true })).toMatch(/a_field_added_later/);
    expect(cappedCallRefusal('anthropic', { ...claudeCode(), output_config: { effort: 'high', format: { type: 'json_schema' } } })).toMatch(/format/);
    expect(cappedCallRefusal('anthropic', { ...claudeCode(), metadata: { user_id: 'u', other: 1 } })).toMatch(/metadata/);
    expect(cappedCallRefusal('anthropic', { ...claudeCode(), thinking: { type: 'enabled', budget_tokens: 1, extra: 1 } })).toMatch(/thinking/);
    expect(cappedCallRefusal('anthropic', { ...claudeCode(), tools: [{ name: 'x', input_schema: {}, unknown_key: 1 }] })).toMatch(/unknown_key/);
  });
});
