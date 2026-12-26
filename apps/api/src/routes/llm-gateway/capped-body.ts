// What a call held to a spend cap may carry: only what its worst case can be priced from, read off the request itself.
//
// The cap reserves every byte of the body at the model's highest input-side rate and every output token `max_tokens`
// allows at its highest output rate (`billing-hold.ts`). That bound holds for text, where a token is never fewer than one
// byte, and for nothing that is billed beyond its bytes: content given by reference (a URL, a file id, a container
// upload), anything Anthropic runs on its side (server tools, MCP servers, code execution, server-side compaction), a
// tool Anthropic defines (its hidden system prompt is not in the body), an image or a PDF (its tokens come from its
// pixels and pages, not its bytes), a processing option that costs more (a region of inference, a faster speed, a
// priority tier). So this is an allow list, not a block list: a field, block, tool or option it does not name is refused,
// and a new kind Anthropic adds is refused until it is priced here.
//
// What Claude Code sends is inside it: custom tools, `thinking` (enabled, adaptive or disabled), `cache_control` on
// blocks, `metadata.user_id`, `output_config.effort`, and `context_management` edits that clear tool uses or thinking.
// Pure, no I/O.

/** The fields a capped call's body may have. Bedrock's body also has `anthropic_version` (set by the gateway) and `anthropic_beta`. */
const TOP_LEVEL = new Set([
  'model', 'messages', 'system', 'max_tokens', 'metadata', 'stop_sequences', 'stream', 'temperature', 'top_p', 'top_k',
  'tools', 'tool_choice', 'thinking', 'context_management', 'output_config', 'service_tier',
]);
const BEDROCK_TOP_LEVEL = new Set(['anthropic_version', 'anthropic_beta']);

/**
 * Bedrock's beta names a capped call may carry, by prefix: none of them makes a call cost more than its tokens (the 1M
 * context is priced by the highest long-prompt rate the worst case already takes).
 */
const BEDROCK_BETA_PREFIXES = [
  'interleaved-thinking-',
  'context-management-',
  'token-efficient-tools-',
  'fine-grained-tool-streaming-',
  'context-1m-',
  'claude-code-',
];

/** The keys a block of a given type may have, besides `type`. `cache_control` only moves a token between priced rates. */
const BLOCK_KEYS: Readonly<Record<string, ReadonlySet<string>>> = {
  text: new Set(['text', 'cache_control', 'citations']),
  tool_use: new Set(['id', 'name', 'input', 'cache_control', 'caller']),
  tool_result: new Set(['tool_use_id', 'content', 'is_error', 'cache_control']),
  thinking: new Set(['thinking', 'signature', 'cache_control']),
  redacted_thinking: new Set(['data', 'cache_control']),
};

/** The blocks a message may hold. No image, document, search result, server tool result or container upload. */
const MESSAGE_BLOCKS = new Set(['text', 'tool_use', 'tool_result', 'thinking', 'redacted_thinking']);
/** The blocks a tool result may hold. */
const TOOL_RESULT_BLOCKS = new Set(['text']);

/** The keys a custom tool may have. A tool with any other `type` is Anthropic's own and refused. */
const CUSTOM_TOOL_KEYS = new Set(['name', 'description', 'input_schema', 'cache_control', 'strict', 'type', 'eager_input_streaming', 'input_examples', 'defer_loading']);

/** `context_management` edits that only take content out of the prompt: they can lower a call's cost, never raise it. */
const CONTEXT_EDIT_PREFIXES = ['clear_tool_uses_', 'clear_thinking_'];

const isObject = (value: unknown): value is Record<string, unknown> =>
  value !== null && typeof value === 'object' && !Array.isArray(value);

function blockRefusal(block: unknown, allowed: ReadonlySet<string>, where: string): string | null {
  if (!isObject(block)) return `${where} holds something that is not a content block`;
  const type = typeof block.type === 'string' ? block.type : '';
  if (!allowed.has(type)) {
    return type === 'image' || type === 'document'
      ? `${where} holds ${type === 'image' ? 'an image' : 'a document'}, whose tokens are not its bytes`
      : `${where} holds a "${type || 'untyped'}" block`;
  }
  const keys = BLOCK_KEYS[type]!;
  for (const key of Object.keys(block)) {
    if (key !== 'type' && !keys.has(key)) return `${where} has a "${type}" block with "${key}"`;
  }
  if (type === 'tool_result' && Array.isArray(block.content)) {
    for (const inner of block.content) {
      const refusal = blockRefusal(inner, TOOL_RESULT_BLOCKS, `${where}'s tool result`);
      if (refusal) return refusal;
    }
  } else if (type === 'tool_result' && block.content !== undefined && typeof block.content !== 'string') {
    return `${where} has a tool result whose content is not text`;
  }
  return null;
}

function systemRefusal(system: unknown): string | null {
  if (system === undefined || typeof system === 'string') return null;
  if (!Array.isArray(system)) return 'system is neither text nor a list of text blocks';
  for (const block of system) {
    const refusal = blockRefusal(block, new Set(['text']), 'system');
    if (refusal) return refusal;
  }
  return null;
}

function toolsRefusal(tools: unknown): string | null {
  if (tools === undefined) return null;
  if (!Array.isArray(tools)) return 'tools is not a list';
  for (const tool of tools) {
    if (!isObject(tool)) return 'a tool is not an object';
    if (tool.type !== undefined && tool.type !== 'custom') {
      return `the tool "${String(tool.type)}" is one Anthropic defines or runs`;
    }
    for (const key of Object.keys(tool)) {
      if (!CUSTOM_TOOL_KEYS.has(key)) return `a tool has "${key}"`;
    }
  }
  return null;
}

function toolChoiceRefusal(choice: unknown): string | null {
  if (choice === undefined) return null;
  if (!isObject(choice)) return 'tool_choice is not an object';
  if (!['auto', 'any', 'tool', 'none'].includes(String(choice.type))) return 'tool_choice has a type it does not price';
  for (const key of Object.keys(choice)) {
    if (!['type', 'name', 'disable_parallel_tool_use'].includes(key)) return `tool_choice has "${key}"`;
  }
  return null;
}

function thinkingRefusal(thinking: unknown): string | null {
  if (thinking === undefined) return null;
  if (!isObject(thinking)) return 'thinking is not an object';
  if (!['enabled', 'disabled', 'adaptive'].includes(String(thinking.type))) return 'thinking has a type it does not price';
  for (const key of Object.keys(thinking)) {
    if (!['type', 'budget_tokens', 'display'].includes(key)) return `thinking has "${key}"`;
  }
  return null;
}

function contextManagementRefusal(value: unknown): string | null {
  if (value === undefined) return null;
  if (!isObject(value)) return 'context_management is not an object';
  for (const key of Object.keys(value)) if (key !== 'edits') return `context_management has "${key}"`;
  if (value.edits === undefined) return null;
  if (!Array.isArray(value.edits)) return 'context_management.edits is not a list';
  for (const edit of value.edits) {
    const type = isObject(edit) && typeof edit.type === 'string' ? edit.type : '';
    if (!CONTEXT_EDIT_PREFIXES.some((prefix) => type.startsWith(prefix))) {
      return `the context edit "${type || 'untyped'}" may make Anthropic run the model again`;
    }
  }
  return null;
}

/**
 * Why a call held to a spend cap cannot be priced from its own body, or null when it can. `provider` is the capped
 * provider (`anthropic` or `bedrock`); `body` is what goes upstream.
 */
export function cappedCallRefusal(provider: string, body: Record<string, unknown>): string | null {
  for (const key of Object.keys(body)) {
    if (!TOP_LEVEL.has(key) && !(provider === 'bedrock' && BEDROCK_TOP_LEVEL.has(key))) {
      return `the request has "${key}"`;
    }
  }
  if (!Array.isArray(body.messages)) return 'messages is not a list';
  for (const message of body.messages) {
    if (!isObject(message)) return 'a message is not an object';
    for (const key of Object.keys(message)) if (key !== 'role' && key !== 'content') return `a message has "${key}"`;
    if (typeof message.content === 'string') continue;
    if (!Array.isArray(message.content)) return 'a message has content that is neither text nor blocks';
    for (const block of message.content) {
      const refusal = blockRefusal(block, MESSAGE_BLOCKS, 'a message');
      if (refusal) return refusal;
    }
  }
  const refusal =
    systemRefusal(body.system) ??
    toolsRefusal(body.tools) ??
    toolChoiceRefusal(body.tool_choice) ??
    thinkingRefusal(body.thinking) ??
    contextManagementRefusal(body.context_management);
  if (refusal) return refusal;
  if (body.metadata !== undefined) {
    if (!isObject(body.metadata)) return 'metadata is not an object';
    for (const key of Object.keys(body.metadata)) if (key !== 'user_id') return `metadata has "${key}"`;
  }
  if (body.output_config !== undefined) {
    if (!isObject(body.output_config)) return 'output_config is not an object';
    for (const key of Object.keys(body.output_config)) if (key !== 'effort') return `output_config has "${key}"`;
  }
  // Priority capacity is billed apart from tokens; only the standard tier is priced.
  if (body.service_tier !== undefined && body.service_tier !== 'standard_only') return 'service_tier is not "standard_only"';
  if (body.anthropic_beta !== undefined) {
    if (!Array.isArray(body.anthropic_beta)) return 'anthropic_beta is not a list';
    for (const beta of body.anthropic_beta) {
      if (typeof beta !== 'string' || !BEDROCK_BETA_PREFIXES.some((prefix) => beta.startsWith(prefix))) {
        return `the beta "${String(beta)}" is not one it prices`;
      }
    }
  }
  return null;
}
