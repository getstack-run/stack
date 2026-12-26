import { describe, expect, it } from 'vitest';
import {
  BEDROCK_MODEL_ID_PATTERN,
  BedrockInvokeRequest,
  bedrockRegionOfHosts,
  bedrockRuntimeHost,
  parseBedrockModelPath,
} from './bedrock-invoke.js';

describe('the Bedrock route path', () => {
  it('reads the model and the method, a percent-encoded version included', () => {
    expect(parseBedrockModelPath('global.anthropic.claude-opus-5-6/invoke-with-response-stream')).toEqual({
      model: 'global.anthropic.claude-opus-5-6',
      method: 'invoke-with-response-stream',
    });
    expect(parseBedrockModelPath('anthropic.claude-3-5-sonnet-20240620-v1%3A0/invoke')).toEqual({
      model: 'anthropic.claude-3-5-sonnet-20240620-v1:0',
      method: 'invoke',
    });
  });

  it('refuses another vendor, another method, a slash or a path out of the model', () => {
    for (const tail of [
      'meta.llama3-70b-instruct-v1:0/invoke',
      'global.anthropic.claude-opus-5-6/converse',
      'global.anthropic.claude-opus-5-6',
      '../../x/invoke',
      'global.anthropic.claude-opus-5-6%2F..%2Fx/invoke',
      'arn:aws:bedrock:eu-north-1:123456789012:inference-profile/x/invoke',
      'global.anthropic.claude-opus-5-6%/invoke',
      '/invoke',
    ]) {
      expect(parseBedrockModelPath(tail), tail).toBeNull();
    }
    expect(BEDROCK_MODEL_ID_PATTERN.test('GLOBAL.anthropic.claude-x')).toBe(false);
  });
});

describe('the region of a Bedrock connection', () => {
  it('is the one allowed host of a priced region', () => {
    expect(bedrockRegionOfHosts([bedrockRuntimeHost('eu-north-1')])).toBe('eu-north-1');
    expect(bedrockRegionOfHosts(['BEDROCK-RUNTIME.EU-CENTRAL-1.AMAZONAWS.COM'])).toBe('eu-central-1');
  });

  it('is nothing for no host, two hosts, an unpriced region or another host', () => {
    expect(bedrockRegionOfHosts(undefined)).toBeNull();
    expect(bedrockRegionOfHosts([])).toBeNull();
    expect(bedrockRegionOfHosts(['bedrock-runtime.eu-north-1.amazonaws.com', 'bedrock-runtime.eu-central-1.amazonaws.com'])).toBeNull();
    expect(bedrockRegionOfHosts(['bedrock-runtime.us-east-1.amazonaws.com'])).toBeNull();
    expect(bedrockRegionOfHosts(['bedrock-runtime.eu-north-1.amazonaws.com.evil.test'])).toBeNull();
    expect(bedrockRegionOfHosts(['bedrock.eu-north-1.amazonaws.com'])).toBeNull();
  });
});

describe('the Bedrock request body', () => {
  it('keeps the fields Claude Code sends that the Anthropic schema does not name', () => {
    const parsed = BedrockInvokeRequest.parse({
      model: 'global.anthropic.claude-opus-5-6',
      stream: true,
      max_tokens: 128,
      messages: [{ role: 'user', content: 'hi' }],
      anthropic_beta: ['interleaved-thinking-2025-05-14'],
      output_config: { effort: 'high' },
    });
    expect(parsed.output_config).toEqual({ effort: 'high' });
  });

  it('refuses a model that is not a Claude id', () => {
    expect(BedrockInvokeRequest.safeParse({ model: 'x', stream: false, max_tokens: 1, messages: [{ role: 'user', content: 'hi' }] }).success).toBe(false);
  });
});
