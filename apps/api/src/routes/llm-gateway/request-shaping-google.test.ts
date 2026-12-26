// The gateway's reading of a Google generateContent body: what it costs at most, what it refuses as variable cost, and
// what goes upstream (the model and the streaming choice travel in Google's address, not the body).
import { describe, expect, it } from 'vitest';
import { completionCount, countImageInputs, maxOutputTokens, prepareProviderBody, unsupportedVariableCost } from './request-shaping.js';

const BODY = { model: 'gemini-helium', stream: true, contents: [{ role: 'user', parts: [{ text: 'hi' }] }], generationConfig: { maxOutputTokens: 64, candidateCount: 2 } };

describe('a Google body', () => {
  it('names its output limit and its number of answers in generationConfig', () => {
    expect(maxOutputTokens(BODY)).toBe(64);
    expect(completionCount(BODY)).toBe(2);
    expect(maxOutputTokens({ contents: [] })).toBeNull();
    expect(completionCount({ contents: [] })).toBe(1);
    expect(completionCount({ n: 3 })).toBe(3);
  });

  it('counts its pictures, inline or by file', () => {
    expect(
      countImageInputs({
        contents: [
          { role: 'user', parts: [{ text: 'look' }, { inlineData: { mimeType: 'image/png', data: 'AAAA' } }, { fileData: { mimeType: 'image/jpeg', fileUri: 'x' } }] },
          { role: 'user', parts: [{ inlineData: { mimeType: 'application/pdf', data: 'AAAA' } }] },
        ],
      }),
    ).toBe(2);
  });

  it('refuses grounding tools and picture or sound output as variable cost', () => {
    for (const tool of [{ googleSearch: {} }, { googleSearchRetrieval: {} }, { urlContext: {} }, { googleMaps: {} }]) {
      expect(unsupportedVariableCost({ ...BODY, tools: [tool] }), Object.keys(tool)[0]).toMatch(/web tools/);
    }
    expect(unsupportedVariableCost({ ...BODY, generationConfig: { responseModalities: ['TEXT', 'IMAGE'] } })).toMatch(/image and audio/);
    expect(unsupportedVariableCost({ ...BODY, generationConfig: { responseModalities: ['AUDIO'] } })).toMatch(/image and audio/);
    expect(unsupportedVariableCost({ ...BODY, tools: [{ functionDeclarations: [{ name: 'lookup' }] }] })).toBeNull();
  });

  it('goes upstream without the model and the stream flag, which are in the address', () => {
    const prepared = prepareProviderBody('google', BODY, true);
    expect(prepared).toEqual({ contents: BODY.contents, generationConfig: BODY.generationConfig });
    expect(BODY.model).toBe('gemini-helium');
  });
});
