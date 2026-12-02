import { Stack, StackError } from '@getstackrun/sdk';
import type { BearerSource, Uploader, WorkApi } from './http.js';

/**
 * Uploads through the SDK as the signed-in person: a Markdown file private to them (`member` visibility), then the brain.
 * The bearer token comes from a token source that keeps it in memory, so many uploads spend no refresh token.
 */
export function sdkUploader(tokens: BearerSource, apiUrl: string, api: WorkApi): Uploader {
  return {
    async uploadMarkdown(name: string, text: string): Promise<string> {
      const stack = new Stack({ apiKey: await tokens.token(), baseUrl: apiUrl });
      try {
        const file = await stack.drive.upload({ name, content_type: 'text/markdown', content_text: text, visibility: 'member' });
        return file.id;
      } catch (error) {
        if (error instanceof StackError && error.status > 0) throw new Error(`${error.message} (${error.code})`, { cause: error });
        throw error;
      }
    },
    async addToBrain(fileIds: string[]): Promise<void> {
      await api.call('POST', '/v1/brain/files', { body: fileIds.length === 1 ? { file_id: fileIds[0] } : { file_ids: fileIds } });
    },
  };
}
