import { statSync } from 'node:fs';
import { basename, extname } from 'node:path';
import { Stack, StackError, type UploadDrivePathInput } from '@getstackrun/sdk';
import { API_URL, api, currentControlRef, requireToken, takeFlag } from './api.js';
import { flag, positional, refusePassportInArgv, stdinPassportHeaders as passportHeaders, takeSwitch, wholeNumber } from './account-args.js';
import { BUFFERED_MAX_BYTES, MAX_FILE_BYTES, progressWriter } from './drive-upload.js';
import { printJson } from './format.js';

// The agent drive: an account's files. An agent's file is private to it unless
// it is shared with the account; the owner sees every file. Every file is
// untrusted content to whoever reads it.
//
// An agent acts under its Passport. The Passport is a secret, so it is read from
// stdin (piped, or typed at a hidden prompt) and never from argv, and only with
// --passport-stdin: without it the call runs as the operator.

// The drive takes a file of any type and stores it as it is: the type is only a label. This is the label a file's extension suggests
// (the same as the API's, which a test keeps in step); a file whose extension is not here is sent with no type and the API labels it
// application/octet-stream. --type names another.
const TYPE_BY_EXTENSION: Record<string, string> = {
  '.txt': 'text/plain',
  '.log': 'text/plain',
  '.md': 'text/markdown',
  '.markdown': 'text/markdown',
  '.csv': 'text/csv',
  '.json': 'application/json',
  '.pdf': 'application/pdf',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.gif': 'image/gif',
  '.webp': 'image/webp',
  '.svg': 'image/svg+xml',
  '.mp3': 'audio/mpeg',
  '.wav': 'audio/wav',
  '.ogg': 'audio/ogg',
  '.mp4': 'video/mp4',
  '.webm': 'video/webm',
  '.zip': 'application/zip',
  '.gz': 'application/gzip',
  '.stl': 'model/stl',
  '.3mf': 'model/3mf',
  '.step': 'model/step',
  '.stp': 'model/step',
  '.dxf': 'image/vnd.dxf',
  '.doc': 'application/msword',
  '.docx': 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  '.xls': 'application/vnd.ms-excel',
  '.xlsx': 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  '.ppt': 'application/vnd.ms-powerpoint',
  '.pptx': 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
};
/** A file declared as one of these is read whole by the API, so it is held to 10 MB. */
const TEXT_TYPES = new Set(['text/plain', 'text/markdown', 'text/csv', 'application/json']);

function filePath(id: string): string {
  return `/v1/drive/files/${encodeURIComponent(id)}`;
}

/**
 * Who sees the file: `--account` (every agent of the account), `--private` (the agent alone) or `--member` (the person signed in
 * alone; the CLI's own sign-in names them, never an argument). All three are always taken off the line, and naming more than one is refused.
 */
function visibilitySwitch(args: string[]): 'account' | 'agent' | 'member' | undefined {
  const chosen: Array<'account' | 'agent' | 'member'> = [];
  if (takeSwitch(args, '--account')) chosen.push('account');
  if (takeSwitch(args, '--private')) chosen.push('agent');
  if (takeSwitch(args, '--member')) chosen.push('member');
  if (chosen.length > 1) throw new Error('Invalid input: give one of --account, --private and --member');
  return chosen[0];
}

/** What `drive upload` sends: one file on disk, streamed as the body of a single request. */
function planUpload(args: string[]): UploadDrivePathInput {
  const file = positional(args, 'file');
  const type = flag(args, '--type') ?? TYPE_BY_EXTENSION[extname(file).toLowerCase()];
  const isText = type !== undefined && TEXT_TYPES.has(type);
  const name = flag(args, '--name') ?? basename(file);
  const expires = wholeNumber(args, '--expires');
  const visibility = visibilitySwitch(args);
  const size = statSync(file).size;
  if (size === 0) throw new Error('Invalid input: the file is empty');
  if (size > MAX_FILE_BYTES) throw new Error('Invalid input: a drive file is 1 GB at most');
  if (isText && size > BUFFERED_MAX_BYTES) throw new Error('Invalid input: a file typed as text, Markdown, CSV or JSON is 10 MB at most');
  return {
    path: file,
    name,
    ...(type !== undefined ? { content_type: type } : {}),
    ...(visibility ? { visibility } : {}),
    ...(expires !== undefined ? { expires_in_seconds: expires } : {}),
  };
}

/** The file goes up as one request, streamed from disk, under the CLI's own sign-in; progress is on stderr. */
async function uploadFile(input: UploadDrivePathInput, passportToken: string | undefined): Promise<unknown> {
  const signedIn = new Stack({ apiKey: await requireToken(), baseUrl: API_URL });
  const ref = currentControlRef();
  const stack = ref === undefined ? signedIn : signedIn.withControlRef(ref);
  try {
    return await stack.drive.upload(input, { ...(passportToken ? { passportToken } : {}), onProgress: progressWriter() });
  } catch (error) {
    if (error instanceof StackError && error.status > 0) throw new Error(`${error.message} (${error.code})`, { cause: error });
    throw error;
  }
}

export async function cmdDrive(argv: string[]): Promise<void> {
  const args = [...argv];
  takeFlag(args, '--json');
  refusePassportInArgv(args);
  const sub = args.shift();

  if (sub === 'list') {
    const limit = flag(args, '--limit');
    const cursor = flag(args, '--cursor');
    const headers = await passportHeaders(args);
    return printJson(await api('GET', '/v1/drive/files', { query: { ...(limit ? { limit } : {}), ...(cursor ? { cursor } : {}) }, ...headers }));
  }

  if (sub === 'upload') {
    const input = planUpload(args);
    const headers = await passportHeaders(args);
    return printJson(await uploadFile(input, headers.headers?.['X-Passport-Token']));
  }

  const id = positional(args, 'file id');
  if (sub === 'get') return printJson(await api('GET', filePath(id), await passportHeaders(args)));
  if (sub === 'read') return printJson(await api('GET', `${filePath(id)}/content`, await passportHeaders(args)));
  if (sub === 'delete') {
    const headers = await passportHeaders(args);
    await api('DELETE', filePath(id), { expectEmpty: true, ...headers });
    return printJson({ deleted: id });
  }
  if (sub === 'update') {
    const body: Record<string, unknown> = {};
    const visibility = visibilitySwitch(args);
    if (visibility) body['visibility'] = visibility;
    if (takeSwitch(args, '--no-expiry')) body['expires_in_seconds'] = null;
    const expires = wholeNumber(args, '--expires');
    if (expires !== undefined) body['expires_in_seconds'] = expires;
    const headers = await passportHeaders(args);
    return printJson(await api('PATCH', filePath(id), { body, ...headers }));
  }
  if (sub === 'copy') {
    const body: Record<string, unknown> = {};
    const name = flag(args, '--name');
    if (name !== undefined) body['name'] = name;
    const visibility = visibilitySwitch(args);
    if (visibility) body['visibility'] = visibility;
    const expires = wholeNumber(args, '--expires');
    if (expires !== undefined) body['expires_in_seconds'] = expires;
    const headers = await passportHeaders(args);
    return printJson(await api('POST', `${filePath(id)}/copy`, { body, ...headers }));
  }
  if (sub === 'share') {
    const ttl = wholeNumber(args, '--ttl');
    const max = wholeNumber(args, '--max-downloads');
    const headers = await passportHeaders(args);
    const body = { ...(ttl !== undefined ? { ttl_seconds: ttl } : {}), ...(max !== undefined ? { max_downloads: max } : {}) };
    return printJson(await api('POST', `${filePath(id)}/links`, { body, ...headers }));
  }
  if (sub === 'links') return printJson(await api('GET', `${filePath(id)}/links`, await passportHeaders(args)));
  if (sub === 'unshare') {
    const linkId = positional(args, 'link id');
    const headers = await passportHeaders(args);
    await api('DELETE', `${filePath(id)}/links/${encodeURIComponent(linkId)}`, { expectEmpty: true, ...headers });
    return printJson({ ended: linkId });
  }
  throw new Error('Invalid input: drive takes list, upload, get, read, update, copy, delete, share, links or unshare');
}
