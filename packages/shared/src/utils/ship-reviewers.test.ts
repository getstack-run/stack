import { describe, expect, it } from 'vitest';
import { readShipReviewers } from './ship-reviewers.js';

const settings = { list: 'agt_code, agt_sec, agt_third', codeReviewer: 'agt_code', securityReviewer: 'agt_sec', laneAgent: 'agt_lane', systemOperator: 'op_s' };
const read = (over: Partial<Record<keyof typeof settings, string | undefined>> = {}) => [...readShipReviewers({ ...settings, ...over })];

describe('STACK\'s pinned reviewers and their roles', () => {
  it('gives each agent of the list its role, or none', () => {
    expect(read()).toEqual([['agt_code', 'code_reviewer'], ['agt_sec', 'security_reviewer'], ['agt_third', null]]);
    expect(read({ codeReviewer: ' agt_code ' })[0]).toEqual(['agt_code', 'code_reviewer']);
  });

  it('names nobody without a list or a system operator, or when an entry is malformed or the build lane\'s agent', () => {
    for (const over of [{ list: '' }, { list: undefined }, { list: ' , ' }, { list: 'agt_code,not an id' }, { list: 'agt_code,agt_lane' }, { systemOperator: '' }, { systemOperator: undefined }]) {
      expect(read(over), JSON.stringify(over)).toEqual([]);
    }
  });

  it('gives no role to an agent named for both, and none for an agent outside the list or an unset setting', () => {
    expect(read({ securityReviewer: 'agt_code' }).map(([, role]) => role)).toEqual([null, null, null]);
    expect(read({ codeReviewer: undefined, securityReviewer: undefined }).map(([, role]) => role)).toEqual([null, null, null]);
    expect(read({ securityReviewer: 'agt_elsewhere' }).map(([, role]) => role)).toEqual(['code_reviewer', null, null]);
    expect(read({ codeReviewer: '' }).map(([, role]) => role)).toEqual([null, 'security_reviewer', null]);
  });
});
