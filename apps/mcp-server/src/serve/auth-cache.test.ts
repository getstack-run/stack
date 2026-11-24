import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { AUTH_CONTEXT_CACHE_TTL_MS, createAuthContextCache } from './auth-cache.js';
import type { AuthContext } from './types.js';

const valid = (id: string): AuthContext => ({ status: 'valid', principalFingerprint: `operator:${id}`, isPlatformStaff: false });

function setup() {
  let clock = 1_000;
  const cache = createAuthContextCache({ now: () => clock });
  let asked = 0;
  const loader = (context: AuthContext) => async () => {
    asked += 1;
    return context;
  };
  return { cache, asked: () => asked, loader, advance: (ms: number) => { clock += ms; } };
}

describe('the answer the API gave about a bearer', () => {
  it('is never kept while the process cannot hear revocations: every request asks', async () => {
    const { cache, asked, loader } = setup();
    await cache.resolve('a', loader(valid('1')));
    await cache.resolve('a', loader(valid('1')));
    assert.equal(asked(), 2);
  });

  it('is kept for its bearer only, for seconds, while the process hears revocations', async () => {
    const { cache, asked, loader, advance } = setup();
    cache.setLive(true);
    assert.deepEqual(await cache.resolve('a', loader(valid('1'))), valid('1'));
    assert.deepEqual(await cache.resolve('a', loader(valid('wrong'))), valid('1'));
    assert.deepEqual(await cache.resolve('b', loader(valid('2'))), valid('2'));
    assert.equal(asked(), 2);
    advance(AUTH_CONTEXT_CACHE_TTL_MS + 1);
    assert.deepEqual(await cache.resolve('a', loader(valid('1-again'))), valid('1-again'));
    assert.equal(asked(), 3);
  });

  it('is kept only when it says the bearer is valid', async () => {
    const { cache, asked, loader } = setup();
    cache.setLive(true);
    for (const answer of [{ status: 'invalid' }, { status: 'unavailable', retryAfterSeconds: 5 }, { status: 'rate_limited', retryAfterSeconds: 5 }] as AuthContext[]) {
      await cache.resolve('a', loader(answer));
      await cache.resolve('a', loader(answer));
    }
    assert.equal(asked(), 6);
  });

  it('is emptied at once by a revocation, and turning the cache off or on starts it empty', async () => {
    const { cache, asked, loader } = setup();
    cache.setLive(true);
    await cache.resolve('a', loader(valid('1')));
    cache.clear();
    await cache.resolve('a', loader(valid('1')));
    assert.equal(asked(), 2);
    cache.setLive(false);
    await cache.resolve('a', loader(valid('1')));
    cache.setLive(true);
    await cache.resolve('a', loader(valid('1')));
    await cache.resolve('a', loader(valid('1')));
    assert.equal(asked(), 4);
  });

  it('is shared by requests that arrive while it is being asked, but never by one that arrives after a revocation', async () => {
    const { cache, asked } = setup();
    cache.setLive(true);
    let release!: (context: AuthContext) => void;
    const slow = () => new Promise<AuthContext>((resolve) => {
      asked_();
      release = resolve;
    });
    let slowAsks = 0;
    const asked_ = () => { slowAsks += 1; };
    const first = cache.resolve('a', slow);
    const second = cache.resolve('a', slow);
    assert.equal(slowAsks, 1);
    // A revocation is announced while the ask is under way: a request after it asks again, and the answer that began
    // before it is not kept.
    cache.clear();
    const third = cache.resolve('a', async () => valid('fresh'));
    release(valid('stale'));
    assert.deepEqual(await first, valid('stale'));
    assert.deepEqual(await second, valid('stale'));
    assert.deepEqual(await third, valid('fresh'));
    assert.deepEqual(await cache.resolve('a', async () => valid('x')), valid('fresh'), 'what is kept is the answer that began after the revocation');
    assert.equal(asked(), 0);
  });

  it('forgets the oldest bearers past its bound', async () => {
    const { cache, asked, loader } = setup();
    cache.setLive(true);
    for (let i = 0; i < 2_100; i += 1) await cache.resolve(`b${i}`, loader(valid(String(i))));
    assert.equal(asked(), 2_100);
    await cache.resolve('b2099', loader(valid('x')));
    assert.equal(asked(), 2_100, 'the newest is kept');
    await cache.resolve('b0', loader(valid('0')));
    assert.equal(asked(), 2_101, 'the oldest was dropped');
  });
});
