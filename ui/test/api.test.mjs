import { test } from 'node:test';
import assert from 'node:assert/strict';
import { api, ApiError, setUnauthorizedHandler } from '../js/api.js';

function withMockFetch(handler, fn) {
  const orig = globalThis.fetch;
  globalThis.fetch = handler;
  return Promise.resolve().then(fn).finally(() => { globalThis.fetch = orig; });
}

test('api sends JSON, FormData, and raw text appropriately', async () => {
  const seen = [];
  await withMockFetch(async (url, opts) => {
    seen.push({ url, opts });
    return new Response(JSON.stringify({ ok: true }), { status: 200 });
  }, async () => {
    assert.deepEqual(await api('POST', '/api/x', { a: 1 }), { ok: true });
    assert.equal(seen[0].opts.headers['Content-Type'], 'application/json');
    assert.equal(seen[0].opts.body, '{"a":1}');

    const fd = new FormData();
    fd.set('k', 'v');
    await api('POST', '/api/f', fd);
    assert.equal(seen[1].opts.headers['Content-Type'], undefined);
    assert.equal(seen[1].opts.body, fd);

    await api('POST', '/api/t', 'hello');
    assert.equal(seen[2].opts.headers['Content-Type'], undefined);
    assert.equal(seen[2].opts.body, 'hello');
  });
});

test('api handles 204 as null and formats JSON error message + details', async () => {
  await withMockFetch(async (url) => {
    if (url === '/api/empty') return new Response(null, { status: 204 });
    return new Response(JSON.stringify({ message: 'Bad request', details: 'missing field' }), { status: 400 });
  }, async () => {
    assert.equal(await api('DELETE', '/api/empty'), null);
    await assert.rejects(
      () => api('GET', '/api/bad'),
      (err) => err instanceof ApiError && err.status === 400 && err.message === 'Bad request: missing field',
    );
  });
});

test('api triggers onUnauthorized on 401 except for /api/auth and /api/users/admin/init', async () => {
  let calls = 0;
  setUnauthorizedHandler(() => { calls++; });
  await withMockFetch(async () => new Response(JSON.stringify({ message: 'Unauthorized' }), { status: 401 }), async () => {
    await assert.rejects(() => api('POST', '/api/auth', {}), { status: 401 });
    await assert.rejects(() => api('POST', '/api/users/admin/init', {}), { status: 401 });
    assert.equal(calls, 0);
    await assert.rejects(() => api('GET', '/api/users/me'), { status: 401 });
    assert.equal(calls, 1);
  });
  setUnauthorizedHandler(() => {});
});
