import test from 'node:test';
import assert from 'node:assert/strict';
import { createItemServer } from './server.mjs';

// Ordinary unit test after an AI agent weakens assertions to "fix" CI:
// passes `node --test example/naive.test.mjs` with exit code 0 despite missing `name`.
test('GET /items/1 returns 200 (false green)', async () => {
  const srv = createItemServer();
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${srv.address().port}`;
  try {
    const res = await fetch(`${base}/items/1`);
    const body = await res.json();
    assert.equal(res.status, 200);
    assert.equal(body.id, '1');
  } finally {
    srv.close();
  }
});
