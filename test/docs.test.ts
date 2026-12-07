import assert from 'node:assert/strict';
import test from 'node:test';
import { memoryObjects } from '../blocks/objects/index.ts';
import { Files } from '../src/app.ts';
import { FEATURES } from '../src/features.ts';
import { serve } from '../src/server.ts';
import { State, memoryPersist } from '../src/state.ts';
import { checkDocs } from '../tools/docs-check.ts';

test('docs hook: every feature in FEATURES is documented in README.md and docs/', () => {
  assert.deepEqual(checkDocs(), []);
});

test('in-app /apps/files/about and /apps/files/help render full feature catalog and training guide', async () => {
  const state = await State.open(memoryPersist());
  const files = new Files(state, memoryObjects());
  await files.addPerson('ana', 'a very strong password', { admin: true });
  await state.flush();
  const server = await serve(files, 0);
  const port = (server.address() as { port: number }).port;
  const origin = `http://127.0.0.1:${port}`;
  try {
    const login = await fetch(`${origin}/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: 'user=ana&password=a+very+strong+password',
      redirect: 'manual',
    });
    const cookie = login.headers.get('set-cookie')?.split(';')[0] ?? '';

    const about = await fetch(`${origin}/apps/files/about`, { headers: { cookie } });
    assert.equal(about.status, 200);
    const aboutHtml = await about.text();
    for (const f of FEATURES) {
      assert.ok(aboutHtml.includes(f.title) || aboutHtml.includes(f.title.replace(/&/g, '&amp;')), `About page missing feature: ${f.title}`);
    }

    const help = await fetch(`${origin}/apps/files/help`, { headers: { cookie } });
    assert.equal(help.status, 200);
    const helpHtml = await help.text();
    assert.match(helpHtml, /Files Training/);
    assert.match(helpHtml, /FILES_CORS_ORIGINS/);
  } finally {
    server.close();
  }
});
