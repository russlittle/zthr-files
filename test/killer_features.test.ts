import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { createServer } from 'node:http';
import test from 'node:test';
import { memoryObjects } from '../blocks/objects/index.ts';
import { Files } from '../src/app.ts';
import { serve } from '../src/server.ts';
import { State, memoryPersist } from '../src/state.ts';

async function startTestServer(o: { enforceLinkPassword?: boolean; maxLinkExpiryDays?: number | null } = {}) {
  const persist = memoryPersist();
  const state = await State.open(persist);
  const files = new Files(state, memoryObjects(), o);
  await files.addPerson('ana', 'a very strong password', { admin: true });
  await state.flush();
  const server = await serve(files, 0);
  const port = (server.address() as { port: number }).port;
  const origin = `http://127.0.0.1:${port}`;
  const auth = `Basic ${Buffer.from('ana:a very strong password').toString('base64')}`;
  return { files, state, server, origin, auth };
}

async function webLogin(origin: string) {
  const r = await fetch(`${origin}/login`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', origin },
    body: 'user=ana&password=a+very+strong+password',
    redirect: 'manual',
  });
  assert.equal(r.status, 303);
  const cookie = r.headers.get('set-cookie')!.split(';')[0]!;
  const home = await (await fetch(`${origin}/apps/files`, { headers: { cookie } })).text();
  const tok = /name="requesttoken" value="([^"]+)"/.exec(home)![1]!;
  return { cookie, tok };
}

test('1 & 5: unified search (filename, tag, content) and real-time activity feed', async () => {
  const { server, origin, auth } = await startTestServer();
  try {
    await fetch(`${origin}/remote.php/dav/files/ana/roadmap.md`, {
      method: 'PUT',
      headers: { authorization: auth, 'content-type': 'text/markdown' },
      body: 'Q4 Launch Plan: quantum-safe delta sync is live.',
    });
    const searchRes = await fetch(`${origin}/ocs/v2.php/search/providers/files/search?term=quantum-safe&format=json`, {
      headers: { authorization: auth, 'ocs-apirequest': 'true' },
    });
    assert.equal(searchRes.status, 200);
    const searchJson = (await searchRes.json()) as { ocs: { data: { entries: { title: string; subline: string }[] } } };
    assert.equal(searchJson.ocs.data.entries.length, 1);
    assert.equal(searchJson.ocs.data.entries[0]!.title, 'roadmap.md');
    assert.match(searchJson.ocs.data.entries[0]!.subline, /quantum-safe/);

    const actRes = await fetch(`${origin}/ocs/v2.php/apps/activity/api/v2/activity?format=json`, {
      headers: { authorization: auth, 'ocs-apirequest': 'true' },
    });
    assert.equal(actRes.status, 200);
    const actJson = (await actRes.json()) as { ocs: { data: { type: string; object_name: string }[] } };
    assert.ok(actJson.ocs.data.some((a) => a.type === 'file.created' && a.object_name === '/roadmap.md'));
  } finally {
    server.close();
  }
});

test('2 & 3: anonymous File Drop upload links and view-only hideDownload share links', async () => {
  const { server, origin, auth } = await startTestServer();
  try {
    await fetch(`${origin}/remote.php/dav/files/ana/DropBox`, { method: 'MKCOL', headers: { authorization: auth } });
    // Write-only File Drop (permissions=4)
    const dropShare = await (await fetch(`${origin}/ocs/v2.php/apps/files_sharing/api/v1/shares?format=json`, {
      method: 'POST',
      headers: { authorization: auth, 'ocs-apirequest': 'true', 'content-type': 'application/x-www-form-urlencoded' },
      body: 'path=/DropBox&shareType=3&permissions=4',
    })).json() as { ocs: { data: { token: string } } };
    const dropTok = dropShare.ocs.data.token;
    const putDrop = await fetch(`${origin}/s/${dropTok}/upload/client-submission.txt`, {
      method: 'PUT',
      body: 'dropped anonymously',
    });
    assert.equal(putDrop.status, 201);
    const dropPage = await (await fetch(`${origin}/s/${dropTok}`)).text();
    assert.match(dropPage, /File Drop/);
    assert.doesNotMatch(dropPage, /client-submission\.txt/, 'write-only dropbox hides existing files');

    const stored = await fetch(`${origin}/remote.php/dav/files/ana/DropBox/client-submission.txt`, { headers: { authorization: auth } });
    assert.equal(await stored.text(), 'dropped anonymously');

    // View-only share (hideDownload=true)
    await fetch(`${origin}/remote.php/dav/files/ana/secret-spec.txt`, { method: 'PUT', headers: { authorization: auth }, body: 'Confidential Preview Only' });
    const viewShare = await (await fetch(`${origin}/ocs/v2.php/apps/files_sharing/api/v1/shares?format=json`, {
      method: 'POST',
      headers: { authorization: auth, 'ocs-apirequest': 'true', 'content-type': 'application/x-www-form-urlencoded' },
      body: 'path=/secret-spec.txt&shareType=3&permissions=1&hideDownload=true',
    })).json() as { ocs: { data: { token: string; hide_download: number } } };
    assert.equal(viewShare.ocs.data.hide_download, 1);
    const dlBlocked = await fetch(`${origin}/s/${viewShare.ocs.data.token}/download`);
    assert.equal(dlBlocked.status, 403);
    const pv = await fetch(`${origin}/s/${viewShare.ocs.data.token}/preview`);
    assert.equal(pv.status, 200);
    assert.match(await pv.text(), /Confidential Preview Only/);
  } finally {
    server.close();
  }
});

test('4: content-addressed blob deduplication saves physical bytes and keeps copies safe on delete', async () => {
  const { server, origin, auth } = await startTestServer();
  try {
    const payload = 'A'.repeat(32_768);
    await fetch(`${origin}/remote.php/dav/files/ana/one.txt`, { method: 'PUT', headers: { authorization: auth }, body: payload });
    await fetch(`${origin}/remote.php/dav/files/ana/two.txt`, { method: 'PUT', headers: { authorization: auth }, body: payload });
    await fetch(`${origin}/remote.php/dav/files/ana/one.txt`, {
      method: 'COPY',
      headers: { authorization: auth, destination: `${origin}/remote.php/dav/files/ana/three.txt` },
    });
    const stats = (await (await fetch(`${origin}/ocs/v2.php/apps/files/api/v1/storage?format=json`, {
      headers: { authorization: auth, 'ocs-apirequest': 'true' },
    })).json()) as { ocs: { data: { logicalBytes: number; physicalBytes: number; savedBytes: number; dedupRatio: number } } };
    assert.equal(stats.ocs.data.logicalBytes, 32_768 * 3);
    assert.equal(stats.ocs.data.physicalBytes, 32_768);
    assert.equal(stats.ocs.data.savedBytes, 32_768 * 2);
    assert.equal(stats.ocs.data.dedupRatio, 3);

    // Delete one copy and verify remaining copy is still intact
    await fetch(`${origin}/remote.php/dav/files/ana/one.txt`, { method: 'DELETE', headers: { authorization: auth } });
    const two = await fetch(`${origin}/remote.php/dav/files/ana/two.txt`, { headers: { authorization: auth } });
    assert.equal(two.status, 200);
    assert.equal((await two.text()).length, 32_768);
  } finally {
    server.close();
  }
});

test('6, 7 & 8: favorites filter, bulk ZIP/tag/delete, and version diff + restore', async () => {
  const { server, origin, auth } = await startTestServer();
  try {
    await fetch(`${origin}/remote.php/dav/files/ana/alpha.txt`, { method: 'PUT', headers: { authorization: auth }, body: 'line1\nline2\n' });
    await fetch(`${origin}/remote.php/dav/files/ana/alpha.txt`, { method: 'PUT', headers: { authorization: auth }, body: 'line1\nline2-edited\n' });
    await fetch(`${origin}/remote.php/dav/files/ana/beta.txt`, { method: 'PUT', headers: { authorization: auth }, body: 'beta' });

    const { cookie, tok } = await webLogin(origin);
    // Favorite alpha.txt
    const favRes = await fetch(`${origin}/apps/files/favorite`, {
      method: 'POST',
      headers: { cookie, origin, 'content-type': 'application/x-www-form-urlencoded' },
      body: `requesttoken=${encodeURIComponent(tok)}&dir=/&path=/alpha.txt&on=1`,
      redirect: 'manual',
    });
    assert.equal(favRes.status, 303);
    const favHtml = await (await fetch(`${origin}/apps/files?fav=1`, { headers: { cookie } })).text();
    assert.match(favHtml, /alpha\.txt/);
    assert.doesNotMatch(favHtml, /beta\.txt/);

    // Bulk ZIP
    const zipRes = await fetch(`${origin}/apps/files/bulk`, {
      method: 'POST',
      headers: { cookie, origin, 'content-type': 'application/x-www-form-urlencoded' },
      body: `requesttoken=${encodeURIComponent(tok)}&dir=/&op=zip&paths=${encodeURIComponent('/alpha.txt')}&paths=${encodeURIComponent('/beta.txt')}`,
    });
    assert.equal(zipRes.status, 200);
    assert.equal(zipRes.headers.get('content-type'), 'application/zip');
    const zipBuf = Buffer.from(await zipRes.arrayBuffer());
    assert.equal(zipBuf.readUInt32LE(0), 0x04034b50);

    // Diff viewer & restore
    const diffHtml = await (await fetch(`${origin}/apps/files/diff?path=${encodeURIComponent('/alpha.txt')}`, { headers: { cookie } })).text();
    assert.match(diffHtml, /- line2/);
    assert.match(diffHtml, /\+ line2-edited/);
    const vid = /name="v" value="([^"]+)"/.exec(diffHtml)![1]!;
    const restoreRes = await fetch(`${origin}/apps/files/diff/restore`, {
      method: 'POST',
      headers: { cookie, origin, 'content-type': 'application/x-www-form-urlencoded' },
      body: `requesttoken=${encodeURIComponent(tok)}&path=/alpha.txt&v=${encodeURIComponent(vid)}`,
      redirect: 'manual',
    });
    assert.equal(restoreRes.status, 303);
    const restored = await (await fetch(`${origin}/remote.php/dav/files/ana/alpha.txt`, { headers: { authorization: auth } })).text();
    assert.equal(restored, 'line1\nline2\n');
  } finally {
    server.close();
  }
});

test('9 & 10: enforced share password/expiry policy and HMAC-signed flow webhooks', async () => {
  const received: { sig: string | undefined; body: string }[] = [];
  const hookSrv = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      received.push({ sig: req.headers['x-zthr-signature'] as string | undefined, body: Buffer.concat(chunks).toString('utf8') });
      res.writeHead(200).end('ok');
    });
  });
  await new Promise<void>((resolve) => hookSrv.listen(0, '127.0.0.1', resolve));
  const hookPort = (hookSrv.address() as { port: number }).port;

  const { server, origin, auth } = await startTestServer({ enforceLinkPassword: true, maxLinkExpiryDays: 7 });
  try {
    await fetch(`${origin}/remote.php/dav/files/ana/policy.txt`, { method: 'PUT', headers: { authorization: auth }, body: 'guarded' });
    // Rejects link without password
    const badLink = await fetch(`${origin}/ocs/v2.php/apps/files_sharing/api/v1/shares?format=json`, {
      method: 'POST',
      headers: { authorization: auth, 'ocs-apirequest': 'true', 'content-type': 'application/x-www-form-urlencoded' },
      body: 'path=/policy.txt&shareType=3',
    });
    assert.equal(badLink.status, 400);

    // Accepts link with password and auto-caps expiry
    const okLink = await (await fetch(`${origin}/ocs/v2.php/apps/files_sharing/api/v1/shares?format=json`, {
      method: 'POST',
      headers: { authorization: auth, 'ocs-apirequest': 'true', 'content-type': 'application/x-www-form-urlencoded' },
      body: 'path=/policy.txt&shareType=3&password=StrongLinkPass123!',
    })).json() as { ocs: { data: { expiration: string } } };
    assert.ok(okLink.ocs.data.expiration.length >= 10);

    // Register signed webhook & trigger file.created
    const reg = await fetch(`${origin}/ocs/v2.php/apps/files/api/v1/webhooks?format=json`, {
      method: 'POST',
      headers: { authorization: auth, 'ocs-apirequest': 'true', 'content-type': 'application/x-www-form-urlencoded' },
      body: `url=${encodeURIComponent(`http://127.0.0.1:${hookPort}/hook`)}&events=file.created&secret=my-webhook-secret`,
    });
    assert.equal(reg.status, 200);

    await fetch(`${origin}/remote.php/dav/files/ana/trigger.txt`, { method: 'PUT', headers: { authorization: auth }, body: 'hello hook' });
    await new Promise((r) => setTimeout(r, 150));
    assert.equal(received.length, 1);
    const expectedSig = `sha256=${createHmac('sha256', 'my-webhook-secret').update(received[0]!.body).digest('hex')}`;
    assert.equal(received[0]!.sig, expectedSig);
    assert.match(received[0]!.body, /"event":"file\.created"/);
  } finally {
    server.close();
    hookSrv.close();
  }
});
