import assert from 'node:assert/strict';
import { test } from 'node:test';
import { PASS, start, type Running } from './helpers.ts';

const form = (o: Record<string, string>) => ({ method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams(o).toString() });

test('in a browser: sign in, make a folder, upload over WebDAV with the request token, share a link, delete', async () => {
  const s = await start();
  try {
    const first = await s.anon('/apps/files');
    assert.equal(first.status, 303);
    assert.match(first.headers.get('location')!, /^\/login\?next=/);
    const bad = await s.anon('/login', form({ user: 'ana', password: 'nope', next: '/apps/files' }));
    assert.equal(bad.status, 401);
    const ok = await s.anon('/login', form({ user: 'ana', password: PASS, next: '/apps/files' }));
    assert.equal(ok.status, 303);
    const cookie = ok.headers.get('set-cookie')!.split(';')[0]!;
    assert.match(ok.headers.get('set-cookie')!, /HttpOnly; Secure; SameSite=Lax/);
    // As a browser does: the cookie, and the page's own origin on every change.
    const as = (path: string, init: RequestInit & { headers?: Record<string, string> } = {}) => s.anon(path, { ...init, headers: { cookie, origin: s.base, ...((init.headers ?? {}) as Record<string, string>) } });
    const list = await (await as('/apps/files')).text();
    const token = /name="requesttoken" value="([^"]+)"/.exec(list)![1]!;
    assert.match(list, /This folder is empty/);

    assert.equal((await as('/apps/files/mkdir', form({ name: 'Trip', dir: '/' }))).status, 403, 'a change without the request token is refused');
    const made = await as('/apps/files/mkdir', form({ name: 'Trip', dir: '/', requesttoken: token }));
    assert.equal(made.status, 303);
    assert.equal((await as('/remote.php/dav/files/ana/Trip/plan.txt', { method: 'PUT', body: 'day one' })).status, 401, 'the cookie alone does not reach WebDAV');
    assert.equal((await as('/remote.php/dav/files/ana/Trip/plan.txt', { method: 'PUT', body: 'day one', headers: { requesttoken: token } })).status, 201);
    const trip = await (await as('/apps/files?dir=/Trip')).text();
    assert.match(trip, /plan\.txt/);
    assert.match(trip, /aria-current="page">Trip</);
    assert.equal(await (await as('/apps/files/download?path=/Trip/plan.txt')).text(), 'day one');
    const shared = await as('/apps/files/share', form({ path: '/Trip/plan.txt', dir: '/Trip', requesttoken: token }));
    const note = decodeURIComponent(/note=([^&]+)/.exec(shared.headers.get('location')!)![1]!);
    assert.match(note, /^link:[A-Za-z0-9]{15}$/);
    assert.equal(await (await s.anon(`/s/${note.slice(5)}/download`)).text(), 'day one', 'the link works for anyone');
    assert.equal((await as('/apps/files/delete', form({ path: '/Trip/plan.txt', dir: '/Trip', requesttoken: token }))).status, 303);
    assert.equal(s.files.trashOf('ana').length, 1, 'deleted to the trash');
    const out = await as('/logout', form({ requesttoken: token }));
    assert.equal(out.status, 303);
    assert.equal((await as('/apps/files')).status, 303, 'signed out');
  } finally {
    await s.close();
  }
});

test('the web interface never redirects off the site after sign-in', async () => {
  const s = await start();
  try {
    const r = await s.anon('/login', form({ user: 'ana', password: PASS, next: 'https://evil.example/' }));
    assert.equal(r.headers.get('location'), '/apps/files');
  } finally {
    await s.close();
  }
});

const signIn = async (s: Running, user = 'ana') => {
  const ok = await s.anon('/login', form({ user, password: PASS, next: '/apps/files' }));
  const cookie = ok.headers.get('set-cookie')!.split(';')[0]!;
  const as = (path: string, init: RequestInit & { headers?: Record<string, string> } = {}) => s.anon(path, { ...init, headers: { cookie, ...((init.headers ?? {}) as Record<string, string>) } });
  const token = /name="requesttoken" value="([^"]+)"/.exec(await (await as('/apps/files')).text())![1]!;
  return { ok, cookie, as, token };
};

test('the session cookie is pinned to this host, kept from scripts, sent only over HTTPS and not on cross-site posts', async () => {
  const s = await start();
  try {
    const { ok, as, cookie } = await signIn(s);
    assert.match(ok.headers.get('set-cookie')!, /^__Host-files_session=[A-Za-z0-9_-]{43}; Path=\/; HttpOnly; Secure; SameSite=Lax; Max-Age=\d+$/);
    const out = await as('/logout', { ...form({ requesttoken: 'x' }), headers: { 'content-type': 'application/x-www-form-urlencoded', cookie, origin: s.base } });
    assert.match(out.headers.get('set-cookie')!, /^__Host-files_session=; Path=\/; HttpOnly; Secure; SameSite=Lax; Max-Age=0$/);
    assert.equal((await as('/apps/files')).status, 200, 'a sign-out without the right token ends nothing');
  } finally {
    await s.close();
  }
});

test('a change from the browser must come from this site’s own pages as well as carry the request token', async () => {
  const s = await start();
  try {
    const { as, token } = await signIn(s);
    const post = (origin: Record<string, string>) => as('/apps/files/mkdir', { ...form({ name: 'Trip', dir: '/', requesttoken: token }), headers: { 'content-type': 'application/x-www-form-urlencoded', ...origin } });
    assert.equal((await post({ origin: 'https://evil.example' })).status, 403, 'another site, with a stolen token');
    assert.equal((await post({})).status, 403, 'no origin and no referer');
    assert.equal((await post({ referer: 'https://evil.example/page' })).status, 403);
    assert.equal((await s.files.resolve('ana', '/Trip')).node, undefined, 'nothing was made');
    assert.equal((await post({ referer: `${s.base}/apps/files` })).status, 303, 'the referer stands in for a missing origin');
    const dav = (h: Record<string, string>) => as('/remote.php/dav/files/ana/x.txt', { method: 'PUT', body: 'x', headers: { requesttoken: token, ...h } });
    assert.equal((await dav({ origin: 'https://evil.example' })).status, 401, 'WebDAV with the cookie from another site');
    assert.equal((await dav({})).status, 401, 'WebDAV with the cookie and no origin');
    assert.equal((await dav({ origin: s.base, requesttoken: `${token}x` })).status, 401, 'a token that is not this session’s');
    assert.equal((await dav({ origin: s.base })).status, 201);
  } finally {
    await s.close();
  }
});

test('a web session ends after half an hour without use, and after twelve hours whatever happens', async () => {
  let now = Date.UTC(2026, 10, 1);
  const s = await start({ now: () => now });
  try {
    const a = await signIn(s);
    now += 29 * 60_000;
    assert.equal((await a.as('/apps/files')).status, 200, 'still signed in after 29 minutes');
    now += 31 * 60_000;
    assert.equal((await a.as('/apps/files')).status, 303, 'signed out after 31 minutes without use');
    const b = await signIn(s);
    let used = 0;
    for (let i = 0; i < 30; i++) {
      now += 29 * 60_000;
      if ((await b.as('/apps/files')).status !== 200) break;
      used++;
    }
    assert.equal(used, 24, 'used every 29 minutes, it lasts 11 h 36 min, and is over by 12 h 5 min');
  } finally {
    await s.close();
  }
});

test('pages carry the security headers block’s policy; API answers carry its policy for answers that are not pages', async () => {
  const s = await start();
  try {
    const { as } = await signIn(s);
    const page = await as('/apps/files');
    const csp = page.headers.get('content-security-policy')!;
    assert.match(csp, /^default-src 'none';/, 'nothing loads that is not named');
    assert.match(csp, /script-src 'self'(;|$)/, 'no inline script');
    assert.match(csp, /style-src 'unsafe-inline'(;|$)/);
    assert.match(csp, /img-src 'self' data:(;|$)/);
    assert.match(csp, /connect-src 'self'(;|$)/);
    for (const d of ['font-src', 'media-src', 'frame-src']) assert.doesNotMatch(csp, new RegExp(d), `${d} is left to default-src 'none'`);
    assert.equal(page.headers.get('referrer-policy'), 'no-referrer');
    assert.match(csp, /frame-ancestors 'none'/);
    assert.match(csp, /object-src 'none'/);
    assert.equal(page.headers.get('x-frame-options'), 'DENY');
    assert.match(page.headers.get('strict-transport-security')!, /^max-age=\d+; includeSubDomains$/);
    assert.match(page.headers.get('permissions-policy')!, /camera=\(\)/);
    for (const p of ['/login', '/s/abcdefghijkmnpq', '/index.php/login/v2/flow/nope']) {
      const r = await s.anon(p);
      const c = r.headers.get('content-security-policy') ?? '';
      assert.match(c, /^default-src 'none';/, p);
      assert.equal(r.headers.get('x-frame-options'), 'DENY', p);
      assert.equal(r.headers.get('referrer-policy'), 'no-referrer', p);
      if (p !== '/login') assert.doesNotMatch(c, /script-src|img-src|connect-src/, `${p}: a page without script loads none`);
    }
    for (const r of [await s.as('ana', PASS)('/remote.php/dav/files/ana/', { method: 'PROPFIND', headers: { depth: '0' } }), await s.as('ana', PASS)('/ocs/v2.php/cloud/user?format=json', { headers: { 'ocs-apirequest': 'true' } }), await s.anon('/status.php')]) {
      assert.equal(r.headers.get('content-security-policy'), "default-src 'none'; frame-ancestors 'none'");
      assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
      assert.equal(r.headers.get('x-frame-options'), 'DENY');
      assert.equal(r.headers.get('referrer-policy'), 'no-referrer');
    }
  } finally {
    await s.close();
  }
});

test('WebDAV reads with the browser cookie are held to the same origin check as changes', async () => {
  const s = await start();
  try {
    const { as, token } = await signIn(s);
    await s.as('ana', PASS)('/remote.php/dav/files/ana/r.txt', { method: 'PUT', body: 'read me' });
    const get = (h: Record<string, string>) => as('/remote.php/dav/files/ana/r.txt', { headers: { requesttoken: token, ...h } });
    assert.equal((await get({ origin: 'https://evil.example' })).status, 401, 'a read from another site');
    assert.equal((await get({})).status, 401, 'a read with no origin');
    assert.equal((await as('/remote.php/dav/files/ana/', { method: 'PROPFIND', headers: { depth: '0', requesttoken: token, origin: 'https://evil.example' } })).status, 401);
    const ok = await get({ origin: s.base });
    assert.equal(ok.status, 200);
    assert.equal(await ok.text(), 'read me');
  } finally {
    await s.close();
  }
});

test('a public link opened with its password stays open in that browser for 12 hours, on that link’s path only', async () => {
  let now = Date.UTC(2026, 10, 1);
  const s = await start({ now: () => now });
  const ana = s.as('ana', PASS);
  try {
    await ana('/remote.php/dav/files/ana/p.txt', { method: 'PUT', body: 'secret' });
    const sh = await (await ana('/ocs/v2.php/apps/files_sharing/api/v1/shares?format=json', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded', 'ocs-apirequest': 'true' }, body: 'path=/p.txt&shareType=3&password=long%20enough%20pw' })).json();
    const t = sh.ocs.data.token as string;
    const right = await s.anon(`/s/${t}`, form({ password: 'long enough pw' }));
    const set = right.headers.get('set-cookie')!;
    assert.match(set, new RegExp(`^__Secure-link_${t}=[^;]+; Expires=[^;]+; Max-Age=43200; Path=/s/${t}; Secure; HttpOnly; SameSite=Lax$`), 'scoped to the link, not sent to the rest of the site');
    const cookie = set.split(';')[0]!;
    const value = cookie.slice(cookie.indexOf('=') + 1);
    // While the cookie is still good: its value opens its own link and nothing else.
    const other = await (await ana('/ocs/v2.php/apps/files_sharing/api/v1/shares?format=json', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded', 'ocs-apirequest': 'true' }, body: 'path=/p.txt&shareType=3&password=long%20enough%20pw' })).json();
    const t2 = other.ocs.data.token as string;
    const reused = await s.anon(`/s/${t2}/download`, { headers: { cookie: `__Secure-link_${t2}=${value}` } });
    assert.doesNotMatch(await reused.text(), /secret/, 'one link’s cookie does not open another with the same password');
    for (const name of [`__Host-link_${t}`, `link_${t}`, `__secure-link_${t}`, `x__Secure-link_${t}`, `__Secure-link_${t}x`]) {
      const forged = await s.anon(`/s/${t}/download`, { headers: { cookie: `${name}=${value}` } });
      assert.doesNotMatch(await forged.text(), /secret/, `only the exact name __Secure-link_<token> counts, not ${name}`);
    }
    assert.equal(await (await s.anon(`/s/${t}/download`, { headers: { cookie } })).text(), 'secret', 'the cookie itself works');
    now += 11 * 3600_000;
    assert.equal(await (await s.anon(`/s/${t}/download`, { headers: { cookie } })).text(), 'secret', 'still open after 11 hours');
    now += 2 * 3600_000;
    const late = await s.anon(`/s/${t}/download`, { headers: { cookie } });
    assert.doesNotMatch(await late.text(), /secret/, 'after 12 hours the server no longer honours it, whatever the browser keeps');
  } finally {
    await s.close();
  }
});

test('a new password on a public link closes it in every browser that had opened it', async () => {
  const s = await start();
  const ana = s.as('ana', PASS);
  const ocs = { 'content-type': 'application/x-www-form-urlencoded', 'ocs-apirequest': 'true' };
  try {
    await ana('/remote.php/dav/files/ana/p.txt', { method: 'PUT', body: 'secret' });
    const sh = (await (await ana('/ocs/v2.php/apps/files_sharing/api/v1/shares?format=json', { method: 'POST', headers: ocs, body: 'path=/p.txt&shareType=3&password=long%20enough%20pw' })).json()).ocs.data;
    const cookie = (await s.anon(`/s/${sh.token}`, form({ password: 'long enough pw' }))).headers.get('set-cookie')!.split(';')[0]!;
    assert.equal(await (await s.anon(`/s/${sh.token}/download`, { headers: { cookie } })).text(), 'secret');
    await ana(`/ocs/v2.php/apps/files_sharing/api/v1/shares/${sh.id}?format=json`, { method: 'PUT', headers: ocs, body: 'password=another%20long%20pw' });
    const after = await s.anon(`/s/${sh.token}/download`, { headers: { cookie } });
    assert.doesNotMatch(await after.text(), /secret/, 'the old cookie no longer opens it');
    assert.match(await (await s.anon(`/s/${sh.token}`, { headers: { cookie } })).text(), /This link has a password/);
  } finally {
    await s.close();
  }
});

test('web /apps/files/shares lists, updates password/expiry, and revokes share links', async () => {
  const s = await start();
  try {
    const { as, token } = await signIn(s);
    await s.as('ana', PASS)('/remote.php/dav/files/ana/share-doc.txt', { method: 'PUT', body: 'hello share' });
    const sh = (await (await s.as('ana', PASS)('/ocs/v2.php/apps/files_sharing/api/v1/shares?format=json', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', 'ocs-apirequest': 'true' },
      body: 'path=/share-doc.txt&shareType=3',
    })).json()).ocs.data;

    const listRes = await as('/apps/files/shares');
    assert.equal(listRes.status, 200);
    const listHtml = await listRes.text();
    assert.match(listHtml, /share-doc\.txt/);
    assert.match(listHtml, /\/apps\/files\/share\/update/);

    const badExp = await as('/apps/files/share/update', {
      ...form({ requesttoken: token, grant: String(sh.id), redirect: 'shares', expires: 'not-a-date' }),
      headers: { 'content-type': 'application/x-www-form-urlencoded', origin: s.base },
    });
    assert.equal(badExp.status, 303);
    assert.match(badExp.headers.get('location') ?? '', /Invalid%20expiry%20date/);

    const fUpd = form({
      requesttoken: token,
      grant: String(sh.id),
      redirect: 'shares',
      password: 'updated-pw-123',
      expires: '2027-12-31',
      hide_download: '1',
    });
    const upd = await as('/apps/files/share/update', { ...fUpd, headers: { ...fUpd.headers, origin: s.base } });
    assert.equal(upd.status, 303);
    assert.match(upd.headers.get('location') ?? '', /\/apps\/files\/shares\?note=/);

    const fDel = form({ requesttoken: token, grant: String(sh.id) });
    const del = await as('/apps/files/share/delete', { ...fDel, headers: { ...fDel.headers, origin: s.base } });
    assert.equal(del.status, 303);
    const afterDelHtml = await (await as('/apps/files/shares')).text();
    assert.doesNotMatch(afterDelHtml, /share-doc\.txt/);
    assert.match(afterDelHtml, /class="empty-state"/);
    assert.match(afterDelHtml, /<svg viewBox=/);

    const aboutHtml = await (await as('/apps/files/about')).text();
    assert.match(aboutHtml, /id="about-q"/);
    assert.match(aboutHtml, /class="pill cat-pill/);
  } finally {
    await s.close();
  }
});

test('browser: role-based Groups nav and interactive member management', async () => {
  const s = await start();
  try {
    const { as: benAs } = await signIn(s, 'ben');
    const benFiles = await (await benAs('/apps/files')).text();
    assert.doesNotMatch(benFiles, /href="\/apps\/files\/groups"/);
    const benGroups = await benAs('/apps/files/groups');
    assert.equal(benGroups.status, 403);

    const { as: anaAs, token: anaToken } = await signIn(s, 'ana');
    const anaFiles = await (await anaAs('/apps/files')).text();
    assert.match(anaFiles, /href="\/apps\/files\/groups"/);

    const fAdd = form({ requesttoken: anaToken, op: 'add', group: 'engineering', member: 'ben' });
    const addRes = await anaAs('/apps/files/groups/member', { ...fAdd, headers: { ...fAdd.headers, origin: s.base } });
    assert.equal(addRes.status, 303);
    assert.match(addRes.headers.get('location') ?? '', /\/apps\/files\/groups\?note=/);

    const groupsAfterAdd = await (await anaAs('/apps/files/groups')).text();
    assert.match(groupsAfterAdd, /engineering/);
    assert.match(groupsAfterAdd, /value="ben"/);

    const fRem = form({ requesttoken: anaToken, op: 'remove', group: 'engineering', member: 'ben' });
    const remRes = await anaAs('/apps/files/groups/member', { ...fRem, headers: { ...fRem.headers, origin: s.base } });
    assert.equal(remRes.status, 303);
    assert.equal(s.files.person('ben')?.groups.includes('engineering'), false);
  } finally {
    await s.close();
  }
});
