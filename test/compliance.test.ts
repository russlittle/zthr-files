import assert from 'node:assert/strict';
import { test } from 'node:test';
import { verifyAuditChain } from '../blocks/audit/index.ts';
import { PASS, start } from './helpers.ts';

const form = (o: Record<string, string>) => ({
  method: 'POST',
  headers: { 'content-type': 'application/x-www-form-urlencoded' },
  body: new URLSearchParams(o).toString(),
});

async function signIn(s: Awaited<ReturnType<typeof start>>, user: string) {
  const ok = await s.anon('/login', form({ user, password: PASS, next: '/apps/files' }));
  assert.equal(ok.status, 303);
  const cookie = ok.headers.get('set-cookie')!.split(';')[0]!;
  const as = (path: string, init: RequestInit & { headers?: Record<string, string> } = {}) =>
    s.anon(path, { ...init, headers: { cookie, origin: s.base, ...((init.headers ?? {}) as Record<string, string>) } });
  // Fetch CSRF token from /apps/files or /apps/files/agreement
  let pageRes = await as('/apps/files');
  if (pageRes.status === 303 && pageRes.headers.get('location')?.startsWith('/apps/files/agreement')) {
    pageRes = await as('/apps/files/agreement');
  }
  const html = await pageRes.text();
  const token = /name="requesttoken" value="([^"]+)"/.exec(html)![1]!;
  return { as, token };
}

test('compliance: hash-chained audit ledger detects tampering and supports on/off toggle', async () => {
  const s = await start();
  try {
    await s.as('ana', PASS)('/remote.php/dav/files/ana/audit-test.txt', { method: 'PUT', body: 'hello audit' });
    await s.as('ana', PASS)('/remote.php/dav/files/ana/audit-test.txt', { method: 'GET' });

    const verify = s.files.verifyAudit();
    assert.equal(verify.ok, true);
    assert.ok(verify.count >= 2);
    const entries = s.files.auditEntries(50);
    assert.ok(entries.some((e) => e.action === 'file.download' && e.target === '/audit-test.txt'));

    // Tamper detection on a cloned map
    const tampered = structuredClone(s.files.state.doc.auditEntries!);
    const firstKey = Object.keys(tampered)[0]!;
    tampered[firstKey] = { ...tampered[firstKey]!, target: '/tampered.txt' };
    const bad = verifyAuditChain(tampered);
    assert.equal(bad.ok, false);
    assert.equal(bad.brokenAt, 1);

    // Toggle audit logging OFF and verify subsequent file writes are not appended
    const beforeOff = s.files.verifyAudit().count;
    s.files.setCompliancePolicy('ana', { auditEnabled: false });
    const afterToggle = s.files.verifyAudit().count;
    assert.equal(afterToggle, beforeOff + 1); // policy.update was recorded
    await s.as('ana', PASS)('/remote.php/dav/files/ana/quiet.txt', { method: 'PUT', body: 'no audit' });
    assert.equal(s.files.verifyAudit().count, afterToggle);
  } finally {
    await s.close();
  }
});

test('compliance: toggleable User Agreement gate, compartments, No-Access locks, and SOC 2 export', async () => {
  const s = await start();
  try {
    const { as: anaAs, token: anaToken } = await signIn(s, 'ana');
    const { as: benAs } = await signIn(s, 'ben');

    // Non-admin cannot access /apps/files/compliance
    assert.equal((await benAs('/apps/files/compliance')).status, 403);
    assert.equal((await benAs('/apps/files/compliance/export')).status, 403);

    // Admin enables User Agreement gate + Audit ledger
    const fPol = form({
      requesttoken: anaToken,
      audit_enabled: '1',
      agreement_required: '1',
      agreement_version: '2.0',
      agreement_title: 'Program Security Agreement',
      agreement_text: 'You must protect all restricted files.',
    });
    const polRes = await anaAs('/apps/files/compliance/policy', { ...fPol, headers: { ...fPol.headers, origin: s.base } });
    assert.equal(polRes.status, 303);

    // Ana also accepts the new 2.0 agreement before viewing compliance console
    const fAnaAcc = form({ requesttoken: anaToken, next: '/apps/files/compliance', accept: '1' });
    assert.equal((await anaAs('/apps/files/agreement', { ...fAnaAcc, headers: { ...fAnaAcc.headers, origin: s.base } })).status, 303);

    // Ben is redirected to /apps/files/agreement until accepted
    const gate = await benAs('/apps/files');
    assert.equal(gate.status, 303);
    assert.match(gate.headers.get('location') ?? '', /^\/apps\/files\/agreement/);

    const agrHtml = await (await benAs('/apps/files/agreement')).text();
    const benToken = /name="requesttoken" value="([^"]+)"/.exec(agrHtml)![1]!;
    const fAcc = form({ requesttoken: benToken, next: '/apps/files', accept: '1' });
    const accRes = await benAs('/apps/files/agreement', { ...fAcc, headers: { ...fAcc.headers, origin: s.base } });
    assert.equal(accRes.status, 303);
    assert.equal((await benAs('/apps/files')).status, 200);
    assert.equal(s.files.hasAcceptedAgreement('ben'), true);

    // Compartments & No-Access lock
    await s.as('ben', PASS)('/remote.php/dav/files/ben/Program-Alpha', { method: 'MKCOL' });
    await s.as('ben', PASS)('/remote.php/dav/files/ben/Program-Alpha/secret.txt', { method: 'PUT', body: 'classified' });
    const fCmp = form({
      requesttoken: anaToken,
      op: 'set',
      path: '/Program-Alpha',
      compartment: 'Program-Alpha',
      no_access: '1',
      notify_on_access: '1',
    });
    const cmpRes = await anaAs('/apps/files/compliance/compartment', { ...fCmp, headers: { ...fCmp.headers, origin: s.base } });
    assert.equal(cmpRes.status, 303);

    // Ben's download is blocked with 403 and logged as access.denied + compartment.access
    const dlBlocked = await benAs('/apps/files/download?path=%2FProgram-Alpha%2Fsecret.txt');
    assert.equal(dlBlocked.status, 403);
    const recent = s.files.auditEntries(20);
    assert.ok(recent.some((e) => e.action === 'access.denied' && e.actor === 'ben' && e.target === '/Program-Alpha/secret.txt'));
    assert.ok(recent.some((e) => e.action === 'compartment.access' && e.actor === 'ben'));

    // Admin views /apps/files/compliance and exports JSON & CSV
    const compPage = await (await anaAs('/apps/files/compliance')).text();
    assert.match(compPage, /Admin Glass Panel of Trust/);
    assert.match(compPage, /SOC 2 Trust Services Posture/);
    assert.match(compPage, /Program-Alpha/);
    assert.match(compPage, /NO ACCESS/);

    const jsonRes = await anaAs('/apps/files/compliance/export?format=json');
    assert.equal(jsonRes.status, 200);
    const json = await jsonRes.json();
    assert.equal(json.verify.ok, true);
    assert.ok(json.controls.length >= 6);
    assert.equal(typeof json.gcpCost.totalMonthlyUsd, 'number');

    const csvRes = await anaAs('/apps/files/compliance/export?format=csv');
    assert.equal(csvRes.status, 200);
    assert.match(await csvRes.text(), /^seq,timestamp_utc,actor,owner,action,target,detail,hash,prev_hash/m);

    // Adversarial bypass checks on No-Access compartment (/Program-Alpha)
    assert.equal((await benAs('/apps/files/zip?dir=%2FProgram-Alpha')).status, 403);
    assert.equal((await benAs('/apps/files/diff?path=%2FProgram-Alpha%2Fsecret.txt')).status, 403);
    const { node: secNode } = await s.files.resolve('ben', '/Program-Alpha/secret.txt');
    assert.ok(secNode);
    assert.equal((await benAs(`/apps/files/preview?fileId=${secNode.id}`)).status, 403);
    assert.equal((await s.as('ben', PASS)('/remote.php/dav/files/ben/Program-Alpha/secret.txt', {
      method: 'MOVE',
      headers: { destination: `${s.base}/remote.php/dav/files/ben/escaped.txt` },
    })).status, 403);

    // Public share link created on /Program-Alpha/secret.txt is also blocked by compartment No-Access lock
    const sh = await s.files.share('ben', '/Program-Alpha/secret.txt', { kind: 'link' });
    assert.equal((await s.anon(`/s/${sh.token}/download`)).status, 403);

    // Search content snippets do not leak contents of No-Access files
    const hits = await s.files.search('ben', 'classified');
    assert.equal(hits.some((h) => h.snippet !== undefined), false);

    // CSV formula injection neutralization
    s.files.recordAudit('ben', 'ben', 'file.created', "=CMD|'/C calc'!A0");
    const csvSafe = await (await anaAs('/apps/files/compliance/export?format=csv')).text();
    assert.match(csvSafe, /"'=CMD\|'\/C calc'!A0"/);

    // Agreement POST bypass check: bump agreement version to 3.0 and verify ben cannot POST /apps/files/mkdir
    const fPol3 = form({
      requesttoken: anaToken,
      audit_enabled: '1',
      agreement_required: '1',
      agreement_version: '3.0',
      agreement_title: 'Program Security Agreement',
      agreement_text: 'Updated terms v3.',
    });
    await anaAs('/apps/files/compliance/policy', { ...fPol3, headers: { ...fPol3.headers, origin: s.base } });
    const postBypass = await benAs('/apps/files/mkdir', { ...form({ requesttoken: benToken, dir: '/', name: 'BypassDir' }), headers: { 'content-type': 'application/x-www-form-urlencoded', origin: s.base } });
    assert.equal(postBypass.status, 403);
  } finally {
    await s.close();
  }
});

test('admin: ⚙ Admin provisioning UI adds users, toggles roles, and disables accounts', async () => {
  const s = await start();
  try {
    const { as: anaAs, token: anaToken } = await signIn(s, 'ana');
    const { as: benAs } = await signIn(s, 'ben');

    // Non-admin does not see ⚙ Admin link and cannot access /apps/files/admin
    const benHome = await (await benAs('/apps/files')).text();
    assert.equal(benHome.includes('/apps/files/admin'), false);
    assert.equal((await benAs('/apps/files/admin')).status, 403);

    // Admin sees ⚙ Admin link and can load /apps/files/admin
    const anaHome = await (await anaAs('/apps/files')).text();
    assert.match(anaHome, /href="\/apps\/files\/admin"[^>]*>⚙ Admin<\/a>/);
    const adminRes = await anaAs('/apps/files/admin');
    assert.equal(adminRes.status, 200);
    const adminHtml = await adminRes.text();
    assert.match(adminHtml, /Admin &amp; User Provisioning/);

    // Provision a new admin user carol@zthr.ai
    const addRes = await anaAs('/apps/files/admin/user/add', form({
      requesttoken: anaToken,
      userid: 'carol@zthr.ai',
      display: 'Carol ZTHR',
      password: 'carol-strong-pass-123',
      quota: '10 GB',
      admin: '1',
    }));
    assert.equal(addRes.status, 303);
    assert.match(addRes.headers.get('location') ?? '', /note=/);

    const afterAddHtml = await (await anaAs('/apps/files/admin')).text();
    assert.match(afterAddHtml, /carol@zthr\.ai/);
    assert.match(afterAddHtml, /Carol ZTHR/);

    // New user can sign in
    const carolLogin = await s.anon('/login', form({ user: 'carol@zthr.ai', password: 'carol-strong-pass-123', next: '/apps/files' }));
    assert.equal(carolLogin.status, 303);

    // Toggle role and disable carol@zthr.ai
    const demoteRes = await anaAs('/apps/files/admin/user/update', form({
      requesttoken: anaToken,
      userid: 'carol@zthr.ai',
      op: 'toggle_admin',
    }));
    assert.equal(demoteRes.status, 303);

    const disableRes = await anaAs('/apps/files/admin/user/update', form({
      requesttoken: anaToken,
      userid: 'carol@zthr.ai',
      op: 'toggle_enabled',
    }));
    assert.equal(disableRes.status, 303);

    // Disabled user cannot log in
    const carolDisabledLogin = await s.anon('/login', form({ user: 'carol@zthr.ai', password: 'carol-strong-pass-123', next: '/apps/files' }));
    assert.equal(carolDisabledLogin.status, 401);

    // Self-demote is blocked
    const selfRes = await anaAs('/apps/files/admin/user/update', form({
      requesttoken: anaToken,
      userid: 'ana',
      op: 'toggle_admin',
    }));
    assert.equal(selfRes.status, 303);
    assert.equal((await anaAs('/apps/files/admin')).status, 200);

    const actions = s.files.auditEntries().map((e) => e.action);
    assert.ok(actions.includes('user.provisioned'));
    assert.ok(actions.includes('user.role'));
    assert.ok(actions.includes('user.status'));
  } finally {
    await s.close();
  }
});
