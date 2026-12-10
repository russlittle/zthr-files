/**
 * Starts Files from its environment:
 *
 *   PORT                 where to listen (Cloud Run sets it)
 *   FILES_STORE          memory | disk | gcs
 *   FILES_DIR            for disk: where bytes and the state document go
 *   FILES_BUCKET         for gcs: the bucket
 *   FILES_ORIGIN         the address people use, such as https://files.example.org
 *   FILES_ADMIN          the first admin's login name, created on first start
 *   FILES_ADMIN_PASSWORD their password, from Secret Manager; needed only on first start
 *   FILES_QUOTA          a default quota for new people ("50 GB", "none")
 *   FILES_MAX_CHUNK      the largest upload chunk ("30 MB" on Cloud Run, whose HTTP/1 limit is 32 MiB)
 *   FILES_PROXY_HOPS     proxies in front that append to X-Forwarded-For (Cloud Run: 1; default 0, the header is ignored)
 *
 * The state is saved after every change and on shutdown; a sweep of the trash, old versions, idle uploads and
 * expired links runs every six hours.
 */
import { mkdir } from 'node:fs/promises';
import { join } from 'node:path';
import { diskObjects, memoryObjects, type ObjectStore } from '../blocks/objects/index.ts';
import { Files } from './app.ts';
import { gcsObjects, gcsPersist } from './gcs.ts';
import { quotaBytes } from './ocs.ts';
import { serve } from './server.ts';
import { State, diskPersist, memoryPersist, type Persist } from './state.ts';

const env = process.env;
const log = (line: Record<string, unknown>) => process.stdout.write(`${JSON.stringify(line)}\n`);

async function stores(): Promise<{ objects: ObjectStore; persist: Persist }> {
  const kind = env['FILES_STORE'] ?? 'disk';
  if (kind === 'memory') return { objects: memoryObjects(), persist: memoryPersist() };
  if (kind === 'gcs') {
    const bucket = env['FILES_BUCKET'];
    if (!bucket) throw new Error('FILES_BUCKET names the bucket when FILES_STORE is gcs');
    return { objects: gcsObjects({ bucket }), persist: gcsPersist({ bucket }) };
  }
  const dir = env['FILES_DIR'] ?? './data';
  await mkdir(join(dir, 'objects'), { recursive: true });
  return { objects: diskObjects(join(dir, 'objects')), persist: diskPersist(join(dir, 'state'), { report: (message) => log({ severity: 'WARNING', message }) }) };
}

async function main() {
  const { objects, persist } = await stores();
  const state = await State.open(persist);
  const maxChunk = env['FILES_MAX_CHUNK'] ? quotaBytes(env['FILES_MAX_CHUNK']) : null;
  const zipDownloads = env['FILES_DISABLE_ZIP'] ? !['1', 'true', 'yes'].includes(env['FILES_DISABLE_ZIP'].toLowerCase()) : true;
  const enforceLinkPassword = env['FILES_ENFORCE_LINK_PASSWORD'] ? ['1', 'true', 'yes'].includes(env['FILES_ENFORCE_LINK_PASSWORD'].toLowerCase()) : false;
  const maxLinkExpiryDays = env['FILES_MAX_LINK_EXPIRY_DAYS'] ? Math.max(1, Number(env['FILES_MAX_LINK_EXPIRY_DAYS']) || 0) || null : null;
  const webhookUrl = env['FILES_WEBHOOK_URL']?.trim() || undefined;
  const webhookSecret = env['FILES_WEBHOOK_SECRET']?.trim() || undefined;
  const demoOn = env['FILES_DEMO'] ? ['1', 'true', 'yes'].includes(env['FILES_DEMO'].toLowerCase()) : false;
  const demoLogin = demoOn ? { user: env['FILES_DEMO_USER']?.trim() || 'demo', password: env['FILES_DEMO_PASSWORD']?.trim() || 'ZthrDemoPass123!' } : undefined;
  const auditEnabled = env['FILES_AUDIT_LOG'] ? !['0', 'false', 'no'].includes(env['FILES_AUDIT_LOG'].toLowerCase()) : true;
  const agreementRequired = env['FILES_REQUIRE_AGREEMENT'] ? ['1', 'true', 'yes'].includes(env['FILES_REQUIRE_AGREEMENT'].toLowerCase()) : false;
  const agreementText = env['FILES_AGREEMENT_TEXT']?.trim() || undefined;
  const corsOrigins = env['FILES_CORS_ORIGINS'] ? env['FILES_CORS_ORIGINS'].split(',').map((s) => s.trim()).filter(Boolean) : [];
  const files = new Files(state, objects, { defaultQuota: env['FILES_QUOTA'] ? quotaBytes(env['FILES_QUOTA']) : null, zipDownloads, enforceLinkPassword, maxLinkExpiryDays, auditEnabled, agreementRequired, ...(agreementText ? { agreementText } : {}), ...(webhookUrl ? { webhookUrl } : {}), ...(webhookSecret ? { webhookSecret } : {}), ...(demoLogin ? { demoLogin } : {}), ...(maxChunk ? { maxChunk } : {}) });
  if (!files.people().length) {
    const id = env['FILES_ADMIN'];
    const pw = env['FILES_ADMIN_PASSWORD'];
    if (!id || !pw) throw new Error('on first start, FILES_ADMIN and FILES_ADMIN_PASSWORD create the first admin');
    await files.addPerson(id, pw, { admin: true });
    await state.flush();
    log({ severity: 'NOTICE', message: `created the first admin, ${id}` });
  }
  const extraAdmins = (env['FILES_EXTRA_ADMINS'] ?? '').split(',').map((s) => s.trim()).filter(Boolean);
  for (const adminId of extraAdmins) {
    const existing = files.person(adminId);
    if (!existing) {
      const pw = env['FILES_ADMIN_PASSWORD'];
      if (pw) {
        await files.addPerson(adminId, pw, { admin: true });
        await state.flush();
        log({ severity: 'NOTICE', message: `provisioned admin ${adminId}` });
      }
    } else if (!existing.admin) {
      files.updatePerson(adminId, { admin: true });
      await state.flush();
      log({ severity: 'NOTICE', message: `promoted ${adminId} to admin` });
    }
  }
  if (demoLogin && !files.person(demoLogin.user)) {
    await files.addPerson(demoLogin.user, demoLogin.password, { display: 'Demo User', admin: true, quota: 100 * 1024 * 1024 });
    const putTxt = async (path: string, body: string) => {
      const b = await objects.put((async function* () { yield Buffer.from(body, 'utf8'); })());
      return files.commitFile(demoLogin.user, path, b, { mime: 'text/markdown' });
    };
    await putTxt('/Welcome.md', '# Welcome to ZTHR Files\n\nTry searching for **quantum-safe**, starring favorites, tagging files, creating File Drop or View-Only links, or inspecting version diffs!\n');
    await putTxt('/Q4-Launch-Plan.md', '# Q4 Launch Plan\n\n- Milestone 1: Core sync\n- Milestone 2: Delta-sync PATCH\n');
    const { node: plan } = await putTxt('/Q4-Launch-Plan.md', '# Q4 Launch Plan\n\n- Milestone 1: Core sync\n- Milestone 2: Quantum-safe SHA-256 & delta-sync PATCH\n- Milestone 3: Zero-PHP Cloud Run scale-to-zero\n');
    await files.setTags(demoLogin.user, '/Q4-Launch-Plan.md', ['launch', 'demo']);
    files.setFavorite(demoLogin.user, plan, true);
    await files.mkdir(demoLogin.user, '/Client-DropBox');
    await putTxt('/Client-DropBox/README.txt', 'Share this folder with File Drop enabled so clients can upload without signing in.\n');
    await state.flush();
    log({ severity: 'NOTICE', message: `seeded demo account ${demoLogin.user}` });
  } else if (demoLogin && files.person(demoLogin.user) && !files.person(demoLogin.user)!.admin) {
    files.updatePerson(demoLogin.user, { admin: true });
    await state.flush();
    log({ severity: 'NOTICE', message: `enabled compliance/admin access for demo account ${demoLogin.user}` });
  }
  const port = Number(env['PORT'] ?? 8080);
  const server = await serve(files, port, { ...(env['FILES_ORIGIN'] ? { origin: env['FILES_ORIGIN'] } : {}), ...(corsOrigins.length ? { corsOrigins } : {}), proxyHops: Number(env['FILES_PROXY_HOPS'] ?? 0) || 0, log });
  log({ severity: 'NOTICE', message: `Files listening on ${port}`, store: env['FILES_STORE'] ?? 'disk' });
  const sweep = setInterval(async () => {
    try {
      log({ severity: 'INFO', message: 'sweep', ...(await files.sweep()) });
    } catch (e) {
      log({ severity: 'ERROR', message: `sweep failed: ${e instanceof Error ? e.message : String(e)}` });
    }
  }, 6 * 3600_000);
  sweep.unref();
  const stop = async (signal: string) => {
    log({ severity: 'NOTICE', message: `${signal}: saving and stopping` });
    server.close();
    await state.compact();
    process.exit(0);
  };
  process.on('SIGTERM', () => void stop('SIGTERM'));
  process.on('SIGINT', () => void stop('SIGINT'));
}

main().catch((e) => {
  log({ severity: 'CRITICAL', message: e instanceof Error ? e.message : String(e) });
  process.exit(1);
});
