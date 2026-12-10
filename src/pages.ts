/**
 * The pages and small endpoints around the protocols: the status a client checks first, the browser sign-in a
 * new app opens (login flow v2), remote wipe, and public links. Every page is plain HTML with no script, so it
 * works in any browser and in the apps' embedded views.
 */
import { BadToken, sign, verify } from '../blocks/crypto/index.ts';
import { parseCookieHeader, serializeSetCookie } from '../blocks/cors-cookies/index.ts';
import { NotSignedIn } from '../blocks/devices/index.ts';
import { encodePath, httpDate } from '../blocks/dav/index.ts';
import { CREATE, READ, Refused, Throttled, type Grant } from '../blocks/grants/index.ts';
import { parseRange } from '../blocks/objects/index.ts';
import type { Node } from '../blocks/tree/index.ts';
import { checkName as safeName } from '../blocks/uploadsafe/index.ts';
import type { Files } from './app.ts';
import { basicCredentials, esc, fields, header, html, json, signInAs, statusOf, stream, type Reply, type Req } from './http.ts';
import { mimeOf } from './mime.ts';
import { VERSION } from './ocs.ts';

export const status = (): Reply => json(200, { installed: true, maintenance: false, needsDbUpgrade: false, version: `${VERSION.major}.${VERSION.minor}.${VERSION.micro}.0`, versionstring: VERSION.string, edition: '', productname: 'ZTHR Files', extendedSupport: false });

const page = (title: string, body: string) => `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(title)}</title>
<style>
:root{color-scheme:light dark;--fg:#1b2430;--bg:#f6f8fa;--card:#fff;--line:#c9d3dd;--accent:#1f5f8b;--muted:#4a5866}
@media (prefers-color-scheme:dark){:root{--fg:#e6edf3;--bg:#0f1720;--card:#16212d;--line:#2d3b49;--accent:#7ab8e6;--muted:#a7b4c2}}
*{box-sizing:border-box}body{margin:0;font:16px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;background:var(--bg);color:var(--fg);display:grid;min-height:100vh;place-items:center;padding:1rem}
main{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:1.75rem;max-width:26rem;width:100%}
h1{font-size:1.35rem;margin:0 0 .75rem}p{margin:.5rem 0}.muted{color:var(--muted);font-size:.9rem}
label{display:block;font-weight:600;margin:.9rem 0 .25rem}input{width:100%;font:inherit;padding:.6rem .7rem;border:1px solid var(--line);border-radius:6px;background:transparent;color:inherit}
button,.btn{display:inline-block;margin-top:1.1rem;font:inherit;font-weight:600;padding:.65rem 1rem;border-radius:6px;border:0;background:var(--accent);color:#fff;text-decoration:none;cursor:pointer}
@media (prefers-color-scheme:dark){button,.btn{color:#0f1720}}
:focus-visible{outline:3px solid var(--accent);outline-offset:2px}.err{color:#b42318;font-weight:600}@media (prefers-color-scheme:dark){.err{color:#ff9b8f}}
</style></head><body><main>${body}</main></body></html>`;

// ---------------------------------------------------------------- login flow v2

/** How long a sign-in flow lives: the devices block's default, which Files uses. */
const FLOW_MS = 20 * 60_000;

export async function loginFlow(files: Files, r: Req, rest: string, origin: string): Promise<Reply> {
  try {
    if (rest === '' && r.method === 'POST') {
      const f = await files.devices.startFlow(header(r, 'user-agent') ?? 'app');
      return json(200, { poll: { token: f.poll, endpoint: `${origin}/index.php/login/v2/poll` }, login: `${origin}/index.php/login/v2/flow/${f.login}` });
    }
    if (rest === '/poll' && r.method === 'POST') {
      const token = (await fields(r))['token'] ?? '';
      const got = await files.devices.poll(token).catch(() => null);
      if (!got) return json(404, []);
      return json(200, { server: origin, loginName: got.user, appPassword: got.password });
    }
    const m = /^\/flow\/([A-Za-z0-9_-]+)$/.exec(rest);
    if (m) {
      const token = m[1]!;
      // As Nextcloud does, the page names the app that is asking: the client name it sent when it started.
      const flow = await files.state.devices.flows.get(token);
      if (!flow || flow.login !== token || flow.result || files.now() - flow.started > FLOW_MS) return html(410, page('Sign-in expired', '<h1>This sign-in has expired</h1><p>Start again from the app.</p>'));
      const asking = (err: string, user: string) => `<h1>Connect an app to your files</h1><p><strong>${esc(flow.client)}</strong> is asking to sign in to your account. Sign in to allow it. It will get its own password, which you can revoke at any time.</p>${err}${signInForm(token, user)}`;
      if (r.method === 'GET') return html(200, page('Connect an app', asking('', '')));
      if (r.method === 'POST') {
        const f = await fields(r);
        try {
          const s = await signInAs(files, r, f['user'] ?? '', f['password'] ?? '');
          if (s.device !== undefined) throw new NotSignedIn();
          await files.devices.approve(token, s.person.id);
          return html(200, page('App connected', `<h1>App connected</h1><p>The app is now signed in to your files as <strong>${esc(s.person.display)}</strong>. You can close this window.</p>`));
        } catch (e) {
          const s = statusOf(e);
          if (s.status === 404) return html(410, page('Sign-in expired', '<h1>This sign-in has expired</h1><p>Start again from the app.</p>'));
          return html(s.status === 429 ? 429 : 401, page('Connect an app', asking('<p class="err" role="alert">That name and password did not sign in.</p>', f['user'] ?? '')));
        }
      }
    }
    return json(404, { message: 'no such sign-in' });
  } catch (e) {
    const s = statusOf(e);
    if (s.status === 404 || e instanceof Error) return html(410, page('Sign-in expired', '<h1>This sign-in has expired</h1><p>Start again from the app.</p>'));
    return json(s.status, { message: s.message });
  }
}

const signInForm = (token: string, user: string) => `<form method="post" action="/index.php/login/v2/flow/${esc(token)}">
<label for="user">Login name</label><input id="user" name="user" autocomplete="username" required value="${esc(user)}">
<label for="password">Password</label><input id="password" name="password" type="password" autocomplete="current-password" required>
<button type="submit">Sign in and allow</button></form>`;

// ---------------------------------------------------------------- remote wipe

export async function wipe(files: Files, r: Req, rest: string): Promise<Reply> {
  const token = (await fields(r))['token'] ?? '';
  if (rest === '/check' && r.method === 'POST') return (await files.devices.mustWipe(token)) ? json(200, { wipe: true }) : json(404, []);
  if (rest === '/success' && r.method === 'POST') return (await files.devices.wiped(token)) ? json(200, []) : json(404, []);
  return json(404, []);
}

// ---------------------------------------------------------------- public links

/** Secure only, and sent back only under the link's own path. */
const cookieName = (token: string) => `__Secure-link_${token}`;
/** How long a link opened with its password stays open in that browser. */
const LINK_HOURS = 12;

/**
 * A link opened with its password once is remembered in that browser for a while, by a token signed with the crypto
 * block: for this link only, expiring, and keyed by the link's password hash, so a new password closes it everywhere.
 */
const linkSecret = (files: Files, g: Grant) => `${files.instance}:${g.passwordHash ?? ''}`;
const linkCookie = (files: Files, g: Grant) => sign(linkSecret(files, g), 'link', { t: g.token }, LINK_HOURS * 3600_000, files.now());
function linkOpen(files: Files, g: Grant, cookie: string | undefined): boolean {
  if (!cookie) return false;
  try {
    return verify(linkSecret(files, g), 'link', cookie, files.now())['t'] === g.token;
  } catch (e) {
    if (e instanceof BadToken || e instanceof SyntaxError) return false;
    throw e;
  }
}

async function openLink(files: Files, r: Req, token: string): Promise<{ g: Grant; node: Node } | Reply> {
  const g = await files.grants.byToken(token);
  if (!g) return html(404, page('Link not found', '<h1>This link does not work</h1><p>It may have expired, or the person who shared it may have taken it back.</p>'));
  const node = await files.tree.get(g.resource);
  // A link stops working when what it points to is gone, its owner is removed or disabled, or whoever made it may no
  // longer read it (a share they reshared was taken back or left).
  if (!node || !(await files.linkLive(g, node))) return html(404, page('Link not found', '<h1>This link does not work</h1><p>What it pointed to is gone.</p>'));
  if (g.passwordHash) {
    const cookie = parseCookieHeader(header(r, 'cookie') ?? '').find((c) => c.name === cookieName(token))?.value;
    const basic = basicCredentials(r)?.password;
    if (!linkOpen(files, g, cookie)) {
      // Opening the page without a password is not a wrong password: it shows the form and counts nothing.
      if (basic === undefined) return passwordPage(token, '');
      try {
        await files.grants.open(token, basic);
      } catch (e) {
        return passwordPage(token, e instanceof Throttled ? 'Too many wrong passwords. Wait a minute and try again.' : basic !== undefined ? 'That password is wrong.' : '');
      }
    }
  }
  return { g, node };
}

const passwordPage = (token: string, err: string) =>
  html(err ? 401 : 200, page('This link has a password', `<h1>This link has a password</h1><p>Ask the person who shared it if you do not have it.</p>${err ? `<p class="err" role="alert">${esc(err)}</p>` : ''}<form method="post" action="/s/${esc(token)}"><label for="password">Password</label><input id="password" name="password" type="password" required autocomplete="off"><button type="submit">Open</button></form>`));

export async function link(files: Files, r: Req, token: string, rest: string): Promise<Reply> {
  if (r.method === 'POST' && rest === '') {
    const pw = (await fields(r))['password'] ?? '';
    try {
      const g = await files.grants.open(token, pw);
      const n = await files.tree.get(g.resource);
      if (!n || !(await files.linkLive(g, n))) return html(404, page('Link not found', '<h1>This link does not work</h1><p>What it pointed to is gone.</p>'));
      return { status: 303, headers: { location: `/s/${token}`, 'set-cookie': serializeSetCookie({ name: cookieName(token), value: linkCookie(files, g), path: `/s/${token}`, expires: files.now() + LINK_HOURS * 3600_000, secure: true, httpOnly: true, sameSite: 'Lax', partitioned: false }, files.now()) } };
    } catch (e) {
      if (e instanceof Throttled) return passwordPage(token, 'Too many wrong passwords. Wait a minute and try again.');
      if (e instanceof Refused) return passwordPage(token, 'That password is wrong.');
      throw e;
    }
  }
  const got = await openLink(files, r, token);
  if (!('g' in got)) return got;
  const { g, node } = got;
  const hideDownload = files.isHideDownload(g.id);
  const canUpload = node.kind === 'folder' && (g.permissions & CREATE) !== 0;
  const canRead = (g.permissions & READ) !== 0 && !files.isFileDrop(g.id);

  // File Drop / public upload into shared folder
  if (canUpload && (r.method === 'POST' || r.method === 'PUT') && (rest === '/upload' || rest.startsWith('/upload/'))) {
    const ct = header(r, 'content-type') ?? '';
    let rawName = (rest.startsWith('/upload/') ? decodeURIComponent(rest.slice('/upload/'.length)) : '') || r.url.searchParams.get('name') || header(r, 'x-filename') || '';
    let streamOrBody: AsyncIterable<Uint8Array>;
    if (r.method === 'POST' && ct.includes('application/x-www-form-urlencoded')) {
      const f = await fields(r);
      rawName = (f['name'] ?? rawName).trim();
      const buf = Buffer.from(f['content'] ?? '', 'utf8');
      streamOrBody = (async function* () { yield buf; })();
    } else {
      streamOrBody = stream(r);
    }
    rawName = rawName.trim().normalize('NFC');
    if (!rawName || rawName.includes('/')) return html(400, page('Bad filename', '<h1>Specify a valid filename</h1>'));
    safeName(rawName);
    const baseDir = await files.tree.pathOf(node);
    const targetPath = baseDir === '/' ? `/${rawName}` : `${baseDir}/${rawName}`;
    const blob = await files.objects.put(streamOrBody);
    try {
      const free = await files.free(node.owner);
      if (free !== undefined && blob.size > free) {
        await files.objects.delete(blob.key);
        return html(507, page('Insufficient storage', '<h1>Owner storage quota exceeded</h1>'));
      }
      const sums = blob.checksums.filter((c) => c.startsWith('SHA256:') || c.startsWith('SHA1:') || c.startsWith('MD5:') || c.startsWith('ADLER32:'));
      const put = await files.tree.put(node.owner, targetPath, { size: blob.size, blob: blob.key, mime: mimeOf(rawName), checksums: sums });
      files.recordUploaded(put.node.id, Math.floor(files.now() / 1000));
      files.recordChange(node.owner, put.node.id, targetPath, 'create', put.node.etag);
      files.recordActivity(node.owner, 'public-link', 'file.dropped', targetPath, `token=${token}`);
      if (r.method === 'PUT') return { status: 201, headers: { 'content-type': 'application/json; charset=utf-8' }, body: JSON.stringify({ ok: true, name: rawName, size: blob.size }) };
      return html(201, page('Uploaded', `<h1>Uploaded ${esc(rawName)}</h1><p class="muted">${size(blob.size)} received.</p><a class="btn" href="/s/${esc(token)}">Back</a>`));
    } catch (e) {
      await files.objects.delete(blob.key);
      throw e;
    }
  }

  if (rest === '/preview' || rest.startsWith('/preview/')) {
    const target = rest === '/preview' ? node : await files.tree.resolve(node.owner, `${await files.tree.pathOf(node)}/${decodeURIComponent(rest.slice('/preview/'.length))}`);
    if (!target || target.kind !== 'file' || !target.blob) return html(404, page('Not found', '<h1>No preview available</h1>'));
    const mime = target.mime ?? mimeOf(target.name);
    const raw = target.size ? await files.objects.get(target.blob) : new Uint8Array();
    let bytes: Uint8Array;
    if (raw instanceof Uint8Array) bytes = raw;
    else {
      const chunks: Uint8Array[] = [];
      for await (const c of raw) chunks.push(c);
      bytes = Buffer.concat(chunks);
    }
    if (mime.startsWith('image/') && mime !== 'image/svg+xml') {
      return { status: 200, headers: { 'content-type': mime, 'content-disposition': 'inline', 'x-content-type-options': 'nosniff', 'cache-control': 'private, no-store' }, body: bytes };
    }
    const text = Buffer.from(bytes.slice(0, 65_536)).toString('utf8');
    return { status: 200, headers: { 'content-type': 'text/html; charset=utf-8', 'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'", 'x-content-type-options': 'nosniff' }, body: `<!doctype html><pre style="font:13px/1.5 ui-monospace,monospace;white-space:pre-wrap;margin:1rem">${esc(text)}</pre>` };
  }

  if (rest === '/download') {
    if (hideDownload) return html(403, page('View-only share', '<h1>Downloads disabled</h1><p>This share link is view-only.</p>'));
    if (node.kind === 'folder') return html(400, page('Folder', '<h1>Folders download one file at a time</h1><p>Open a file in the folder to download it.</p>'));
    return fileReply(files, r, node);
  }
  const sub = /^\/download\/(.+)$/.exec(rest);
  if (sub && node.kind === 'folder') {
    if (hideDownload) return html(403, page('View-only share', '<h1>Downloads disabled</h1><p>This share link is view-only.</p>'));
    const inner = await files.tree.resolve(node.owner, `${await files.tree.pathOf(node)}/${decodeURIComponent(sub[1]!)}`);
    if (!inner || inner.kind !== 'file') return html(404, page('Not found', '<h1>That file is not in this folder</h1>'));
    return fileReply(files, r, inner);
  }
  if (node.kind === 'file') {
    const previewFrame = `<iframe sandbox title="Preview" src="/s/${esc(token)}/preview" style="width:100%;height:18rem;border:1px solid var(--line);border-radius:6px;margin-top:.75rem"></iframe>`;
    const action = hideDownload ? `<p class="muted">View-only link (downloads disabled)</p>${previewFrame}` : `<a class="btn" href="/s/${esc(token)}/download">Download</a>${previewFrame}`;
    return html(200, page(node.name, `<h1>${esc(node.name)}</h1><p class="muted">${size(node.size)} · shared by ${esc(files.person(node.owner)?.display ?? node.owner)}</p>${action}`));
  }
  const uploadBox = canUpload ? `<div style="margin:1rem 0;padding:.8rem;border:1px dashed var(--line);border-radius:6px"><strong>File Drop</strong><p class="muted">Upload a file directly to this shared folder (<code>PUT /s/${esc(token)}/upload/&lt;filename&gt;</code> or form below).</p><form method="post" action="/s/${esc(token)}/upload"><label for="drop-name">Filename</label><input id="drop-name" name="name" placeholder="notes.txt" required><label for="drop-body">Content</label><input id="drop-body" name="content" placeholder="File contents..." required><button type="submit">Drop File</button></form></div>` : '';
  if (!canRead) return html(200, page(node.name, `<h1>${esc(node.name)}</h1><p class="muted">File Drop shared by ${esc(files.person(node.owner)?.display ?? node.owner)}</p>${uploadBox}`));
  const kids = (await files.tree.list(node)).filter((k) => k.kind === 'file');
  return html(200, page(node.name, `<h1>${esc(node.name)}</h1><p class="muted">Shared by ${esc(files.person(node.owner)?.display ?? node.owner)}</p>${uploadBox}${kids.length ? `<ul>${kids.map((k) => `<li>${hideDownload ? `<a href="/s/${esc(token)}/preview/${encodePath(k.name).slice(0)}">${esc(k.name)}</a>` : `<a href="/s/${esc(token)}/download/${encodePath(k.name).slice(0)}">${esc(k.name)}</a>`} <span class="muted">${size(k.size)}</span></li>`).join('')}</ul>` : '<p>This folder is empty.</p>'}`));
}

async function fileReply(files: Files, r: Req, node: Node): Promise<Reply> {
  const range = parseRange(header(r, 'range'), node.size);
  // A public link's file may be fetched from any site, as before the security headers block set same-origin.
  const common = { 'content-type': node.mime ?? mimeOf(node.name), 'content-disposition': `attachment; filename*=UTF-8''${encodeURIComponent(node.name)}`, etag: `"${node.etag}"`, 'last-modified': httpDate(node.mtime), 'accept-ranges': 'bytes', 'cache-control': 'private, no-store', 'cross-origin-resource-policy': 'cross-origin' };
  if (range === 'unsatisfiable') return { status: 416, headers: { 'content-range': `bytes */${node.size}` } };
  const fullPath = await files.ownerPathOf(node);
  files.enforceReadAccess('public-link', node.owner, fullPath);
  files.recordAudit('public-link', node.owner, 'share.download', fullPath, range ? `range=${range.start}-${range.end}` : undefined);
  if (range) return { status: 206, headers: { ...common, 'content-range': `bytes ${range.start}-${range.end}/${node.size}`, 'content-length': String(range.end - range.start + 1) }, body: await files.objects.get(node.blob!, range) };
  return { status: 200, headers: { ...common, 'content-length': String(node.size) }, body: node.size ? await files.objects.get(node.blob!) : '' };
}

const size = (n: number) => (n < 1024 ? `${n} bytes` : n < 1024 ** 2 ? `${(n / 1024).toFixed(1)} KB` : n < 1024 ** 3 ? `${(n / 1024 ** 2).toFixed(1)} MB` : `${(n / 1024 ** 3).toFixed(2)} GB`);

export const home = (): Reply =>
  html(200, page('ZTHR Files', '<h1>ZTHR Files</h1><p>This server keeps files for the people who use it. Connect with any compatible desktop, mobile, or WebDAV sync client using this address.</p><p class="muted">Built with ZTHR (zthr.ai). FSL-1.1-ALv2.</p>'));
