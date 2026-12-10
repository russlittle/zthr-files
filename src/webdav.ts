/**
 * WebDAV as Nextcloud's clients speak it: files under /remote.php/dav/files/<user> (and the older
 * /remote.php/webdav), chunked uploads under /uploads, the trash under /trashbin and old copies under /versions.
 * Each answer carries the properties clients read to sync: ids, etags, permission letters, sizes, checksums.
 */
import { DAV, child, depth as depthOf, destination as davDestination, el, encodePath, httpDate, ifHolds, ifTokens, keyOf, multistatus, netPropChanges, overwrite as overwriteOf, parseIf, parseXml, propfindRequest, proppatchOps, timeout, type Out, type PropRequest } from '../blocks/dav/index.ts';
import { WebdavProps, type Context as DavContext } from '../blocks/webdav-props/index.ts';
import { parseChecksums, parseRange } from '../blocks/objects/index.ts';
import { UPDATE } from '../blocks/grants/index.ts';
import { Exists, MissingParent, NotFound, type Node } from '../blocks/tree/index.ts';
import { OverwriteOff, type Files, type Where } from './app.ts';
import { davError, header, statusOf, stream, text, xml, type Reply, type Req } from './http.ts';
import { mimeOf } from './mime.ts';

export const OC = 'http://owncloud.org/ns';
export const NC = 'http://nextcloud.org/ns';
const PREFIXES = { [DAV]: 'd', [OC]: 'oc', [NC]: 'nc', 'http://sabredav.org/ns': 's' };
const k = (ns: string, n: string) => `{${ns}}${n}`;

/** The properties a bare PROPFIND (allprop) answers with. */
const ALLPROP = [k(DAV, 'getlastmodified'), k(DAV, 'getcontentlength'), k(DAV, 'resourcetype'), k(DAV, 'getetag'), k(DAV, 'getcontenttype'), k(DAV, 'quota-used-bytes'), k(DAV, 'quota-available-bytes')];

interface Seen {
  readonly href: string;
  readonly node: Node;
  readonly w: Where;
  readonly mountRoot: boolean;
  readonly isRoot: boolean;
  readonly user: string;
}

const pad = (id: number, instance: string) => `${String(id).padStart(8, '0')}${instance}`;

async function extraPropsFor(files: Files, s: Seen): Promise<Map<string, Out | null>> {
  const n = s.node;
  const m = new Map<string, Out | null>();
  const set = (ns: string, name: string, val: string | number) => m.set(k(ns, name), el(ns, name, String(val)));
  set(DAV, 'getetag', `"${s.isRoot ? await files.rootEtag(s.user) : n.etag}"`);
  set(DAV, 'getcontenttype', n.kind === 'file' ? (n.mime ?? mimeOf(n.name)) : 'httpd/unix-directory');
  set(DAV, 'displayname', s.href.split('/').filter(Boolean).pop() ? decodeURIComponent(s.href.split('/').filter(Boolean).pop()!) : '');
  if (n.kind === 'folder') {
    const f = await files.free(s.w.owner);
    set(DAV, 'quota-available-bytes', f === undefined ? -3 : f);
    const kids = await files.tree.list(n);
    set(NC, 'contained-file-count', kids.filter((c) => c.kind === 'file').length);
    set(NC, 'contained-folder-count', kids.filter((c) => c.kind === 'folder').length);
  }
  set(OC, 'id', pad(n.id, files.instance));
  set(OC, 'permissions', files.letters(n, s.w, s.mountRoot));
  set(OC, 'favorite', files.isFavorite(s.user, n) ? '1' : '0');
  set(OC, 'owner-id', n.owner);
  set(OC, 'owner-display-name', files.person(n.owner)?.display ?? n.owner);
  const ts = await files.shareTypes(n);
  m.set(k(OC, 'share-types'), el(OC, 'share-types', ts.map((t) => el(OC, 'share-type', String(t)))));
  m.set(k(OC, 'checksums'), n.checksums?.length ? el(OC, 'checksums', [el(OC, 'checksum', n.checksums.join(' '))]) : el(OC, 'checksums'));
  set(OC, 'comments-count', 0);
  set(OC, 'comments-unread', 0);
  set(OC, 'comments-href', `/remote.php/dav/comments/files/${n.id}`);
  const nodeTags = files.tagsOf(n.id);
  m.set(k(OC, 'tags'), nodeTags.length ? el(OC, 'tags', nodeTags.map((t) => el(OC, 'tag', t))) : el(OC, 'tags'));
  set(OC, 'downloadURL', '');
  set(OC, 'data-fingerprint', '');
  set(NC, 'data-fingerprint', '');
  set(NC, 'has-preview', n.kind === 'file' ? 'true' : 'false');
  set(NC, 'mount-type', s.w.via ? 'shared' : '');
  set(NC, 'is-mount-root', s.mountRoot ? 'true' : 'false');
  set(NC, 'hidden', 'false');
  set(NC, 'creation_time', 0);
  set(NC, 'upload_time', files.uploadedAt(n.id));
  set(NC, 'note', s.w.via?.grant.note ?? '');
  m.set(k(NC, 'sharees'), el(NC, 'sharees'));
  set(NC, 'rich-workspace', '');
  set(NC, 'rich-workspace-file', '');
  const l = await files.leases.heldOn(`/${s.w.owner}${s.w.path}`);
  set(NC, 'lock', l ? 1 : 0);
  if (l) {
    set(NC, 'lock-owner', l.owner);
    set(NC, 'lock-owner-displayname', l.holder);
    set(NC, 'lock-owner-type', 2);
    set(NC, 'lock-time', Math.floor(l.since / 1000));
    set(NC, 'lock-timeout', l.until ? Math.floor((l.until - l.since) / 1000) : 0);
  }
  return m;
}

async function answer(files: Files, s: Seen, req: PropRequest): Promise<{ status: number; props: Out[] }[]> {
  if (req.kind === 'propname') return [{ status: 200, props: ALLPROP.map((x) => el(x.slice(1, x.indexOf('}')), x.slice(x.indexOf('}') + 1))) }];
  const keys = req.kind === 'prop' ? req.props.map(keyOf) : ALLPROP;
  const extra = await extraPropsFor(files, s);
  const n = s.node;
  const baseProp = (key: string): Out | null => {
    switch (key) {
      case k(DAV, 'resourcetype'): return el(DAV, 'resourcetype', n.kind === 'folder' ? [el(DAV, 'collection')] : undefined);
      case k(DAV, 'getlastmodified'): return el(DAV, 'getlastmodified', httpDate(n.mtime));
      case k(DAV, 'getcontentlength'): return n.kind === 'file' ? el(DAV, 'getcontentlength', String(n.size)) : null;
      case k(DAV, 'quota-used-bytes'): return n.kind === 'folder' ? el(DAV, 'quota-used-bytes', String(n.size)) : null;
      case k(OC, 'fileid'): return el(OC, 'fileid', String(n.id));
      case k(OC, 'size'): return el(OC, 'size', String(n.size));
      default: {
        const custom = n.props?.[key];
        return custom === undefined ? null : el(key.slice(1, key.indexOf('}')), key.slice(key.indexOf('}') + 1), String(custom));
      }
    }
  };
  const found: Out[] = [];
  const missing: Out[] = [];
  for (const key of keys) {
    const o = extra.get(key) ?? baseProp(key);
    if (o) found.push(o);
    else missing.push(el(key.slice(1, key.indexOf('}')), key.slice(key.indexOf('}') + 1)));
  }
  return [{ status: 200, props: found }, { status: 404, props: missing }];
}

function davProps(files: Files, user: string, tokens: readonly string[]): WebdavProps {
  const resolved = new Map<string, { w: Where; node: Node }>();
  const lookup = async (p: string) => {
    const hit = resolved.get(p);
    if (hit) return hit;
    const { w, node } = await files.resolve(user, p);
    if (!node) throw new NotFound(p);
    const entry = { w, node };
    resolved.set(p, entry);
    return entry;
  };
  return new WebdavProps(files.tree, {
    prefixes: PREFIXES,
    allpropKeys: ALLPROP,
    error: (status, message) => davError(status, message) as never,
    resolve: async (_ctx, p) => (await lookup(p)).node,
    children: async (_ctx, _node, p) => {
      const kids = await files.children(user, p);
      return kids.map((c) => {
        const cp = `${p.replace(/\/+$/, '')}/${c.name}`;
        resolved.set(cp, { w: c.w, node: c.node });
        return { name: c.name, node: c.node };
      });
    },
    extraProps: async (node, _ctx, p) => {
      const { w } = await lookup(p);
      const isRoot = p.replace(/\/+$/, '') === '';
      const mountRoot = !!w.via && p.split('/').filter(Boolean).length === 1;
      return extraPropsFor(files, { href: p, node, w, mountRoot, isRoot, user });
    },
    onProppatch: async (ctx: DavContext, p, node, ops) => {
      const { w } = await lookup(p);
      const writable = (ns: string) => ns === OC || ns === NC || ns !== DAV;
      const ok: Out[] = [];
      const refused: Out[] = [];
      const props: { op: 'set' | 'remove'; ns: string; name: string; value: string }[] = [];
      let favorite: boolean | undefined;
      let mtime: number | undefined;
      let nextTags: string[] | undefined;
      for (const o of ops) {
        if (o.ns === OC && o.name === 'favorite') {
          favorite = o.op === 'set' && ['1', 'true'].includes(o.value.trim().toLowerCase());
          ok.push(el(o.ns, o.name));
        } else if (o.ns === OC && o.name === 'tags') {
          nextTags = o.op === 'remove' ? [] : o.value.split(/[,\n]/).map((s) => s.trim()).filter(Boolean);
          ok.push(el(o.ns, o.name));
        } else if (o.op === 'set' && o.ns === DAV && o.name === 'lastmodified') {
          const t = Date.parse(o.value);
          mtime = Number.isNaN(t) ? Number(o.value) : Math.floor(t / 1000);
          ok.push(el(DAV, o.name));
        } else if (o.op === 'remove' || (writable(o.ns) && !(o.ns === OC && ['fileid', 'id', 'permissions', 'size'].includes(o.name)))) {
          props.push(o);
          ok.push(el(o.ns, o.name));
        } else refused.push(el(o.ns, o.name));
      }
      const changesNode = props.length > 0 || mtime !== undefined || nextTags !== undefined;
      if (changesNode && !(w.perms & UPDATE)) return davError(403, 'you may not change the properties of this') as never;
      if (refused.length) return xml(207, multistatus([{ href: hrefFor(ctx.base, p, node.kind === 'folder'), propstats: [{ status: 403, props: refused }, { status: 424, props: ok }] }], PREFIXES)) as never;
      await files.checkLock(w, user, tokens);
      const { set: setMap, clear } = netPropChanges(props);
      if (Object.keys(setMap).length || clear.length) await files.tree.setProps(w.owner, w.path, setMap, clear);
      if (mtime && Number.isFinite(mtime)) await files.tree.touch(w.owner, w.path, mtime);
      if (nextTags !== undefined) await files.setTags(user, p, nextTags);
      if (favorite !== undefined) await files.setFavorite(user, (await files.tree.resolve(w.owner, w.path)) ?? node, favorite);
      return xml(207, multistatus([{ href: hrefFor(ctx.base, p, node.kind === 'folder'), propstats: [{ status: 200, props: ok }] }], PREFIXES)) as never;
    },
    onTransfer: async (method, _ctx, from, to, o) => {
      const dst = to.normalize('NFC');
      if (!dst) return davError(400, 'the Destination header must name a path on this server, under your files') as never;
      const ow = overwriteOf(o.overwrite);
      const out = method === 'MOVE' ? await files.move(user, from, dst, ow, tokens) : await files.copy(user, from, dst, ow, tokens);
      const tags = method === 'MOVE' ? { etag: `"${out.node.etag}"`, 'oc-etag': `"${out.node.etag}"` } : {};
      return { status: out.created ? 201 : 204, headers: { ...tags, 'oc-fileid': pad(out.node.id, files.instance) }, body: '' };
    },
  });
}

/** The parts of a /remote.php/dav path: which collection, whose, and the rest. */
export interface DavPath {
  readonly area: 'files' | 'uploads' | 'trashbin' | 'versions' | 'root';
  readonly user: string;
  readonly rest: string;
  /** The URL prefix the rest hangs from, for hrefs and Destination headers. */
  readonly base: string;
}

export function davPath(path: string): DavPath | null {
  if (path === '/remote.php/webdav' || path.startsWith('/remote.php/webdav/')) return { area: 'files', user: '', rest: path.slice('/remote.php/webdav'.length) || '/', base: '/remote.php/webdav' };
  const m = /^\/remote\.php\/dav(?:\/(files|uploads|trashbin|versions)\/([^/]+))?(\/.*)?$/.exec(path);
  if (!m) return null;
  if (!m[1]) return { area: 'root', user: '', rest: '/', base: '/remote.php/dav' };
  const user = decodeURIComponent(m[2]!);
  return { area: m[1] as DavPath['area'], user, rest: m[3] ?? '/', base: `/remote.php/dav/${m[1]}/${encodePath(user)}` };
}

/** The path a Destination header names under `base`, in NFC as every name is kept. */
const destination = (h: string | undefined, host: string, base: string): string | null => davDestination(h, host, base)?.normalize('NFC') ?? null;

/**
 * The DAV compliance classes and extensions Files really has: class 1 and RFC 4918's class 3. Nextcloud's own list
 * also names extended MKCOL, WebDAV ACL, calendar and paging extensions that Files does not implement, so they are
 * not claimed. Class 2 (locks) is implemented but not claimed, as Nextcloud does not claim it either.
 */
export const DAV_CLASSES = '1, 3';
const DAV_HEADERS = { dav: DAV_CLASSES, 'ms-author-via': 'DAV' };

export async function webdav(files: Files, r: Req, p: DavPath): Promise<Reply> {
  const out = await davRoute(files, r, p);
  // Sabre sends the DAV header with every PROPFIND answer, an error included, as calendar apps expect.
  if (r.method === 'PROPFIND') out.headers = { ...(out.headers ?? {}), dav: DAV_CLASSES };
  return out;
}

async function davRoute(files: Files, r: Req, p: DavPath): Promise<Reply> {
  const user = r.person!.id;
  if (p.user && p.user !== user) return davError(403, 'you can only reach your own files here');
  const base = p.user ? p.base : '/remote.php/webdav';
  try {
    if (r.method === 'OPTIONS') return { status: 200, headers: { ...DAV_HEADERS, allow: 'OPTIONS, GET, HEAD, DELETE, PROPFIND, PUT, PROPPATCH, COPY, MOVE, REPORT, MKCOL, LOCK, UNLOCK' } };
    if (p.area === 'root') return xml(207, multistatus([{ href: '/remote.php/dav/', propstats: [{ status: 200, props: [el(DAV, 'resourcetype', [el(DAV, 'collection')])] }] }], PREFIXES));
    if (p.area === 'uploads') return await uploads(files, r, p, user);
    if (p.area === 'trashbin') return await trashbin(files, r, p, user);
    if (p.area === 'versions') return await versions(files, r, p, user);
    return await filesArea(files, r, decodeURIComponent(p.rest).normalize('NFC'), user, base);
  } catch (e) {
    return davFailure(e, r.method);
  }
}

/**
 * A failure as Sabre words it in Nextcloud, for the errors whose wording clients and people see most: a missing
 * resource, a folder made twice or inside a missing one, and a copy or move that may not overwrite.
 */
export function davFailure(e: unknown, method: string): Reply {
  if (e instanceof NotFound && e.path.startsWith('/')) return davError(404, `File with name ${e.path} could not be located`);
  if (method === 'MKCOL' && e instanceof Exists) return davError(405, 'The resource you tried to create already exists');
  if (method === 'MKCOL' && e instanceof MissingParent) return davError(409, 'Parent node does not exist');
  if (e instanceof OverwriteOff) return davError(412, 'The destination node already exists, and the overwrite header is set to false', 'Overwrite');
  const s = statusOf(e);
  return davError(s.status, s.message);
}

const hrefFor = (base: string, path: string, folder: boolean) => `${base}${encodePath(path === '/' ? '/' : path)}${folder && path !== '/' ? '/' : ''}`;

/**
 * Evaluates an If header (RFC 4918 10.4) against the resources it names: the request's own for untagged lists,
 * and each tagged one by its URL. A state token holds when it is the lock on the resource (or on a folder whose
 * deep lock covers it); an entity tag when it is the resource's etag. False when no list holds.
 */
async function ifHeaderHolds(files: Files, r: Req, user: string, base: string, path: string): Promise<boolean> {
  const lists = parseIf(header(r, 'if'));
  if (!lists) return true;
  const host = header(r, 'host') ?? '';
  const states = new Map<string | undefined, { etag?: string; tokens: string[] }>();
  for (const res of new Set(lists.map((l) => l.resource))) {
    const p = res === undefined ? path : destination(res, host, base);
    if (p === null) {
      states.set(res, { tokens: [] });
      continue;
    }
    const { w, node } = await files.resolve(user, p);
    const lease = await files.leases.heldOn(`/${w.owner}${w.path}`);
    const etag = node ? `"${p.replace(/\/+$/, '') === '' ? await files.rootEtag(user) : node.etag}"` : undefined;
    states.set(res, { ...(etag ? { etag } : {}), tokens: lease ? [lease.token] : [] });
  }
  return ifHolds(lists, (res) => states.get(res) ?? { tokens: [] });
}

async function filesArea(files: Files, r: Req, path: string, user: string, base: string): Promise<Reply> {
  if (r.device !== undefined) {
    const scope = files.deviceScope(r.device);
    if (scope?.readOnly && !['GET', 'HEAD', 'PROPFIND', 'OPTIONS', 'REPORT'].includes(r.method)) {
      return davError(403, 'this app password is read-only');
    }
    if (scope?.prefix) {
      const pfx = scope.prefix.startsWith('/') ? scope.prefix : `/${scope.prefix}`;
      const norm = path.replace(/\/+$/, '') || '/';
      if (norm !== '/' && norm !== pfx && !norm.startsWith(`${pfx}/`)) {
        return davError(403, `this app password is scoped to ${pfx}`);
      }
    }
  }
  const tokens = ifTokens(header(r, 'if'));
  if (!(await ifHeaderHolds(files, r, user, base, path))) return davError(412, 'the If header does not hold for this resource');
  switch (r.method) {
    case 'PROPFIND':
      return await davProps(files, user, tokens).propfind({ owner: user, base }, path, { body: await text(r), depth: header(r, 'depth') ?? '1' });
    case 'GET':
    case 'HEAD': {
      const { node } = await files.resolve(user, path);
      if (!node) throw new NotFound(path);
      if (node.kind === 'folder') return { status: 200, headers: { 'content-type': 'text/plain; charset=utf-8' }, body: 'This is a folder. Open it in the web interface or with a WebDAV sync client.\n' };
      const range = parseRange(header(r, 'range'), node.size);
      const ocSum = node.checksums?.find((c) => c.startsWith('SHA256:')) ?? node.checksums?.[0];
      const common = { etag: `"${node.etag}"`, 'oc-etag': `"${node.etag}"`, 'last-modified': httpDate(node.mtime), 'accept-ranges': 'bytes', 'content-type': node.mime ?? mimeOf(node.name), 'content-disposition': `attachment; filename*=UTF-8''${encodeURIComponent(node.name)}`, ...(ocSum ? { 'oc-checksum': ocSum } : {}) };
      if (range === 'unsatisfiable') return { status: 416, headers: { 'content-range': `bytes */${node.size}` } };
      if (r.method === 'GET') {
        files.enforceReadAccess(user, node.owner, path);
        files.recordAudit(user, node.owner, 'file.download', path, 'via=webdav');
      }
      if (range) return { status: 206, headers: { ...common, 'content-range': `bytes ${range.start}-${range.end}/${node.size}`, 'content-length': String(range.end - range.start + 1) }, body: r.method === 'HEAD' ? '' : await files.objects.get(node.blob!, range) };
      return { status: 200, headers: { ...common, 'content-length': String(node.size) }, body: r.method === 'HEAD' || node.size === 0 ? '' : await files.objects.get(node.blob!) };
    }
    case 'PUT': {
      if (path.endsWith('/')) return davError(400, 'a file name is needed');
      const len = Number(header(r, 'content-length') ?? header(r, 'oc-total-length') ?? NaN);
      await files.mayWrite(user, path, tokens);
      const { w } = await files.resolve(user, path);
      // Old versions and the trash give way to new files, so what counts here is the room they could make.
      const free = await files.room(w.owner);
      const existing = (await files.tree.resolve(w.owner, w.path))?.size ?? 0;
      if (free !== undefined && Number.isFinite(len) && len > free + existing) return davError(507, `needs ${len} bytes, ${free} free`);
      const blob = await files.objects.put(stream(r), free !== undefined ? { maxBytes: free + existing } : {});
      const mtime = Number(header(r, 'x-oc-mtime'));
      const want = parseChecksums(header(r, 'oc-checksum'));
      for (const c of want.filter((x) => x.startsWith('SHA256:') || x.startsWith('SHA1:') || x.startsWith('MD5:') || x.startsWith('ADLER32:')))
        if (!blob.checksums.includes(c)) {
          await files.objects.delete(blob.key);
          return davError(400, `the checksum sent (${c}) does not match the bytes received`);
        }
      const { node, created } = await files.commitFile(user, path, blob, { ...(mtime > 0 ? { mtime: Math.floor(mtime) } : {}), ...(want.length ? { checksum: want } : {}), ifMatch: header(r, 'if-match') ?? null, ifNoneMatch: header(r, 'if-none-match') ?? null, tokens });
      return { status: created ? 201 : 204, headers: { etag: `"${node.etag}"`, 'oc-etag': `"${node.etag}"`, 'oc-fileid': pad(node.id, files.instance), ...(mtime > 0 ? { 'x-oc-mtime': 'accepted' } : {}) } };
    }
    case 'PATCH': {
      if (path.endsWith('/')) return davError(400, 'a file name is needed');
      const cr = header(r, 'content-range');
      const mRange = cr ? /^bytes\s+(\d+)-\d+\/(?:\d+|\*)$/i.exec(cr.trim()) : null;
      const offset = mRange ? Number(mRange[1]) : Number(header(r, 'x-zthr-offset') ?? 0);
      const parts: Uint8Array[] = [];
      for await (const c of stream(r)) parts.push(c);
      const len = parts.reduce((n, b) => n + b.length, 0);
      const patch = new Uint8Array(len);
      let pos = 0;
      for (const b of parts) { patch.set(b, pos); pos += b.length; }
      const { node } = await files.patchFile(user, path, offset, patch, { ifMatch: header(r, 'if-match') ?? null, tokens });
      return { status: 204, headers: { etag: `"${node.etag}"`, 'oc-etag': `"${node.etag}"`, 'oc-fileid': pad(node.id, files.instance) } };
    }
    case 'MKCOL': {
      if (Number(header(r, 'content-length') ?? 0) > 0) return davError(415, 'MKCOL with a body is not supported');
      const n = await files.mkdir(user, path, tokens);
      return { status: 201, headers: { 'oc-fileid': pad(n.id, files.instance) } };
    }
    case 'DELETE':
      await files.remove(user, path, tokens);
      return { status: 204 };
    case 'MOVE':
    case 'COPY': {
      files.enforceReadAccess(user, user, path);
      const opts = { destination: header(r, 'destination') ?? null, host: header(r, 'host') ?? '', overwrite: header(r, 'overwrite') ?? null, depth: header(r, 'depth') ?? null };
      const dp = davProps(files, user, tokens);
      return r.method === 'MOVE' ? await dp.move({ owner: user, base }, path, opts) : await dp.copy({ owner: user, base }, path, opts);
    }
    case 'PROPPATCH':
      return await davProps(files, user, tokens).proppatch({ owner: user, base }, path, await text(r));
    case 'LOCK': {
      const body = await text(r);
      const { w, node } = await files.resolve(user, path);
      if (!node) throw new NotFound(path);
      const ms = timeout(header(r, 'timeout'), 30 * 60_000);
      if (!body.trim()) {
        const t = tokens[0];
        if (!t) return davError(400, 'a lock refresh names its token in the If header');
        const l = await files.leases.refresh(t, ms);
        return xml(200, lockXml(l, base, path), { 'lock-token': `<${l.token}>` });
      }
      const info = parseXml(body);
      const owner = info && child(info, DAV, 'owner');
      const holder = owner ? (child(owner, DAV, 'href')?.text ?? owner.text).trim() || r.person!.display : r.person!.display;
      const l = await files.leases.acquire(`/${w.owner}${w.path}`, user, { holder, deep: depthOf(header(r, 'depth'), 'infinity') !== 0 && node.kind === 'folder', ms });
      return xml(200, lockXml(l, base, path), { 'lock-token': `<${l.token}>` });
    }
    case 'UNLOCK': {
      const t = (header(r, 'lock-token') ?? '').replace(/[<>]/g, '').trim();
      if (!t) return davError(400, 'UNLOCK names its token in the Lock-Token header');
      await files.leases.release(t, user);
      return { status: 204 };
    }
    case 'REPORT': {
      const body = parseXml(await text(r));
      if (body.ns === OC && body.name === 'filter-files') {
        const rules = child(body, OC, 'filter-rules');
        const wantFav = rules && child(rules, OC, 'favorite')?.text.trim() === '1';
        const prop = child(body, DAV, 'prop');
        const req: PropRequest = prop ? { kind: 'prop', props: prop.children.map((c) => ({ ns: c.ns, name: c.name })) } : { kind: 'allprop' };
        const { w, node } = await files.resolve(user, path);
        if (!node) throw new NotFound(path);
        const hits = (await files.tree.descendants(node)).filter((n) => !wantFav || files.isFavorite(user, n));
        const out = [];
        for (const n of hits) {
          const np = `${path.replace(/\/+$/, '')}${(await files.tree.pathOf(n)).slice((await files.tree.pathOf(node)).length) || ''}`;
          out.push({ href: hrefFor(base, np, n.kind === 'folder'), propstats: await answer(files, { href: np, node: n, w: { ...w, path: await files.tree.pathOf(n) }, mountRoot: false, isRoot: false, user }, req) });
        }
        return xml(207, multistatus(out, PREFIXES));
      }
      return davError(415, `the ${body.name} report is not supported`);
    }
    default:
      return davError(405, `${r.method} is not supported here`);
  }
}

function lockXml(l: { token: string; owner: string; holder: string; deep: boolean; until: number; since: number }, base: string, path: string): string {
  const secs = l.until ? Math.max(1, Math.round((l.until - Date.now()) / 1000)) : 0;
  return `<?xml version="1.0" encoding="utf-8"?>\n<d:prop xmlns:d="DAV:"><d:lockdiscovery><d:activelock><d:lockscope><d:exclusive/></d:lockscope><d:locktype><d:write/></d:locktype><d:depth>${l.deep ? 'infinity' : '0'}</d:depth><d:owner>${l.holder.replace(/[<>&]/g, '')}</d:owner><d:timeout>${secs ? `Second-${secs}` : 'Infinite'}</d:timeout><d:locktoken><d:href>${l.token}</d:href></d:locktoken><d:lockroot><d:href>${encodePath(`${base}${path}`)}</d:href></d:lockroot></d:activelock></d:lockdiscovery></d:prop>`;
}

// ---------------------------------------------------------------- chunked uploads (v2)

async function uploads(files: Files, r: Req, p: DavPath, user: string): Promise<Reply> {
  const parts = p.rest.split('/').filter(Boolean).map((x) => decodeURIComponent(x).normalize('NFC'));
  const [id, name] = parts;
  const dest = (h: string | undefined) => destination(h, header(r, 'host') ?? '', `/remote.php/dav/files/${encodePath(user)}`);
  const total = header(r, 'oc-total-length') ? Number(header(r, 'oc-total-length')) : undefined;
  if (!id) {
    if (r.method === 'PROPFIND') return xml(207, multistatus([{ href: `${p.base}/`, propstats: [{ status: 200, props: [el(DAV, 'resourcetype', [el(DAV, 'collection')])] }] }], PREFIXES));
    return davError(405, 'name an upload folder');
  }
  switch (r.method) {
    case 'MKCOL': {
      // A Destination that does not name a path under your files is refused as such; falling back to the root
      // turned it into "already exists", which a sync client reads as a clash and retries forever.
      const named = header(r, 'destination');
      const to = named ? dest(named) : '/';
      if (to === null) return davError(400, 'the Destination header must name a path under your files');
      if (named) await files.mayWrite(user, to);
      await files.uploads.start(user, id, to, total);
      return { status: 201 };
    }
    case 'PUT': {
      if (!name) return davError(400, 'name the chunk');
      if (!(await files.uploads.received(user, id).catch(() => null))) {
        // Clients that skipped MKCOL still get a session, as long as they say where the file goes.
        const to = dest(header(r, 'destination'));
        if (!to) return davError(404, 'no such upload; create it with MKCOL first');
        await files.uploads.start(user, id, to, total);
      }
      // The uploads block cuts the chunk off at the declared total and at the room the person has, counting the
      // chunks already there, and refuses at once when the chunk's length already says it will not fit.
      const len = Number(header(r, 'content-length'));
      await files.uploads.chunk(user, id, name, stream(r), total, Number.isFinite(len) ? len : undefined);
      return { status: 201 };
    }
    case 'MOVE': {
      if (name !== '.file') return davError(400, 'assemble by moving the upload’s .file');
      const to = dest(header(r, 'destination'));
      if (!to) return davError(400, 'the Destination header must name a path under your files');
      const w = await files.uploads.assemble(user, id, total);
      const mtime = Number(header(r, 'x-oc-mtime'));
      const want = parseChecksums(header(r, 'oc-checksum'));
      // The chunks stay until the file is committed and in the log; a refusal or a crash before then leaves them
      // for the client to assemble again.
      const { node, created } = await files.commitFile(user, to, w, { ...(mtime > 0 ? { mtime: Math.floor(mtime) } : {}), ...(want.length ? { checksum: want } : {}), ifMatch: header(r, 'if-match') ?? null, ifNoneMatch: header(r, 'if-none-match') ?? null, tokens: ifTokens(header(r, 'if')) });
      await files.state.flush();
      await files.uploads.finish(user, id);
      return { status: created ? 201 : 204, headers: { etag: `"${node.etag}"`, 'oc-etag': `"${node.etag}"`, 'oc-fileid': pad(node.id, files.instance), ...(mtime > 0 ? { 'x-oc-mtime': 'accepted' } : {}) } };
    }
    case 'DELETE':
      await files.uploads.abort(user, id);
      return { status: 204 };
    case 'PROPFIND': {
      const got = await files.uploads.received(user, id);
      return xml(207, multistatus([{ href: `${p.base}/${encodePath(id)}/`, propstats: [{ status: 200, props: [el(DAV, 'resourcetype', [el(DAV, 'collection')])] }] }, ...got.map((c) => ({ href: `${p.base}/${encodePath(id)}/${String(c.n).padStart(5, '0')}`, propstats: [{ status: 200, props: [el(DAV, 'getcontentlength', String(c.size)), el(DAV, 'resourcetype')] }] }))], PREFIXES));
    }
    default:
      return davError(405, `${r.method} is not supported for uploads`);
  }
}

// ---------------------------------------------------------------- the trash

async function trashbin(files: Files, r: Req, p: DavPath, user: string): Promise<Reply> {
  const parts = p.rest.split('/').filter(Boolean).map(decodeURIComponent);
  const [area, id] = parts;
  if (area === 'restore' && r.method === 'PROPFIND') return xml(207, multistatus([{ href: `${p.base}/restore/`, propstats: [{ status: 200, props: [el(DAV, 'resourcetype', [el(DAV, 'collection')])] }] }], PREFIXES));
  if (area !== 'trash' && area !== undefined) return davError(404, 'nothing here');
  if (r.method === 'PROPFIND') {
    const req = propfindRequest(await text(r));
    const list = files.trashOf(user).filter((t) => !id || t.id === id);
    if (id && !list.length) throw new NotFound(id);
    const item = (t: ReturnType<Files['trashOf']>[number]): { href: string; propstats: { status: number; props: Out[] }[] } => {
      const n = t.nodes[0]!;
      const all: Record<string, Out> = {
        [k(NC, 'trashbin-filename')]: el(NC, 'trashbin-filename', t.name),
        [k(NC, 'trashbin-original-location')]: el(NC, 'trashbin-original-location', t.original.replace(/^\//, '')),
        [k(NC, 'trashbin-deletion-time')]: el(NC, 'trashbin-deletion-time', String(Math.floor(t.deletedAt / 1000))),
        [k(DAV, 'getcontentlength')]: el(DAV, 'getcontentlength', String(n.size)),
        [k(OC, 'size')]: el(OC, 'size', String(n.size)),
        [k(DAV, 'resourcetype')]: el(DAV, 'resourcetype', n.kind === 'folder' ? [el(DAV, 'collection')] : undefined),
        [k(OC, 'fileid')]: el(OC, 'fileid', String(n.id)),
        [k(OC, 'id')]: el(OC, 'id', pad(n.id, files.instance)),
        [k(DAV, 'getlastmodified')]: el(DAV, 'getlastmodified', httpDate(n.mtime)),
        [k(DAV, 'getetag')]: el(DAV, 'getetag', `"${n.etag}"`),
        [k(DAV, 'getcontenttype')]: el(DAV, 'getcontenttype', n.kind === 'folder' ? 'httpd/unix-directory' : mimeOf(n.name)),
        [k(OC, 'permissions')]: el(OC, 'permissions', 'GD'),
        [k(NC, 'has-preview')]: el(NC, 'has-preview', 'false'),
      };
      const keys = req.kind === 'prop' ? req.props.map(keyOf) : Object.keys(all);
      return { href: `${p.base}/trash/${encodePath(t.id)}`, propstats: [{ status: 200, props: keys.filter((x) => all[x]).map((x) => all[x]!) }, { status: 404, props: keys.filter((x) => !all[x]).map((x) => el(x.slice(1, x.indexOf('}')), x.slice(x.indexOf('}') + 1))) }] };
    };
    // The trash itself is a collection with no other properties: anything else asked of it is not found, as in Nextcloud.
    const asked = req.kind === 'prop' ? req.props.map(keyOf) : [k(DAV, 'resourcetype')];
    const head = { href: `${p.base}/trash/`, propstats: [{ status: 200, props: asked.includes(k(DAV, 'resourcetype')) ? [el(DAV, 'resourcetype', [el(DAV, 'collection')])] : [] }, { status: 404, props: asked.filter((x) => x !== k(DAV, 'resourcetype')).map((x) => el(x.slice(1, x.indexOf('}')), x.slice(x.indexOf('}') + 1))) }] };
    return xml(207, multistatus(id ? list.map(item) : depthOf(header(r, 'depth'), 1) === 0 ? [head] : [head, ...list.map(item)], PREFIXES));
  }
  if (r.method === 'MOVE' && id) {
    const to = destination(header(r, 'destination'), header(r, 'host') ?? '', `/remote.php/dav/trashbin/${encodePath(user)}/restore`);
    const filesTo = destination(header(r, 'destination'), header(r, 'host') ?? '', `/remote.php/dav/files/${encodePath(user)}`);
    if (!to && !filesTo) return davError(400, 'restore by moving into restore/, or to a path under your files');
    const n = await files.restoreTrash(user, id, filesTo ?? undefined);
    return { status: 201, headers: { 'oc-fileid': pad(n.id, files.instance) } };
  }
  if (r.method === 'DELETE') {
    if (!id) {
      await files.emptyTrash(user);
      return { status: 204 };
    }
    const t = files.trashOf(user).find((x) => x.id === id);
    if (!t) throw new NotFound(id);
    await files.purgeTrash(t);
    return { status: 204 };
  }
  return davError(405, `${r.method} is not supported in the trash`);
}

// ---------------------------------------------------------------- versions

async function versions(files: Files, r: Req, p: DavPath, user: string): Promise<Reply> {
  const parts = p.rest.split('/').filter(Boolean).map(decodeURIComponent);
  const [area, fid, vid] = parts;
  if (area === 'restore') {
    if (r.method === 'PROPFIND') return xml(207, multistatus([{ href: `${p.base}/restore/`, propstats: [{ status: 200, props: [el(DAV, 'resourcetype', [el(DAV, 'collection')])] }] }], PREFIXES));
    return davError(405, 'restore by moving a version here');
  }
  if (area !== 'versions' || !fid) return davError(404, 'name a file id under versions/');
  const node = await files.tree.get(Number(fid));
  if (!node || node.kind !== 'file') throw new NotFound(fid);
  const may = (await files.permsOn(user, node)) > 0;
  if (!may) throw new NotFound(fid);
  const list = files.versionsOf(node.id);
  if (r.method === 'PROPFIND') {
    const req = propfindRequest(await text(r));
    const one = (v: (typeof list)[number]) => {
      const all: Record<string, Out> = {
        [k(DAV, 'getcontentlength')]: el(DAV, 'getcontentlength', String(v.size)),
        [k(DAV, 'getlastmodified')]: el(DAV, 'getlastmodified', httpDate(v.mtime)),
        [k(DAV, 'getetag')]: el(DAV, 'getetag', `"${v.etag}"`),
        [k(DAV, 'getcontenttype')]: el(DAV, 'getcontenttype', mimeOf(node.name)),
        [k(DAV, 'resourcetype')]: el(DAV, 'resourcetype'),
        [k(NC, 'version-author')]: el(NC, 'version-author', v.author),
        [k(NC, 'version-label')]: el(NC, 'version-label', v.label ?? ''),
        [k(NC, 'has-preview')]: el(NC, 'has-preview', 'false'),
      };
      const keys = req.kind === 'prop' ? req.props.map(keyOf) : Object.keys(all);
      return { href: `${p.base}/versions/${fid}/${encodePath(v.id)}`, propstats: [{ status: 200, props: keys.filter((x) => all[x]).map((x) => all[x]!) }, { status: 404, props: keys.filter((x) => !all[x]).map((x) => el(x.slice(1, x.indexOf('}')), x.slice(x.indexOf('}') + 1))) }] };
    };
    const head = { href: `${p.base}/versions/${fid}/`, propstats: [{ status: 200, props: [el(DAV, 'resourcetype', [el(DAV, 'collection')])] }] };
    return xml(207, multistatus(vid ? list.filter((v) => v.id === vid).map(one) : [head, ...list.map(one)], PREFIXES));
  }
  const v = list.find((x) => x.id === vid);
  if (!v) throw new NotFound(vid ?? '');
  if (r.method === 'GET' || r.method === 'HEAD') {
    if (r.method === 'GET') {
      const fullPath = await files.ownerPathOf(node);
      files.enforceReadAccess(user, node.owner, fullPath);
      files.recordAudit(user, node.owner, 'file.download', fullPath, `via=webdav-version v=${v.id}`);
    }
    return { status: 200, headers: { 'content-type': mimeOf(node.name), 'content-length': String(v.size), etag: `"${v.etag}"` }, body: r.method === 'HEAD' ? '' : await files.objects.get(v.blob) };
  }
  if (r.method === 'MOVE') {
    const n = await files.restoreVersion(user, node.id, v.id);
    return { status: 204, headers: { etag: `"${n.etag}"`, 'oc-etag': `"${n.etag}"` } };
  }
  if (r.method === 'DELETE') {
    await files.deleteVersion(user, node.id, v.id);
    return { status: 204 };
  }
  if (r.method === 'PROPPATCH') {
    // Only a version's label can be written, as in Nextcloud; anything else is refused and nothing changes.
    const ops = proppatchOps(await text(r));
    const label = (o: (typeof ops)[number]) => o.ns === NC && o.name === 'version-label';
    const href = `${p.base}/versions/${fid}/${encodePath(v.id)}`;
    const other = ops.filter((o) => !label(o));
    if (other.length) return xml(207, multistatus([{ href, propstats: [{ status: 403, props: other.map((o) => el(o.ns, o.name)) }, { status: 424, props: ops.filter(label).map((o) => el(o.ns, o.name)) }] }], PREFIXES));
    for (const o of ops) await files.labelVersion(user, node.id, v.id, o.op === 'set' ? o.value : '');
    return xml(207, multistatus([{ href, propstats: [{ status: 200, props: ops.map((o) => el(o.ns, o.name)) }] }], PREFIXES));
  }
  return davError(405, `${r.method} is not supported for versions`);
}
