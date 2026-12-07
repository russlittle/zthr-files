/**
 * The OCS API Nextcloud's apps call alongside WebDAV: what the server can do, who is signed in and their space,
 * sharing, managing people (for admins), and app passwords. Version 1 answers 200 with the outcome in the body;
 * version 2 answers with the real HTTP status. JSON when asked for, XML otherwise.
 *
 * Sharing is the ocs-share-api block, over the grants block, with Files' view of each person's files as its
 * environment. Every other endpoint here is Nextcloud's provisioning and capability wire, which no block answers.
 * As in Nextcloud, every call but the public capabilities must carry `OCS-APIRequest: true`, so another site cannot
 * make a signed-in browser call it.
 */
import { createHash } from 'node:crypto';
import { ALL } from '../blocks/grants/index.ts';
import { evaluatePreconditions } from '../blocks/http-cache/index.ts';
import { OcsShares, toXml, type Env, type Target } from '../blocks/ocs-share-api/index.ts';
import { NotFound, type Node } from '../blocks/tree/index.ts';
import type { Files } from './app.ts';
import { fields, header, statusOf, text, type Reply, type Req } from './http.ts';
import { mimeOf } from './mime.ts';

export const VERSION = { major: 32, minor: 0, micro: 0, string: '32.0.0', edition: '', extendedSupport: false };

type Data = unknown;

/** The envelope for the endpoints outside sharing; its XML is the ocs-share-api block's writer. */
export function ocs(r: Req, v: 1 | 2, status: number, data: Data, message = ''): Reply {
  const ok = status >= 200 && status < 300;
  const code = ok ? (v === 1 ? 100 : 200) : v === 1 ? ({ 400: 400, 401: 997, 403: 403, 404: 998, 412: 412 } as Record<number, number>)[status] ?? 996 : status;
  // Version 1 carries the paging fields, always empty; version 2 leaves them out, as Nextcloud does.
  const meta = { status: ok ? 'ok' : 'failure', statuscode: code, message: message || (ok ? 'OK' : ''), ...(v === 1 ? { totalitems: '', itemsperpage: '' } : {}) };
  const asJson = r.url.searchParams.get('format') === 'json' || (header(r, 'accept') ?? '').includes('application/json');
  const http = v === 1 ? (status === 401 ? 401 : 200) : status;
  if (asJson) return { status: http, headers: { 'content-type': 'application/json; charset=utf-8' }, body: JSON.stringify({ ocs: { meta, data: ok ? data : [] } }) };
  return { status: http, headers: { 'content-type': 'text/xml; charset=UTF-8' }, body: `${toXml({ ocs: { meta, data: ok ? data : [] } })}\n` };
}

/** The names Files refuses whatever their extension, as the upload-safety block's Windows rule does. */
const RESERVED_BASENAMES = ['con', 'prn', 'aux', 'nul', ...[1, 2, 3, 4, 5, 6, 7, 8, 9].map((n) => `com${n}`), ...[1, 2, 3, 4, 5, 6, 7, 8, 9].map((n) => `lpt${n}`)];

/**
 * What the server can do, as Nextcloud's apps read it. Only what Files really does is claimed: a feature Files does
 * not have is left out, or false where Nextcloud itself says false when it is off. `signedIn` adds the person's
 * own settings (language, locale, time zone), which Nextcloud gives only to someone signed in.
 */
export function capabilities(files: Files, signedIn = false, origin = '') {
  return {
    version: VERSION,
    capabilities: {
      core: { pollinterval: 60, 'webdav-root': 'remote.php/webdav', 'reference-api': false, 'mod-rewrite-working': true, ...(signedIn ? { user: { language: '', locale: '', timezone: 'UTC' } } : {}) },
      // No bulk upload, no out-of-office, no DAV SEARCH and no uploads into public links: their keys are absent.
      dav: { chunking: '1.0', public_shares_chunking: false },
      // Wrong passwords are refused with a Retry-After rather than slowed down, so no request is ever delayed.
      bruteforce: { 'allow-listed': false, delay: 0 },
      files: {
        $comment: '"blacklisted_files" is deprecated as of Nextcloud 30, use "forbidden_filenames" instead',
        bigfilechunking: true,
        blacklisted_files: ['.htaccess'],
        forbidden_filenames: ['.htaccess'],
        // What the upload-safety block refuses: Windows' reserved names, and names ending in a space or a dot.
        forbidden_filename_basenames: RESERVED_BASENAMES,
        forbidden_filename_characters: ['\\', '/'],
        forbidden_filename_extensions: [' ', '.', '.filepart', '.part'],
        // Not every character Windows forbids is refused, so the full Windows rule is not claimed.
        windows_compatible_filenames: false,
        file_conversions: [],
        undelete: true,
        delete_from_trash: true,
        versioning: true,
        version_labeling: true,
        version_deletion: true,
        chunked_upload: { max_size: files.maxChunk, max_parallel_count: 5 },
      },
      files_sharing: {
        api_enabled: true,
        // expire_date says whether a default expiry is set for new links; Files sets none unless FILES_MAX_LINK_EXPIRY_DAYS is configured.
        public: { enabled: true, password: { enforced: files.enforceLinkPassword, askForOptionalPassword: false }, expire_date: { enabled: files.maxLinkExpiryDays !== null, ...(files.maxLinkExpiryDays !== null ? { days: files.maxLinkExpiryDays, enforced: true } : {}) }, expire_date_internal: { enabled: false }, expire_date_remote: { enabled: false }, multiple_links: true, upload: true, upload_files_drop: true, send_mail: false, custom_tokens: false },
        resharing: true,
        user: { send_mail: false, expire_date: { enabled: true } },
        group_sharing: true,
        group: { enabled: true, expire_date: { enabled: true } },
        default_permissions: ALL,
        federation: { outgoing: false, incoming: false, expire_date: { enabled: false } },
        sharee: { query_lookup_default: false, always_show_unique: true },
      },
      activity: { apiv2: ['filters', 'filters-api', 'previews', 'rich-strings'] },
      provisioning_api: { version: '0.1.0', AccountPropertyScopesVersion: 2, AccountPropertyScopesFederatedEnabled: true, AccountPropertyScopesPublishedEnabled: false },
      systemtags: { enabled: true },
      theming: { name: 'ZTHR Files', productName: 'ZTHR Files', url: 'https://zthr.ai', slogan: 'Your files, on your own server', color: '#1f5f8b', 'color-text': '#ffffff', 'color-element': '#1f5f8b', 'color-element-bright': '#1f5f8b', 'color-element-dark': '#1f5f8b', logo: `${origin}/core/img/logo/logo.svg?v=0`, background: `${origin}/apps/theming/img/background/zthr-bg.svg`, 'background-plain': false, 'background-default': true, 'background-text': '#ffffff', logoheader: `${origin}/core/img/logo/logo.svg?v=0`, favicon: `${origin}/core/img/logo/logo.svg?v=0` },
      notifications: { 'ocs-endpoints': ['list', 'get', 'delete', 'delete-all'], push: [] },
    },
  };
}

export async function ocsRoute(files: Files, r: Req, v: 1 | 2, rest: string, origin: string): Promise<Reply> {
  const me = r.person;
  try {
    if (rest === '/cloud/capabilities') {
      // An etag over the answer, as Nextcloud sends, so an app can ask again with If-None-Match and get a 304.
      const out = ocs(r, v, 200, capabilities(files, !!me, origin));
      const etag = `"${createHash('md5').update(String(out.body)).digest('hex')}"`;
      if (evaluatePreconditions(r.method, r.headers, { exists: true, etag }).status === 304) return { status: 304, headers: { etag } };
      return { ...out, headers: { ...(out.headers ?? {}), etag } };
    }
    if (!me) return ocs(r, v, 401, [], 'sign in first');
    if (rest.startsWith('/apps/files_sharing/api/v1/shares')) return await shares(files, r, v, rest, origin);
    // Nextcloud's check against cross-site requests: a page on another site cannot set this header.
    if (header(r, 'ocs-apirequest') !== 'true') return ocs(r, v, 412, [], 'CSRF check failed: the OCS-APIRequest header is required');
    if (rest === '/cloud/user' && r.method === 'GET') return ocs(r, v, 200, await userJson(files, me.id));
    if (rest.startsWith('/cloud/users')) return await provisioning(files, r, v, rest.slice('/cloud/users'.length));
    if (rest === '/cloud/groups' && r.method === 'GET') {
      if (!me.admin) return ocs(r, v, 403, [], 'only an admin lists groups');
      return ocs(r, v, 200, { groups: [...new Set(files.people().flatMap((p) => p.groups))].sort() });
    }
    if (rest === '/core/getapppassword' && (r.method === 'GET' || r.method === 'POST')) {
      if (r.device !== undefined) return ocs(r, v, 403, [], 'you are already using an app password');
      const scope = (r.url.searchParams.get('scope') ?? '').toLowerCase();
      const prefix = r.url.searchParams.get('prefix') ?? '';
      const { device, password } = await files.devices.issue(me.id, header(r, 'user-agent') ?? 'app');
      if (scope === 'read' || prefix) {
        files.setDeviceScope(device.id, { ...(scope === 'read' ? { readOnly: true } : {}), ...(prefix ? { prefix } : {}) });
      }
      return ocs(r, v, 200, { apppassword: password, id: device.id });
    }
    if (rest === '/core/apppassword' && r.method === 'DELETE') {
      if (r.device === undefined) return ocs(r, v, 403, [], 'sign in with an app password to remove it');
      await files.devices.revoke(me.id, r.device);
      return ocs(r, v, 200, []);
    }
    if (rest.startsWith('/apps/notifications/')) return ocs(r, v, 200, []);
    if (rest === '/apps/files/api/v1/changes' && r.method === 'GET') {
      const since = Number(r.url.searchParams.get('since') ?? 0) || 0;
      return ocs(r, v, 200, files.changesSince(me.id, since));
    }
    if (rest === '/apps/files/api/v1/tags') {
      if (r.method === 'GET') {
        const tag = r.url.searchParams.get('tag') ?? '';
        const matches = await files.searchByTag(me.id, tag);
        return ocs(r, v, 200, { tags: matches.map((m) => ({ id: m.node.id, path: m.path, kind: m.node.kind, tags: m.tags })) });
      }
      if (r.method === 'POST') {
        const f = await fields(r);
        const path = (f['path'] ?? '').normalize('NFC');
        const tags = (f['tags'] ?? '').split(',').map((s) => s.trim()).filter(Boolean);
        return ocs(r, v, 200, { tags: await files.setTags(me.id, path, tags) });
      }
    }
    if (rest === '/search/providers/files/search' && r.method === 'GET') {
      const term = r.url.searchParams.get('term') ?? '';
      const limit = Number(r.url.searchParams.get('limit') ?? 25) || 25;
      const tag = r.url.searchParams.get('tag') ?? undefined;
      const hits = await files.search(me.id, term, { limit, ...(tag ? { tag } : {}) });
      return ocs(r, v, 200, {
        cursor: null,
        isPaginated: false,
        entries: hits.map((h) => ({
          thumbnailUrl: `${origin}/apps/files/preview?path=${encodeURIComponent(h.path)}`,
          title: h.node.name,
          subline: h.snippet ?? h.path,
          resourceUrl: `${origin}/apps/files?dir=${encodeURIComponent(h.path.split('/').slice(0, -1).join('/') || '/')}`,
          icon: h.node.kind === 'folder' ? 'icon-folder' : 'icon-file',
          rounded: false,
          attributes: { fileId: String(h.node.id), path: h.path, mime: h.node.mime ?? '', size: String(h.node.size), tags: h.tags.join(',') },
        })),
      });
    }
    if ((rest === '/apps/activity/api/v2/activity' || rest === '/apps/activity/api/v2/activity/filter') && r.method === 'GET') {
      const limit = Number(r.url.searchParams.get('limit') ?? 50) || 50;
      const filter = r.url.searchParams.get('filter') ?? undefined;
      const items = files.activitiesOf(me.id, limit, filter);
      return ocs(r, v, 200, items.map((e) => ({
        activity_id: e.id,
        app: 'files',
        type: e.type,
        user: e.actor,
        subject: `${e.type}: ${e.path}`,
        message: e.detail ?? '',
        object_type: 'files',
        object_id: e.id,
        object_name: e.path,
        datetime: new Date(e.at).toISOString(),
        link: `${origin}/apps/files?dir=${encodeURIComponent(e.path.split('/').slice(0, -1).join('/') || '/')}`,
      })));
    }
    if (rest === '/apps/files/api/v1/storage' && r.method === 'GET') {
      return ocs(r, v, 200, files.storageStats(me.admin && r.url.searchParams.get('scope') === 'all' ? undefined : me.id));
    }
    if (rest.startsWith('/apps/files/api/v1/webhooks')) {
      if (!me.admin) return ocs(r, v, 403, [], 'only an admin manages webhooks');
      if (r.method === 'GET') return ocs(r, v, 200, { webhooks: files.listWebhooks(), deliveries: files.webhookDeliveries() });
      if (r.method === 'POST') {
        const f = await fields(r);
        const events = (f['events'] ?? '*').split(',').map((s) => s.trim()).filter(Boolean);
        const hook = files.addWebhook(f['url'] ?? '', events, f['secret']);
        return ocs(r, v, 200, hook);
      }
      if (r.method === 'DELETE') {
        const id = rest.split('/').pop() ?? '';
        return files.removeWebhook(id) ? ocs(r, v, 200, []) : ocs(r, v, 404, [], 'no such webhook');
      }
    }
    if (rest.startsWith('/apps/files_sharing/api/v1/sharees')) {
      const q = (r.url.searchParams.get('search') ?? '').toLowerCase();
      const ppl = files.people().filter((p) => p.id !== me.id && (p.id.toLowerCase().includes(q) || p.display.toLowerCase().includes(q))).slice(0, 25);
      return ocs(r, v, 200, { exact: { users: [], groups: [], remotes: [] }, users: ppl.map((p) => ({ label: p.display, value: { shareType: 0, shareWith: p.id } })), groups: [], remotes: [] });
    }
    return ocs(r, v, 404, [], 'no such endpoint');
  } catch (e) {
    const s = statusOf(e);
    return ocs(r, v, s.status === 405 ? 400 : s.status, [], s.message);
  }
}

async function userJson(files: Files, id: string) {
  const p = files.person(id);
  if (!p) throw new NotFound(id);
  const used = await files.used(id);
  const free = await files.free(id);
  return {
    enabled: !p.disabled,
    id: p.id,
    lastLogin: 0,
    backend: 'Database',
    subadmin: [],
    quota: { free: free ?? -3, used, total: p.quota ?? -3, relative: p.quota ? Math.round((used / p.quota) * 10000) / 100 : 0, quota: p.quota ?? -3 },
    email: p.email ?? null,
    'display-name': p.display,
    displayname: p.display,
    phone: '',
    address: '',
    website: '',
    twitter: '',
    groups: p.groups,
    language: 'en',
    locale: '',
    timezone: '',
    // The profile fields Nextcloud keeps for everyone; Files keeps none of them, so each is empty.
    additional_mail: [],
    additional_mailScope: [],
    addressScope: 'v2-local',
    avatarScope: 'v2-federated',
    biography: '',
    biographyScope: 'v2-local',
    bluesky: '',
    blueskyScope: 'v2-local',
    displaynameScope: 'v2-federated',
    emailScope: 'v2-federated',
    fediverse: '',
    fediverseScope: 'v2-local',
    headline: '',
    headlineScope: 'v2-local',
    manager: '',
    notify_email: null,
    organisation: '',
    organisationScope: 'v2-local',
    phoneScope: 'v2-local',
    profile_enabled: '1',
    profile_enabledScope: 'v2-local',
    pronouns: '',
    pronounsScope: 'v2-federated',
    role: '',
    roleScope: 'v2-local',
    twitterScope: 'v2-local',
    websiteScope: 'v2-local',
    // Sign-in times are not recorded, as lastLogin is not: 0 is Nextcloud's value for never.
    firstLoginTimestamp: 0,
    lastLoginTimestamp: 0,
    backendCapabilities: { setDisplayName: true, setPassword: true },
  };
}

async function provisioning(files: Files, r: Req, v: 1 | 2, rest: string): Promise<Reply> {
  const me = r.person!;
  const parts = rest.split('/').filter(Boolean).map(decodeURIComponent);
  const [id, action] = parts;
  if (!id) {
    if (!me.admin) return ocs(r, v, 403, [], 'only an admin manages people');
    if (r.method === 'GET') {
      const q = (r.url.searchParams.get('search') ?? '').toLowerCase();
      return ocs(r, v, 200, { users: files.people().filter((p) => p.id.toLowerCase().includes(q)).map((p) => p.id) });
    }
    if (r.method === 'POST') {
      const f = await fields(r);
      const p = await files.addPerson(f['userid'] ?? '', f['password'] ?? '', { ...(f['displayName'] ? { display: f['displayName'] } : {}), ...(f['email'] ? { email: f['email'] } : {}), ...(f['quota'] ? { quota: quotaBytes(f['quota']) } : {}), groups: Object.entries(f).filter(([k2]) => k2.startsWith('groups')).map(([, x]) => x) });
      return ocs(r, v, 200, { id: p.id });
    }
    return ocs(r, v, 405, [], 'not allowed');
  }
  if (id !== me.id && !me.admin && !(action === 'groups' && (me.groupAdmins ?? []).length > 0)) return ocs(r, v, 403, [], 'only an admin sees other people');
  if (!files.state.doc.people[id]) return ocs(r, v, 404, [], 'no such person');
  if (r.method === 'GET' && !action) return ocs(r, v, 200, await userJson(files, id));
  if (r.method === 'PUT' && !action) {
    const f = await fields(r);
    const key = f['key'];
    const value = f['value'] ?? '';
    if (key === 'password') {
      // An app password is one device's key; it must not be able to take the whole account.
      if (r.device !== undefined) return ocs(r, v, 403, [], 'sign in with your account password to change it');
      await files.setPassword(id, value);
    }
    else if (key === 'displayname' || key === 'display') files.updatePerson(id, { display: value });
    else if (key === 'email') files.updatePerson(id, { email: value });
    else if (key === 'quota') {
      if (!me.admin) return ocs(r, v, 403, [], 'only an admin sets quotas');
      files.updatePerson(id, { quota: quotaBytes(value) });
    } else return ocs(r, v, 400, [], `cannot change ${key ?? 'that'}`);
    return ocs(r, v, 200, []);
  }
  if (action === 'groups' && (r.method === 'POST' || r.method === 'DELETE')) {
    const g = (await fields(r))['groupid'];
    if (!g) return ocs(r, v, 400, [], 'name the group');
    if (!me.admin && !(me.groupAdmins ?? []).includes(g)) return ocs(r, v, 403, [], 'only an admin or group admin does that');
    const p = files.state.doc.people[id]!;
    files.updatePerson(id, { groups: r.method === 'POST' ? [...new Set([...p.groups, g])] : p.groups.filter((x) => x !== g) });
    return ocs(r, v, 200, []);
  }
  if (!me.admin) return ocs(r, v, 403, [], 'only an admin does that');
  if (r.method === 'DELETE' && !action) {
    if (id === me.id) return ocs(r, v, 400, [], 'you cannot remove yourself');
    await files.removePerson(id);
    return ocs(r, v, 200, []);
  }
  if (r.method === 'POST' && action === 'wipe') {
    // Nextcloud's provisioning call: every device of the person is told to erase itself when it next asks.
    await files.wipeAll(id);
    return ocs(r, v, 200, []);
  }
  if (r.method === 'PUT' && (action === 'disable' || action === 'enable')) {
    await files.setEnabled(id, action === 'enable');
    return ocs(r, v, 200, []);
  }
  if (r.method === 'POST' && action === 'rename') {
    const newId = ((await fields(r))['newid'] ?? '').trim();
    if (!newId) return ocs(r, v, 400, [], 'name the new login id');
    const renamed = files.renameLogin(id, newId);
    return ocs(r, v, 200, { id: renamed.id, display: renamed.display });
  }
  if (action === 'groupadmin' && (r.method === 'POST' || r.method === 'DELETE')) {
    const g = (await fields(r))['groupid'];
    if (!g) return ocs(r, v, 400, [], 'name the group');
    const p = files.state.doc.people[id]!;
    const cur = p.groupAdmins ?? [];
    files.updatePerson(id, { groupAdmins: r.method === 'POST' ? [...new Set([...cur, g])] : cur.filter((x) => x !== g) });
    return ocs(r, v, 200, []);
  }
  return ocs(r, v, 404, [], 'no such endpoint');
  return ocs(r, v, 404, [], 'no such endpoint');
}

/** "5 GB", "500 MB", "none", "default", or bytes. */
export function quotaBytes(s: string): number | null {
  const t = s.trim().toLowerCase();
  if (t === 'none' || t === 'default' || t === 'unlimited' || t === '') return null;
  const m = /^(\d+(?:\.\d+)?)\s*(b|kb|mb|gb|tb)?$/.exec(t);
  if (!m) throw new SyntaxError(`"${s}" is not a quota`);
  const mult = { b: 1, kb: 1024, mb: 1024 ** 2, gb: 1024 ** 3, tb: 1024 ** 4 }[m[2] ?? 'b']!;
  return Math.round(Number(m[1]) * mult);
}

/** Where an item sits in a person's own view: their own path, or under the name it is mounted at for them. */
async function viewPath(files: Files, viewer: string, node: Node): Promise<string> {
  const full = await files.tree.pathOf(node);
  if (node.owner === viewer) return full;
  for (const m of await files.mounts(viewer)) {
    const base = await files.tree.pathOf(m.node);
    if (full === base || full.startsWith(`${base}/`)) return `/${m.name}${full.slice(base.length)}`;
  }
  return `/${node.name}`;
}

/** Files' view of people and their files, as the ocs-share-api block asks for it. */
export function shareEnv(files: Files): Env {
  const target = async (node: Node, path: string): Promise<Target> => ({ id: node.id, kind: node.kind, path, owner: node.owner, mimetype: node.kind === 'folder' ? 'httpd/unix-directory' : (node.mime ?? mimeOf(node.name)), size: node.size, mtime: node.mtime, parent: node.parent });
  // An item whose owner is gone or disabled is not there to share, as its public links stop working too.
  const live = async (id: number) => {
    const n = await files.tree.get(id);
    return n && files.person(n.owner) ? n : undefined;
  };
  return {
    find: async (user, path) => {
      const p = path.normalize('NFC');
      const { node } = await files.resolve(user, p);
      return node && files.person(node.owner) ? target(node, p) : undefined;
    },
    byId: async (id, viewer) => {
      const n = await live(id);
      return n && target(n, viewer === undefined ? await files.tree.pathOf(n) : await viewPath(files, viewer, n));
    },
    permissionsOf: async (user, id) => {
      const n = await live(id);
      return n ? files.permsOn(user, n) : 0;
    },
    children: async (id) => {
      const n = await live(id);
      return n ? (await files.tree.list(n)).map((c) => c.id) : [];
    },
    userExists: async (id) => !!files.person(id),
    groupExists: async (id) => files.people().some((p) => !p.disabled && p.groups.includes(id)),
    groupsOf: async (id) => files.person(id)?.groups ?? [],
    displayName: async (id) => files.state.doc.people[id]?.display ?? id,
  };
}

/** The sharing API, answered by the ocs-share-api block for the signed-in person. */
async function shares(files: Files, r: Req, v: 1 | 2, rest: string, origin: string): Promise<Reply> {
  const rawBody = r.method === 'GET' || r.method === 'HEAD' ? undefined : await text(r);
  const params = rawBody ? new URLSearchParams(rawBody) : new URLSearchParams();
  const wantsFileDrop = r.method === 'POST' && (params.get('shareType') ?? '') === '3' && params.get('permissions') === '4';
  if (wantsFileDrop) params.set('permissions', '5');
  if (r.method === 'POST' && (params.get('shareType') ?? '') === '3') {
    if (files.enforceLinkPassword && !(params.get('password') ?? '').trim()) {
      return ocs(r, v, 400, [], 'Administrator policy requires a password on all public link shares');
    }
    if (files.maxLinkExpiryDays !== null) {
      const maxDate = new Date(files.now() + files.maxLinkExpiryDays * 86_400_000).toISOString().slice(0, 10);
      const given = (params.get('expireDate') ?? '').trim();
      if (!given || given > maxDate) params.set('expireDate', maxDate);
    }
  }
  const effectiveBody = rawBody !== undefined && (r.method === 'POST' || r.method === 'PUT') ? params.toString() : rawBody;
  const api = new OcsShares(files.grants, shareEnv(files), { baseUrl: origin, now: files.now });
  const out = await api.handle({
    method: r.method,
    path: `/ocs/v${v}.php${rest}`,
    query: Object.fromEntries(r.url.searchParams),
    ...(effectiveBody !== undefined ? { body: effectiveBody } : {}),
    headers: r.headers,
    user: r.person!.id,
  });
  if (out.status === 200 && typeof out.body === 'string' && out.body.trim().startsWith('{')) {
    try {
      const parsed = JSON.parse(out.body) as { ocs: { meta: unknown; data: Record<string, unknown> | Record<string, unknown>[] } };
      const hideParam = params.get('hideDownload');
      const setHide = hideParam === 'true' || hideParam === '1' ? true : hideParam === 'false' || hideParam === '0' ? false : undefined;
      const patchShare = (item: Record<string, unknown>) => {
        item['has_preview'] = true;
        const sid = Number(item['id']);
        if (Number.isFinite(sid)) {
          if (wantsFileDrop) files.setFileDrop(sid, true);
          if ((r.method === 'POST' || r.method === 'PUT') && setHide !== undefined) files.setHideDownload(sid, setHide);
          item['hide_download'] = files.isHideDownload(sid) ? 1 : 0;
        }
      };
      if (Array.isArray(parsed.ocs.data)) {
        for (const item of parsed.ocs.data) patchShare(item);
      } else if (parsed.ocs.data && typeof parsed.ocs.data === 'object') {
        patchShare(parsed.ocs.data);
        if (r.method === 'POST' && parsed.ocs.data['path']) {
          files.recordActivity(r.person!.id, r.person!.id, 'share.created', String(parsed.ocs.data['path']), `shareType=${String(parsed.ocs.data['share_type'])}`);
          void files.emitWebhook('share.created', { owner: r.person!.id, path: parsed.ocs.data['path'], shareType: parsed.ocs.data['share_type'] });
        }
      }
      return { ...out, body: JSON.stringify(parsed) };
    } catch { /* fall back to raw body */ }
  }
  if (typeof out.body === 'string' && out.body.includes('<has_preview>0</has_preview>')) {
    return { ...out, body: out.body.replaceAll('<has_preview>0</has_preview>', '<has_preview>1</has_preview>') };
  }
  return out;
}
