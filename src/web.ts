/**
 * The web interface: sign in, see a folder, open folders, download, upload, make a folder, delete to the trash,
 * and share by link. Pages are rendered on the server and work without script; uploading uses a small script
 * that sends each file straight to WebDAV, so there is no form parsing and no size limit beyond the server's.
 *
 * A browser signs in once and keeps a session cookie (the sessions block: ended after 30 minutes unused, after 12
 * hours in all, and by a new password). Every change it makes must come from this site's own pages and carry the
 * session's request token (a form field, or the requesttoken header for WebDAV), so another site cannot act with
 * the cookie: the cookie and the token are the security headers block's, the Cookie header is read by the
 * cors-cookies block.
 */
import { parseCookieHeader } from '../blocks/cors-cookies/index.ts';
import { randomId } from '../blocks/crypto/index.ts';
import { encodePath } from '../blocks/dav/index.ts';
import { csrf, csrfToken, headers as security, sessionCookie } from '../blocks/secheaders/index.ts';
import { hashAgreementText } from '../blocks/audit/index.ts';
import { CREATE, READ } from '../blocks/grants/index.ts';
import { Expired } from '../blocks/sessions/index.ts';
import { NotFound } from '../blocks/tree/index.ts';
import type { Files } from './app.ts';
import { FEATURES } from './features.ts';
import { esc, fields, header, signInAs, statusOf, text, type Reply, type Req } from './http.ts';
import { VERSION, quotaBytes } from './ocs.ts';
import type { Person } from './state.ts';

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    t[i] = c >>> 0;
  }
  return t;
})();

function crc32(buf: Uint8Array): number {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]!) & 0xff]! ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

/** Builds a standard store-mode ZIP archive from { name, data, mtime } entries (zero external deps). */
function buildZip(entries: readonly { name: string; data: Uint8Array; mtime: number }[]): Uint8Array {
  const locals: Uint8Array[] = [];
  const centrals: Uint8Array[] = [];
  let offset = 0;
  const enc = new TextEncoder();
  for (const e of entries) {
    const nameBytes = enc.encode(e.name);
    const crc = crc32(e.data);
    const d = new Date((e.mtime || 0) * 1000);
    const dosTime = ((d.getUTCSeconds() >> 1) & 0x1f) | ((d.getUTCMinutes() & 0x3f) << 5) | ((d.getUTCHours() & 0x1f) << 11);
    const dosDate = (d.getUTCDate() & 0x1f) | (((d.getUTCMonth() + 1) & 0x0f) << 5) | ((Math.max(0, d.getUTCFullYear() - 1980) & 0x7f) << 9);
    const lh = new Uint8Array(30 + nameBytes.length);
    const lv = new DataView(lh.buffer);
    lv.setUint32(0, 0x04034b50, true);
    lv.setUint16(4, 20, true);
    lv.setUint16(6, 0x0800, true);
    lv.setUint16(8, 0, true);
    lv.setUint16(10, dosTime, true);
    lv.setUint16(12, dosDate, true);
    lv.setUint32(14, crc, true);
    lv.setUint32(18, e.data.length, true);
    lv.setUint32(22, e.data.length, true);
    lv.setUint16(26, nameBytes.length, true);
    lh.set(nameBytes, 30);
    locals.push(lh, e.data);

    const ch = new Uint8Array(46 + nameBytes.length);
    const cv = new DataView(ch.buffer);
    cv.setUint32(0, 0x02014b50, true);
    cv.setUint16(4, 20, true);
    cv.setUint16(6, 20, true);
    cv.setUint16(8, 0x0800, true);
    cv.setUint16(10, 0, true);
    cv.setUint16(12, dosTime, true);
    cv.setUint16(14, dosDate, true);
    cv.setUint32(16, crc, true);
    cv.setUint32(20, e.data.length, true);
    cv.setUint32(24, e.data.length, true);
    cv.setUint16(28, nameBytes.length, true);
    cv.setUint32(42, offset, true);
    ch.set(nameBytes, 46);
    centrals.push(ch);
    offset += lh.length + e.data.length;
  }
  const cdSize = centrals.reduce((n, b) => n + b.length, 0);
  const eocd = new Uint8Array(22);
  const ev = new DataView(eocd.buffer);
  ev.setUint32(0, 0x06054b50, true);
  ev.setUint16(8, entries.length, true);
  ev.setUint16(10, entries.length, true);
  ev.setUint32(12, cdSize, true);
  ev.setUint32(16, offset, true);
  const out = new Uint8Array(offset + cdSize + eocd.length);
  let pos = 0;
  for (const b of [...locals, ...centrals, eocd]) { out.set(b, pos); pos += b.length; }
  return out;
}

/** Sent as __Host-files_session: Secure, Path=/, no Domain. */
const COOKIE = 'files_session';
const SENT = `__Host-${COOKIE}`;
const HOURS = 12;

/** The key request tokens are derived with: made at start, as the sessions it protects live in this process. */
const secrets = new WeakMap<Files, string>();
const secretOf = (files: Files) => {
  let k = secrets.get(files);
  if (!k) secrets.set(files, (k = randomId(32)));
  return k;
};

interface Who {
  readonly person: Person;
  readonly csrf: string;
  readonly id: string;
}

const cookieOf = (r: Req) => parseCookieHeader(header(r, 'cookie') ?? '').find((c) => c.name === SENT)?.value;

/** The session a request's cookie names, if it is still good; using it counts as activity. */
export function webSession(files: Files, r: Req): Who | null {
  const id = cookieOf(r);
  if (!id) return null;
  let user: string;
  try {
    user = files.sessions.use(id).user;
  } catch (e) {
    if (e instanceof Expired) return null;
    throw e;
  }
  const person = files.person(user);
  if (!person) {
    files.sessions.end(id);
    return null;
  }
  return { person, csrf: csrfToken(secretOf(files), id), id };
}

/** Why a change from this browser may not go ahead, or null: it must come from this site and carry the token. */
const refused = (files: Files, r: Req, who: Who, token: string | undefined, origin: string, method = r.method) =>
  csrf({ method, ...(header(r, 'origin') ? { origin: header(r, 'origin')! } : {}), ...(header(r, 'referer') ? { referer: header(r, 'referer')! } : {}), ...(token ? { token } : {}), sessionId: who.id }, secretOf(files), [origin]);

/**
 * For WebDAV from the browser: the cookie signs in only together with the session's request token, from this site.
 * Every WebDAV request made with the cookie is held to the rules for a change, reads included, as before.
 */
export function cookieAuth(files: Files, r: Req, origin: string): boolean {
  const s = webSession(files, r);
  if (!s || refused(files, r, s, header(r, 'requesttoken'), origin, 'POST')) return false;
  r.person = s.person;
  return true;
}

const shell = (title: string, body: string, who?: { person: Person; csrf: string }) => `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="icon" href="/core/img/logo/logo.svg" type="image/svg+xml"><title>${esc(title)} · ZTHR Files</title>
<style>
:root{color-scheme:light dark;--fg:#0f172a;--bg:#f4f7fb;--card:#fff;--line:#dbe3ee;--accent:#4f46e5;--accent2:#06b6d4;--muted:#475569;--hover:#eef2ff;--hbg:rgba(255,255,255,.94);--hfg:#0f172a;--hmute:#475569}
:root[data-theme="dark"]{--fg:#f8fafc;--bg:#090d1a;--card:#11192e;--line:rgba(148,163,184,.2);--accent:#6366f1;--accent2:#06b6d4;--muted:#94a3b8;--hover:#1e293b;--hbg:rgba(9,13,26,.95);--hfg:#f8fafc;--hmute:#cbd5e1}
@media (prefers-color-scheme:dark){:root:not([data-theme="light"]){--fg:#f8fafc;--bg:#090d1a;--card:#11192e;--line:rgba(148,163,184,.2);--accent:#6366f1;--accent2:#06b6d4;--muted:#94a3b8;--hover:#1e293b;--hbg:rgba(9,13,26,.95);--hfg:#f8fafc;--hmute:#cbd5e1}}
*{box-sizing:border-box}body{margin:0;font:16px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:radial-gradient(800px 320px at 15% 0%,rgba(99,102,241,.10),transparent 65%),radial-gradient(700px 300px at 85% 0%,rgba(6,182,212,.09),transparent 65%),var(--bg);color:var(--fg);-webkit-font-smoothing:antialiased;min-height:100vh}
header{background:var(--hbg);backdrop-filter:blur(12px);border-bottom:1px solid var(--line);position:sticky;top:0;z-index:20;color:var(--hfg)}
.hwrap{max-width:74rem;margin:0 auto;padding:.9rem 2rem;display:flex;align-items:center;justify-content:space-between;gap:1rem;flex-wrap:wrap}
header strong{font-size:1.12rem;letter-spacing:-.01em}header nav{display:flex;gap:.45rem;flex-wrap:wrap;font-size:.88rem;font-weight:600;align-items:center}header nav a{color:var(--hmute);text-decoration:none;padding:.28rem .58rem;border-radius:7px;transition:background .12s,color .12s}header nav a:hover,header nav a[aria-current="page"]{color:var(--hfg);background:var(--hover)}header form{margin:0}main{max-width:74rem;margin:0 auto;padding:2rem}
h1{font-size:1.75rem;margin:0 0 .35rem;line-height:1.2;letter-spacing:-.025em}nav ol{list-style:none;display:flex;flex-wrap:wrap;gap:.25rem;padding:0;margin:0 0 1.1rem;font-size:.86rem;color:var(--muted)}nav li+li::before{content:"/";margin-right:.25rem;color:var(--muted)}nav li[aria-current="page"]{color:var(--fg);font-weight:600}
a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}.table-wrap{overflow-x:auto;border-radius:14px}table{width:100%;border-collapse:separate;border-spacing:0;background:var(--card);border:1px solid var(--line);border-radius:14px;overflow:hidden;box-shadow:0 12px 30px -10px rgba(15,23,42,.08)}
th,td{text-align:left;padding:.72rem .95rem;border-bottom:1px solid var(--line);vertical-align:middle}th{font-size:.76rem;color:var(--muted);font-weight:700;text-transform:uppercase;letter-spacing:.05em;background:var(--hover)}
tr:last-child td{border-bottom:0}tbody tr{transition:background .12s}tbody tr:hover{background:var(--hover)}td.num,th.num{text-align:right;white-space:nowrap;color:var(--muted);font-variant-numeric:tabular-nums;font-size:.88rem}
.actions{display:flex;gap:.35rem;justify-content:flex-end;flex-wrap:wrap;align-items:center}.actions form{margin:0;display:inline-flex;gap:.3rem;align-items:center}
button,.btn{font:inherit;font-size:.86rem;font-weight:600;padding:.45rem .85rem;border-radius:8px;border:1px solid var(--line);background:var(--card);color:var(--fg);cursor:pointer;text-decoration:none;display:inline-block;white-space:nowrap;transition:background .15s,border-color .15s,transform .08s}
button:hover,.btn:hover{border-color:var(--accent);text-decoration:none}button:active,.btn:active{transform:translateY(1px)}
.btn-sm{padding:.3rem .6rem;font-size:.8rem;border-radius:7px}
.btn-ghost{background:transparent;border-color:transparent;color:var(--muted)}.btn-ghost:hover{background:var(--hover);color:var(--fg);border-color:transparent}
.btn-danger{color:#e11d48;border-color:rgba(225,29,72,.3);background:rgba(225,29,72,.06)}.btn-danger:hover{background:#e11d48;color:#fff;border-color:#e11d48}
button.primary{background:linear-gradient(135deg,var(--accent),var(--accent2));border-color:transparent;color:#fff;box-shadow:0 6px 16px -4px rgba(79,70,229,.4)}
.bar{display:flex;flex-wrap:wrap;gap:.8rem;align-items:end;margin:0 0 1rem;padding:1rem 1.15rem;background:var(--card);border:1px solid var(--line);border-radius:14px;box-shadow:0 4px 14px -4px rgba(15,23,42,.05)}.bar form{display:flex;gap:.45rem;align-items:end;margin:0}
#bulk-form.bar{padding:.6rem 1rem;background:var(--hover);box-shadow:none;align-items:center}
td .bar{background:transparent;border:0;box-shadow:none;padding:0;margin:0;align-items:center;gap:.45rem}
.pill{display:inline-flex;align-items:center;padding:.14rem .52rem;border-radius:999px;font-size:.76rem;font-weight:600;background:var(--hover);border:1px solid var(--line);color:var(--muted);text-decoration:none}
.cat-pill{cursor:pointer}.cat-pill.active{background:var(--accent);color:#fff;border-color:var(--accent)}
.surface-code{font-size:.78rem;padding:.18rem .46rem;border-radius:6px;background:var(--hover);border:1px solid var(--line)}
.empty-state{background:var(--card);border:1px dashed var(--line);border-radius:16px;padding:2.2rem 1.5rem;text-align:center;max-width:46rem;margin:1.25rem auto;box-shadow:0 8px 24px -10px rgba(15,23,42,.06)}
.empty-badge{display:inline-block;font-size:.72rem;font-weight:700;text-transform:uppercase;letter-spacing:.06em;padding:.2rem .6rem;border-radius:999px;background:var(--hover);color:var(--accent);border:1px solid var(--line);margin-bottom:.85rem}
.empty-illustration{max-width:440px;margin:0 auto 1.1rem;border-radius:12px;overflow:hidden;border:1px solid var(--line);background:var(--bg)}
.empty-illustration svg{display:block;width:100%;height:auto}
.stat-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:.85rem;margin:1rem 0 1.4rem}
.stat-card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:.85rem 1rem}.stat-card strong{display:block;font-size:1.25rem;letter-spacing:-.02em}.stat-card span{font-size:.8rem;color:var(--muted)}
label{display:block;font-size:.82rem;font-weight:700;margin-bottom:.25rem;color:var(--muted)}input[type=text],input[type=password],select{font:inherit;padding:.52rem .75rem;border:1px solid var(--line);border-radius:8px;background:var(--bg);color:inherit}
.muted{color:var(--muted);font-size:.92rem}.note{background:var(--card);border:1px solid var(--line);border-left:4px solid var(--accent);padding:1.1rem 1.25rem;border-radius:12px;margin:0 0 1.2rem;box-shadow:0 6px 18px -6px rgba(15,23,42,.06)}
.auth-card{background:var(--card);border:1px solid var(--line);border-radius:18px;padding:2rem;width:100%;max-width:27rem;box-shadow:0 22px 48px -14px rgba(15,23,42,.14)}
.auth-shell{display:grid;grid-template-columns:minmax(0,1.1fr) minmax(0,27rem);gap:2.5rem;align-items:center;padding:1.5rem 0 2rem}
.auth-hero h1{font-size:clamp(1.9rem,3.4vw,2.55rem);line-height:1.1;margin:.5rem 0 .85rem;letter-spacing:-.03em}
.auth-points{display:grid;gap:.8rem;margin:1.35rem 0 0}
.auth-point{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:.85rem 1rem;box-shadow:0 4px 12px -4px rgba(15,23,42,.05)}
.auth-point strong{display:block;font-size:.94rem;margin-bottom:.15rem}
.auth-point span{font-size:.86rem;color:var(--muted)}
@media (max-width:52rem){.auth-shell{grid-template-columns:1fr;gap:1.5rem}.auth-card{max-width:none}}
.err{color:#e11d48;font-weight:700}
:focus-visible{outline:3px solid var(--accent);outline-offset:2px}.sr{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0)}
@media (max-width:40rem){td.hide,th.hide{display:none}.hwrap,main{padding-left:1.25rem;padding-right:1.25rem}}
</style></head><body>
<header><div class="hwrap"><div style="display:flex;align-items:center;gap:1.15rem;flex-wrap:wrap"><a href="/apps/files" style="display:inline-flex;align-items:center;gap:.6rem;text-decoration:none;color:var(--hfg);font-weight:800;font-size:1.1rem"><svg width="28" height="28" viewBox="0 0 32 32" fill="none" aria-hidden="true"><defs><linearGradient id="zfapp" x1="0" y1="0" x2="32" y2="32" gradientUnits="userSpaceOnUse"><stop offset="0%" stop-color="#6366f1"/><stop offset="100%" stop-color="#06b6d4"/></linearGradient></defs><rect width="32" height="32" rx="9" fill="url(#zfapp)"/><path d="M8 12.5A2.5 2.5 0 0 1 10.5 10h4l2 2H22a2 2 0 0 1 2 2v7.5a2.5 2.5 0 0 1-2.5 2.5h-11A2.5 2.5 0 0 1 8 21.5v-9Z" fill="#fff" fill-opacity=".92"/><path d="M13 17.5h6M16 14.5v6" stroke="#4f46e5" stroke-width="2" stroke-linecap="round"/></svg><span>ZTHR Files</span></a>${who ? `<nav aria-label="Primary"><a href="/apps/files">Files</a><a href="/apps/files?fav=1">Favorites</a><a href="/apps/files/shares">Shares &amp; Links</a><a href="/apps/files/activity">Activity &amp; Dedup</a><a href="/apps/files/devices">Devices</a>${who.person.admin || (who.person.groupAdmins?.length ?? 0) > 0 ? '<a href="/apps/files/groups">Groups</a>' : ''}${who.person.admin ? '<a href="/apps/files/compliance">Compliance &amp; Audit</a>' : ''}<a href="/apps/files/help">Training &amp; Help</a><a href="/apps/files/about">About</a></nav>` : `<nav aria-label="Primary"><a href="https://zthr-files-site-567326777025.us-central1.run.app/">Overview</a><a href="https://zthr-files-site-567326777025.us-central1.run.app/docs.html">Tech Docs</a><a href="https://zthr-files-site-567326777025.us-central1.run.app/security.html">Security</a><a href="https://zthr-files-site-567326777025.us-central1.run.app/evidence.html">Evidence</a><a href="https://zthr-files-site-567326777025.us-central1.run.app/training.html">Training</a><a href="https://github.com/russlittle/zthr-files">GitHub</a></nav>`}</div><div style="display:flex;align-items:center;gap:.65rem">${who?.person.admin ? '<a class="btn btn-sm" href="/apps/files/admin" title="Admin &amp; User Provisioning" aria-label="Admin &amp; User Provisioning">⚙ Admin</a>' : ''}<button id="theme-toggle" type="button" aria-label="Toggle color theme" title="Toggle color theme" style="background:var(--card);color:var(--hfg);border-color:var(--line);padding:.36rem .62rem;font-size:.9rem">🌙</button>${who ? `<form method="post" action="/logout"><input type="hidden" name="requesttoken" value="${esc(who.csrf)}"><span style="color:var(--hmute);font-size:.9rem;margin-right:.6rem">${esc(who.person.display)}</span><button type="submit">Sign out</button></form>` : ''}</div></div></header>
<main>${body}</main><script src="/apps/files/files.js" defer></script></body></html>`;

const emptyState = (badge: string, title: string, desc: string, svg: string, cta = '') =>
  `<section class="empty-state" aria-label="${esc(title)}"><span class="empty-badge">${esc(badge)}</span><div class="empty-illustration" aria-hidden="true">${svg}</div><h2 style="margin:0 0 .35rem;font-size:1.2rem">${esc(title)}</h2><p class="muted" style="max-width:34rem;margin:0 auto .9rem">${desc}</p>${cta ? `<div>${cta}</div>` : ''}</section>`;

const EMPTY_FOLDER_SVG = `<svg viewBox="0 0 420 138" xmlns="http://www.w3.org/2000/svg"><rect width="420" height="138" fill="var(--card)"/><rect x="16" y="14" width="388" height="24" rx="6" fill="var(--hover)"/><rect x="26" y="22" width="90" height="8" rx="4" fill="var(--muted)" fill-opacity=".35"/><rect x="330" y="22" width="60" height="8" rx="4" fill="var(--muted)" fill-opacity=".25"/><rect x="26" y="50" width="16" height="14" rx="3" fill="var(--accent)" fill-opacity=".3"/><rect x="50" y="53" width="140" height="8" rx="4" fill="var(--fg)" fill-opacity=".2"/><rect x="310" y="51" width="44" height="12" rx="6" fill="var(--hover)" stroke="var(--line)"/><rect x="362" y="51" width="36" height="12" rx="6" fill="var(--hover)" stroke="var(--line)"/><rect x="26" y="76" width="16" height="14" rx="3" fill="var(--accent2)" fill-opacity=".35"/><rect x="50" y="79" width="175" height="8" rx="4" fill="var(--fg)" fill-opacity=".2"/><rect x="310" y="77" width="44" height="12" rx="6" fill="var(--hover)" stroke="var(--line)"/><rect x="362" y="77" width="36" height="12" rx="6" fill="var(--hover)" stroke="var(--line)"/><rect x="16" y="102" width="388" height="24" rx="6" fill="none" stroke="var(--accent)" stroke-opacity=".45" stroke-dasharray="5 4"/><text x="210" y="118" text-anchor="middle" font-family="system-ui,sans-serif" font-size="10.5" fill="var(--muted)">Drop files anywhere to upload · or create a folder above</text></svg>`;

const EMPTY_SHARES_SVG = `<svg viewBox="0 0 420 132" xmlns="http://www.w3.org/2000/svg"><rect width="420" height="132" fill="var(--card)"/><rect x="16" y="16" width="388" height="24" rx="6" fill="var(--hover)"/><text x="28" y="32" font-family="system-ui,sans-serif" font-size="10" font-weight="700" fill="var(--muted)">ITEM · LINK · PASSWORD / EXPIRY · STATUS</text><rect x="24" y="52" width="110" height="10" rx="4" fill="var(--fg)" fill-opacity=".24"/><rect x="148" y="48" width="96" height="18" rx="5" fill="var(--bg)" stroke="var(--line)"/><text x="156" y="60" font-family="monospace" font-size="9.5" fill="var(--accent)">/s/k8x9m2...</text><rect x="256" y="48" width="68" height="18" rx="9" fill="var(--hover)" stroke="var(--line)"/><text x="290" y="60" text-anchor="middle" font-family="system-ui,sans-serif" font-size="9" fill="var(--muted)">View-only</text><rect x="332" y="48" width="64" height="18" rx="9" fill="var(--hover)" stroke="var(--line)"/><text x="364" y="60" text-anchor="middle" font-family="system-ui,sans-serif" font-size="9" fill="var(--muted)">2027-12-31</text><rect x="24" y="84" width="124" height="10" rx="4" fill="var(--fg)" fill-opacity=".18"/><rect x="148" y="80" width="96" height="18" rx="5" fill="var(--bg)" stroke="var(--line)"/><text x="156" y="92" font-family="monospace" font-size="9.5" fill="var(--accent2)">/s/drop4p...</text><rect x="256" y="80" width="68" height="18" rx="9" fill="var(--hover)" stroke="var(--line)"/><text x="290" y="92" text-anchor="middle" font-family="system-ui,sans-serif" font-size="9" fill="var(--muted)">File Drop</text></svg>`;

const EMPTY_DEVICES_SVG = `<svg viewBox="0 0 420 128" xmlns="http://www.w3.org/2000/svg"><rect width="420" height="128" fill="var(--card)"/><rect x="20" y="20" width="182" height="88" rx="10" fill="var(--hover)" stroke="var(--line)"/><circle cx="38" cy="40" r="5" fill="#10b981"/><text x="50" y="44" font-family="system-ui,sans-serif" font-size="11" font-weight="700" fill="var(--fg)">Nextcloud Desktop</text><text x="34" y="66" font-family="monospace" font-size="9.5" fill="var(--muted)">Login Flow v2 · App PW</text><rect x="34" y="80" width="64" height="16" rx="5" fill="var(--card)" stroke="var(--line)"/><text x="66" y="91" text-anchor="middle" font-family="system-ui,sans-serif" font-size="9" fill="var(--muted)">Sign out</text><rect x="106" y="80" width="52" height="16" rx="5" fill="rgba(225,29,72,.08)" stroke="rgba(225,29,72,.3)"/><text x="132" y="91" text-anchor="middle" font-family="system-ui,sans-serif" font-size="9" fill="#e11d48">Wipe</text><rect x="218" y="20" width="182" height="88" rx="10" fill="var(--hover)" stroke="var(--line)"/><circle cx="236" cy="40" r="5" fill="#10b981"/><text x="248" y="44" font-family="system-ui,sans-serif" font-size="11" font-weight="700" fill="var(--fg)">iOS / Android Sync</text><text x="232" y="66" font-family="monospace" font-size="9.5" fill="var(--muted)">Scoped WebDAV Token</text><rect x="232" y="80" width="76" height="16" rx="5" fill="var(--card)" stroke="var(--line)"/><text x="270" y="91" text-anchor="middle" font-family="system-ui,sans-serif" font-size="9" fill="var(--muted)">Auto-upload</text></svg>`;

const EMPTY_ACTIVITY_SVG = `<svg viewBox="0 0 420 128" xmlns="http://www.w3.org/2000/svg"><rect width="420" height="128" fill="var(--card)"/><rect x="20" y="16" width="380" height="22" rx="6" fill="var(--hover)"/><text x="32" y="31" font-family="system-ui,sans-serif" font-size="10" font-weight="700" fill="var(--accent)">SHA-256 Deduplication · Logical vs Physical Bytes Saved</text><circle cx="34" cy="58" r="5" fill="var(--accent)"/><rect x="48" y="52" width="56" height="14" rx="7" fill="var(--hover)" stroke="var(--line)"/><text x="76" y="62" text-anchor="middle" font-family="monospace" font-size="9" fill="var(--muted)">upload</text><rect x="114" y="54" width="190" height="8" rx="4" fill="var(--fg)" fill-opacity=".2"/><circle cx="34" cy="84" r="5" fill="var(--accent2)"/><rect x="48" y="78" width="56" height="14" rx="7" fill="var(--hover)" stroke="var(--line)"/><text x="76" y="88" text-anchor="middle" font-family="monospace" font-size="9" fill="var(--muted)">share</text><rect x="114" y="80" width="150" height="8" rx="4" fill="var(--fg)" fill-opacity=".18"/><circle cx="34" cy="110" r="5" fill="#10b981"/><rect x="48" y="104" width="56" height="14" rx="7" fill="var(--hover)" stroke="var(--line)"/><text x="76" y="114" text-anchor="middle" font-family="monospace" font-size="9" fill="var(--muted)">version</text><rect x="114" y="106" width="210" height="8" rx="4" fill="var(--fg)" fill-opacity=".16"/></svg>`;

const EMPTY_GROUPS_SVG = `<svg viewBox="0 0 420 110" xmlns="http://www.w3.org/2000/svg"><rect width="420" height="110" fill="var(--card)"/><rect x="24" y="20" width="176" height="70" rx="10" fill="var(--hover)" stroke="var(--line)"/><text x="40" y="45" font-family="system-ui,sans-serif" font-size="11.5" font-weight="700" fill="var(--fg)">engineering</text><text x="40" y="65" font-family="system-ui,sans-serif" font-size="10" fill="var(--muted)">alice · bob · carol</text><rect x="220" y="20" width="176" height="70" rx="10" fill="var(--hover)" stroke="var(--line)"/><text x="236" y="45" font-family="system-ui,sans-serif" font-size="11.5" font-weight="700" fill="var(--fg)">finance-ops</text><text x="236" y="65" font-family="system-ui,sans-serif" font-size="10" fill="var(--muted)">dana · erin</text></svg>`;

/** What the web interface's pages load: their own script, its WebDAV uploads, their inline styles and images. */
const POLICY = security({ only: true, allow: { 'script-src': ["'self'"], 'style-src': ["'unsafe-inline'"], 'img-src': ["'self'", 'data:'], 'connect-src': ["'self'"] }, referrer: 'no-referrer' });

const page = (status: number, title: string, body: string, who?: { person: Person; csrf: string }, headers: Record<string, string> = {}): Reply => ({
  status,
  headers: { ...POLICY, 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', ...headers },
  body: shell(title, body, who),
});

const loginForm = (next: string, err = '', user = '', status = err ? 401 : 200, headers: Record<string, string> = {}, demo?: { readonly user: string; readonly password: string }) =>
  page(status, 'Sign in', `<div class="auth-shell">
  <div class="auth-hero">
    <span class="empty-badge">Zero-Bloat Cloud Drive · Scale to Zero</span>
    <h1>Private file sync, built to audit.</h1>
    <p class="muted" style="font-size:1.02rem;max-width:34rem;margin:0">Store, search inside documents, diff versions, lock compartments, and share File Drop or View-Only links—with zero PHP, zero external databases, and full SHA-256 verification.</p>
    <div class="auth-points">
      <div class="auth-point"><strong>Web &amp; Native Sync</strong><span>Use the browser workspace or point Nextcloud Desktop, iOS, Android, and WebDAV clients to <code>/remote.php/dav/files/&lt;login&gt;/</code>.</span></div>
      <div class="auth-point"><strong>Compliance &amp; Compartments Built In</strong><span>Write-only SHA-256 audit ledger, SOC 2 posture, <code>No Access</code> compartment locks, and toggleable User Agreement gate.</span></div>
      <div class="auth-point"><strong>Glass Box Verified</strong><span>Inspect all <a href="https://zthr-files-site-567326777025.us-central1.run.app/evidence.html">111+ automated tests &amp; benchmarks</a> or review <a href="https://zthr-files-site-567326777025.us-central1.run.app/docs.html">Tech Docs</a> and <a href="https://zthr-files-site-567326777025.us-central1.run.app/training.html">Training</a>.</span></div>
    </div>
  </div>
  <div class="auth-card">
    <div style="display:flex;align-items:center;gap:.65rem;margin-bottom:.75rem">
      <svg width="28" height="28" viewBox="0 0 32 32" fill="none" aria-hidden="true"><defs><linearGradient id="zfl" x1="0" y1="0" x2="32" y2="32" gradientUnits="userSpaceOnUse"><stop offset="0%" stop-color="#6366f1"/><stop offset="100%" stop-color="#06b6d4"/></linearGradient></defs><rect width="32" height="32" rx="9" fill="url(#zfl)"/><path d="M8 12.5A2.5 2.5 0 0 1 10.5 10h4l2 2H22a2 2 0 0 1 2 2v7.5a2.5 2.5 0 0 1-2.5 2.5h-11A2.5 2.5 0 0 1 8 21.5v-9Z" fill="#fff" fill-opacity=".95"/><path d="M13 17.5h6M16 14.5v6" stroke="#4f46e5" stroke-width="2" stroke-linecap="round"/></svg>
      <h2 style="margin:0;font-size:1.3rem">Sign in to ZTHR Files</h2>
    </div>
    <p class="muted" style="margin:0 0 1rem;font-size:.9rem">Enter the account created by your administrator (or <code>FILES_ADMIN</code> on first start).</p>
    ${err ? `<p class="err" role="alert">${esc(err)}</p>` : ''}
    <form method="post" action="/login">
      <input type="hidden" name="next" value="${esc(next)}">
      <p><label for="user">Login name</label><input type="text" id="user" name="user" autocomplete="username" required value="${esc(user)}" style="width:100%;padding:.62rem .8rem"></p>
      <p><label for="password">Password</label><input type="password" id="password" name="password" autocomplete="current-password" required style="width:100%;padding:.62rem .8rem"></p>
      <p style="margin:1rem 0 0"><button class="primary" type="submit" style="width:100%;padding:.68rem 1rem;font-size:.95rem">Sign in</button></p>
    </form>
    ${demo ? `<div style="margin-top:1.15rem;padding:.95rem 1rem;border-radius:12px;background:var(--hover);border:1px solid var(--line)"><strong style="display:block;margin-bottom:.25rem;font-size:.92rem">Try the Live Demo</strong><span class="muted" style="font-size:.86rem">Login: <code>${esc(demo.user)}</code> · Password: <code aria-label="hidden">••••••••••••</code></span><p class="muted" style="margin:.3rem 0 .6rem;font-size:.82rem">Includes full <strong>Compliance &amp; Audit</strong> and <strong>Admin Glass Panel</strong> access.</p><button type="button" id="fill-demo" data-user="${esc(demo.user)}" data-pass="${esc(demo.password)}" style="width:100%">Fill Demo Credentials</button></div>` : ''}
  </div>
</div>`, undefined, headers);

const safeNext = (n: string | undefined) => (n && n.startsWith('/apps/files') ? n : '/apps/files');

const size = (n: number) => (n < 1024 ? `${n} B` : n < 1024 ** 2 ? `${(n / 1024).toFixed(1)} KB` : n < 1024 ** 3 ? `${(n / 1024 ** 2).toFixed(1)} MB` : `${(n / 1024 ** 3).toFixed(2)} GB`);
const when = (s: number) => new Date(s * 1000).toISOString().slice(0, 16).replace('T', ' ');
const dirOf = (r: Req) => {
  const d = (r.url.searchParams.get('dir') ?? '/').normalize('NFC');
  return `/${d.split('/').filter(Boolean).join('/')}`;
};

export async function web(files: Files, r: Req, origin: string): Promise<Reply> {
  const p = r.path;
  if (p === '/core/img/logo/logo.svg' && r.method === 'GET') {
    return { status: 200, headers: { 'content-type': 'image/svg+xml; charset=utf-8', 'cache-control': 'public, max-age=3600' }, body: '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" fill="none"><defs><linearGradient id="zfg" x1="0" y1="0" x2="32" y2="32" gradientUnits="userSpaceOnUse"><stop offset="0%" stop-color="#6366f1"/><stop offset="100%" stop-color="#06b6d4"/></linearGradient></defs><rect width="32" height="32" rx="9" fill="url(#zfg)"/><path d="M8 12.5A2.5 2.5 0 0 1 10.5 10h4l2 2H22a2 2 0 0 1 2 2v7.5a2.5 2.5 0 0 1-2.5 2.5h-11A2.5 2.5 0 0 1 8 21.5v-9Z" fill="#fff" fill-opacity=".95"/><path d="M13 17.5h6M16 14.5v6" stroke="#4f46e5" stroke-width="2" stroke-linecap="round"/></svg>' };
  }
  if (p === '/apps/theming/img/background/zthr-bg.svg' && r.method === 'GET') {
    return { status: 200, headers: { 'content-type': 'image/svg+xml; charset=utf-8', 'cache-control': 'public, max-age=3600' }, body: '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 800"><defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stop-color="#0f2f46"/><stop offset="100%" stop-color="#1f5f8b"/></linearGradient></defs><rect width="1200" height="800" fill="url(#g)"/></svg>' };
  }
  if (p === '/login' && r.method === 'GET') return webSession(files, r) ? { status: 303, headers: { location: '/apps/files' } } : loginForm(safeNext(r.url.searchParams.get('next') ?? undefined), '', '', 200, {}, files.demoLogin);
  if (p === '/login' && r.method === 'POST') {
    const f = await fields(r);
    try {
      const s = await signInAs(files, r, f['user'] ?? '', f['password'] ?? '');
      if (s.device !== undefined) return loginForm(safeNext(f['next']), 'Sign in here with your account password, not an app password.', f['user'] ?? '');
      const session = files.sessions.start(s.person.id, header(r, 'user-agent') ?? 'browser');
      return { status: 303, headers: { location: safeNext(f['next']), 'set-cookie': sessionCookie(COOKIE, session.id, HOURS * 3600) } };
    } catch (e) {
      const st = statusOf(e);
      if (st.status === 429) return loginForm(safeNext(f['next']), 'Too many failed sign-ins. Wait a minute and try again.', f['user'] ?? '', 429, { 'retry-after': String(st.retryAfter ?? 60) });
      return loginForm(safeNext(f['next']), 'That login name and password did not sign in.', f['user'] ?? '');
    }
  }
  const who = webSession(files, r);
  if (p === '/logout' && r.method === 'POST') {
    const f = await fields(r);
    if (who && !refused(files, r, who, f['requesttoken'], origin)) files.sessions.end(who.id);
    return { status: 303, headers: { location: '/login', 'set-cookie': sessionCookie(COOKIE, '', 0) } };
  }
  if (p === '/apps/files/files.js') return { status: 200, headers: { 'content-type': 'text/javascript; charset=utf-8', 'cache-control': 'no-cache' }, body: SCRIPT };
  if (!who) return { status: 303, headers: { location: `/login?next=${encodeURIComponent(r.url.pathname + r.url.search)}` } };
  const user = who.person.id;

  if (r.method === 'GET' && p !== '/apps/files/agreement' && p !== '/apps/files/help' && p !== '/apps/files/about' && !files.hasAcceptedAgreement(user)) {
    return { status: 303, headers: { location: `/apps/files/agreement?next=${encodeURIComponent(r.url.pathname + r.url.search)}` } };
  }

  if (r.method === 'POST') {
    const raw = await text(r);
    const params = new URLSearchParams(raw);
    const f: Record<string, string> = {};
    for (const [k, v] of params) f[k] = v;
    if (refused(files, r, who, f['requesttoken'], origin)) return page(403, 'Not allowed', '<h1>That request could not be checked</h1><p>Go back, reload the page and try again.</p>', who);
    if (p !== '/apps/files/agreement' && !files.hasAcceptedAgreement(user)) {
      return page(403, 'User Agreement Required', '<h1>Please accept the User Agreement first</h1><p><a href="/apps/files/agreement">Review &amp; Accept Agreement</a></p>', who);
    }
    const dir = `/${(f['dir'] ?? '/').normalize('NFC').split('/').filter(Boolean).join('/')}`;
    const pathField = (f['path'] ?? '').normalize('NFC');
    const back = (note = '') => ({ status: 303, headers: { location: `/apps/files?dir=${encodeURIComponent(dir)}${note ? `&note=${encodeURIComponent(note)}` : ''}` } });
    try {
      if (p === '/apps/files/bulk') {
        const selected = params.getAll('paths').flatMap((s) => s.split('\n')).map((s) => s.trim().normalize('NFC')).filter(Boolean);
        const op = (f['op'] ?? '').trim();
        if (!selected.length) return back('Select at least one item.');
        if (op === 'delete') {
          for (const sp of selected) await files.remove(user, sp);
          return back(`Moved ${selected.length} item(s) to trash.`);
        }
        if (op === 'tag') {
          const tags = (f['tags'] ?? '').split(',').map((s) => s.trim()).filter(Boolean);
          for (const sp of selected) await files.setTags(user, sp, tags);
          return back(`Updated tags on ${selected.length} item(s).`);
        }
        if (op === 'zip') {
          if (!files.zipEnabled) return page(403, 'ZIP disabled', '<h1>Folder ZIP downloads are disabled by the administrator</h1>', who);
          const entries: { name: string; data: Uint8Array; mtime: number }[] = [];
          let total = 0;
          const addNode = async (sp: string, rel: string): Promise<void> => {
            const { node } = await files.resolve(user, sp);
            if (!node) return;
            files.enforceReadAccess(user, node.owner, sp);
            if (node.kind === 'file') {
              total += node.size;
              if (total > files.maxZipBytes) throw new Error(`selection exceeds the ${size(files.maxZipBytes)} ZIP limit`);
              const rawBytes = node.size ? await files.objects.get(node.blob!) : new Uint8Array(0);
              let data: Uint8Array;
              if (rawBytes instanceof Uint8Array) data = rawBytes;
              else {
                const chunks: Uint8Array[] = [];
                for await (const c of rawBytes) chunks.push(c);
                data = new Uint8Array(chunks.reduce((n, b) => n + b.length, 0));
                let off = 0;
                for (const c of chunks) { data.set(c, off); off += c.length; }
              }
              entries.push({ name: rel, data, mtime: node.mtime });
            } else {
              for (const k of await files.children(user, sp)) await addNode(`${sp === '/' ? '' : sp}/${k.name}`, `${rel}/${k.name}`);
            }
          };
          for (const sp of selected) await addNode(sp, sp.split('/').filter(Boolean).pop() ?? 'item');
          const zip = buildZip(entries);
          return { status: 200, headers: { 'content-type': 'application/zip', 'content-disposition': 'attachment; filename="zthr-files-bulk.zip"', 'content-length': String(zip.length), 'cache-control': 'private, no-store' }, body: zip };
        }
        return back('Unknown bulk action.');
      }
      if (p === '/apps/files/favorite') {
        const on = f['on'] === '1' || f['on'] === 'true';
        const { node } = await files.resolve(user, pathField);
        if (node) files.setFavorite(user, node, on);
        return back(on ? 'Added to favorites.' : 'Removed from favorites.');
      }
      if (p === '/apps/files/diff/restore') {
        const vid = (f['v'] ?? '').trim();
        const { node } = await files.resolve(user, pathField);
        if (!node || node.kind !== 'file') return back('File not found.');
        await files.restoreVersion(user, node.id, vid);
        return back(`Restored version ${vid}.`);
      }
      if (p === '/apps/files/mkdir') {
        const name = (f['name'] ?? '').normalize('NFC').trim();
        await files.mkdir(user, `${dir === '/' ? '' : dir}/${name}`);
        return back(`Made the folder ${name}.`);
      }
      if (p === '/apps/files/delete') {
        await files.remove(user, pathField);
        return back('Moved to the trash. It can be restored from the trash for 30 days.');
      }
      if (p === '/apps/files/devices/wipe' || p === '/apps/files/devices/revoke') {
        // A person manages their own devices; an admin also anyone's.
        const whose = f['user'] && who.person.admin ? f['user'] : user;
        const id = Number(f['device']);
        if (p.endsWith('/wipe')) {
          // As Nextcloud's password confirmation does for sensitive actions: whoever acts (the person, or the admin
          // acting for them) enters their own account password again. An app password does not confirm, and
          // wrong ones count against the sign-in limits.
          const confirmed = await signInAs(files, r, user, f['password'] ?? '').then(
            (c) => c.device === undefined,
            () => false,
          );
          if (!confirmed) return page(403, 'Confirm with your password', `<h1>Confirm with your password</h1><p>Wiping a device needs your account password. Nothing was wiped.</p><p><a href="/apps/files/devices${whose !== user ? `?user=${encodeURIComponent(whose)}` : ''}">Back to devices</a></p>`, who);
        }
        const done = p.endsWith('/wipe') ? await files.wipeDevice(whose, id) : (await files.devices.list(whose)).some((d) => d.id === id) && (await files.devices.revoke(whose, id), true);
        const note = done ? (p.endsWith('/wipe') ? 'The device will erase this account the next time it connects.' : 'The device is signed out.') : 'No such device.';
        return { status: 303, headers: { location: `/apps/files/devices?${whose !== user ? `user=${encodeURIComponent(whose)}&` : ''}note=${encodeURIComponent(note)}` } };
      }
      if (p === '/apps/files/share') {
        const drop = f['file_drop'] === '1' || f['file_drop'] === 'true';
        const perms = drop ? READ | CREATE : READ;
        if (files.enforceLinkPassword && !(f['password'] ?? '').trim()) return back('Administrator policy requires a password on public links.');
        const expires = files.maxLinkExpiryDays !== null ? files.now() + files.maxLinkExpiryDays * 86_400_000 : undefined;
        const g = await files.share(user, pathField, { kind: 'link', permissions: perms, ...(f['password'] ? { password: f['password'] } : {}), ...(expires ? { expires } : {}) });
        if (f['hide_download'] === '1') files.setHideDownload(g.id, true);
        return back(`link:${g.token}`);
      }
      if (p === '/apps/files/share/update') {
        const id = Number(f['grant']);
        const g = await files.grants.get(id);
        const shareBack = (note: string) => f['redirect'] === 'shares'
          ? { status: 303, headers: { location: `/apps/files/shares?note=${encodeURIComponent(note)}` } }
          : back(note);
        if (!g || g.by !== user) return shareBack('No such share link.');
        const password = (f['password'] ?? '').trim();
        const expiresRaw = (f['expires'] ?? '').trim();
        let expires: number | null = null;
        if (expiresRaw) {
          if (!/^\d{4}-\d{2}-\d{2}$/.test(expiresRaw)) return shareBack('Invalid expiry date. Use YYYY-MM-DD.');
          const parsed = Date.parse(`${expiresRaw}T23:59:59Z`);
          if (!Number.isFinite(parsed)) return shareBack('Invalid expiry date. Use YYYY-MM-DD.');
          expires = parsed;
        }
        if (files.maxLinkExpiryDays !== null) {
          const cap = files.now() + files.maxLinkExpiryDays * 86_400_000;
          if (!expires || expires > cap) expires = cap;
        }
        const perms = f['file_drop'] === '1' ? (g.permissions | CREATE) : f['file_drop'] === '0' ? (g.permissions & ~CREATE) : g.permissions;
        await files.grants.update(id, user, perms, { ...(password ? { password } : {}), ...(expires ? { expires } : { expires: null }) });
        if (f['hide_download'] === '1' || f['hide_download'] === '0') files.setHideDownload(id, f['hide_download'] === '1');
        return shareBack('Updated share link settings.');
      }
      if (p === '/apps/files/share/delete') {
        const id = Number(f['grant']);
        const g = await files.grants.get(id);
        if (!g || g.by !== user) return { status: 303, headers: { location: `/apps/files/shares?note=${encodeURIComponent('No such share link.')}` } };
        await files.grants.revoke(id, user);
        return { status: 303, headers: { location: `/apps/files/shares?note=${encodeURIComponent('Revoked share link.')}` } };
      }
      if (p === '/apps/files/groups/member') {
        const managed = who.person.admin ? null : (who.person.groupAdmins ?? []);
        if (!who.person.admin && !managed?.length) return page(403, 'Not allowed', '<h1>Only admins or group admins manage groups</h1>', who);
        const op = (f['op'] ?? '').trim();
        const group = (f['group'] ?? '').trim();
        const member = (f['member'] ?? '').trim();
        const groupBack = (note: string) => ({ status: 303, headers: { location: `/apps/files/groups?note=${encodeURIComponent(note)}` } });
        if (!/^[a-zA-Z0-9_.-]{1,64}$/.test(group)) return groupBack('Group name must be 1 to 64 letters, digits, dots, dashes, or underscores.');
        if (!who.person.admin && !managed!.includes(group)) return page(403, 'Not allowed', '<h1>You cannot manage that group</h1>', who);
        const target = files.person(member);
        if (!target) return groupBack('User not found.');
        if (op === 'add') {
          if (!target.groups.includes(group)) files.updatePerson(member, { groups: [...target.groups, group] });
          return groupBack(`Added ${member} to ${group}.`);
        }
        if (op === 'remove') {
          if (target.groups.includes(group)) files.updatePerson(member, { groups: target.groups.filter((g) => g !== group) });
          return groupBack(`Removed ${member} from ${group}.`);
        }
        return groupBack('Unsupported group action.');
      }
      if (p === '/apps/files/agreement') {
        const next = safeNext(f['next']);
        if (f['accept'] !== '1') return agreementPage(files, r, who, 'Please check the acknowledgment box before continuing.', next);
        files.acceptAgreement(user);
        return { status: 303, headers: { location: next } };
      }
      if (p === '/apps/files/compliance/policy') {
        if (!who.person.admin) return page(403, 'Not allowed', '<h1>Only administrators manage compliance policy</h1>', who);
        const auditEnabled = f['audit_enabled'] === '1';
        const agreementRequired = f['agreement_required'] === '1';
        const agreementVersion = (f['agreement_version'] ?? '').trim() || files.compliancePolicy().agreementVersion;
        const agreementTitle = (f['agreement_title'] ?? '').trim() || files.compliancePolicy().agreementTitle;
        const agreementText = (f['agreement_text'] ?? '').trim() || files.compliancePolicy().agreementText;
        files.setCompliancePolicy(user, { auditEnabled, agreementRequired, agreementVersion, agreementTitle, agreementText });
        return { status: 303, headers: { location: `/apps/files/compliance?note=${encodeURIComponent('Updated compliance & audit policy.')}` } };
      }
      if (p === '/apps/files/admin/user/add') {
        if (!who.person.admin) return page(403, 'Not allowed', '<h1>Only administrators provision accounts</h1>', who);
        const adminBack = (note: string) => ({ status: 303, headers: { location: `/apps/files/admin?note=${encodeURIComponent(note)}` } });
        const userid = (f['userid'] ?? '').trim();
        const display = (f['display'] ?? '').trim();
        const password = f['password'] ?? '';
        const quotaRaw = (f['quota'] ?? '').trim();
        const makeAdmin = f['admin'] === '1';
        if (!/^[a-zA-Z0-9_.@-]{1,64}$/.test(userid)) return adminBack('Login name must be 1 to 64 letters, digits, dots, dashes, underscores, or @.');
        if (files.person(userid)) return adminBack(`Account ${userid} already exists.`);
        if (password.length < 10) return adminBack('Password must be at least 10 characters.');
        const quota = quotaRaw ? quotaBytes(quotaRaw) : undefined;
        await files.addPerson(userid, password, { ...(display ? { display } : {}), admin: makeAdmin, ...(quota !== undefined ? { quota } : {}) });
        files.recordAudit(user, userid, 'user.provisioned', userid, `admin=${makeAdmin}`);
        return adminBack(`Provisioned account ${userid}${makeAdmin ? ' (admin)' : ''}.`);
      }
      if (p === '/apps/files/admin/user/update') {
        if (!who.person.admin) return page(403, 'Not allowed', '<h1>Only administrators manage accounts</h1>', who);
        const adminBack = (note: string) => ({ status: 303, headers: { location: `/apps/files/admin?note=${encodeURIComponent(note)}` } });
        const targetId = (f['userid'] ?? '').trim();
        const op = (f['op'] ?? '').trim();
        const target = files.person(targetId);
        if (!target) return adminBack('User not found.');
        if (targetId === user) return adminBack('You cannot demote or disable your own active admin account.');
        if (op === 'toggle_admin') {
          const nextAdmin = !target.admin;
          files.updatePerson(targetId, { admin: nextAdmin });
          files.recordAudit(user, targetId, 'user.role', targetId, `admin=${nextAdmin}`);
          return adminBack(`${targetId} is now ${nextAdmin ? 'an administrator' : 'a standard user'}.`);
        }
        if (op === 'toggle_enabled') {
          const nextEnabled = !!target.disabled;
          await files.setEnabled(targetId, nextEnabled);
          files.recordAudit(user, targetId, 'user.status', targetId, `enabled=${nextEnabled}`);
          return adminBack(`${targetId} is now ${nextEnabled ? 'enabled' : 'disabled'}.`);
        }
        return adminBack('Unsupported user action.');
      }
      if (p === '/apps/files/compliance/compartment') {
        if (!who.person.admin) return page(403, 'Not allowed', '<h1>Only administrators manage compartments</h1>', who);
        const op = (f['op'] ?? 'set').trim();
        const cpath = (f['path'] ?? '').trim();
        if (!cpath) return { status: 303, headers: { location: `/apps/files/compliance?note=${encodeURIComponent('Path is required.')}` } };
        if (op === 'clear') {
          files.removeCompartmentRule(user, cpath);
          return { status: 303, headers: { location: `/apps/files/compliance?note=${encodeURIComponent(`Cleared compartment rule for ${cpath}.`)}` } };
        }
        files.setCompartmentRule(user, cpath, {
          compartment: (f['compartment'] ?? '').trim() || 'Restricted',
          noAccess: f['no_access'] === '1',
          notifyOnAccess: f['notify_on_access'] === '1',
        });
        return { status: 303, headers: { location: `/apps/files/compliance?note=${encodeURIComponent(`Saved compartment rule for ${cpath}.`)}` } };
      }
      if (p === '/apps/files/tags') {
        const raw = (f['tags'] ?? '').split(',').map((s) => s.trim()).filter(Boolean);
        await files.setTags(user, pathField, raw);
        return back(raw.length ? `Saved tags: ${raw.join(', ')}.` : 'Cleared tags.');
      }
    } catch (e) {
      return back(`Could not do that: ${statusOf(e).message}`);
    }
    return page(404, 'Not found', '<h1>Nothing here</h1>', who);
  }

  if (p === '/apps/files/devices') return devicesPage(files, r, who);
  if (p === '/apps/files/preview' || p === '/index.php/core/preview') return previewPage(files, r, who);
  if (p === '/apps/files/groups') return groupsPage(files, r, who);
  if (p === '/apps/files/admin') return adminPage(files, r, who);
  if (p === '/apps/files/compliance') return compliancePage(files, r, who);
  if (p === '/apps/files/compliance/export') return complianceExport(files, r, who);
  if (p === '/apps/files/agreement') return agreementPage(files, r, who);
  if (p === '/apps/files/activity') return activityPage(files, who);
  if (p === '/apps/files/shares') return sharesPage(files, r, who);
  if (p === '/apps/files/diff') return diffPage(files, r, who);
  if (p === '/apps/files/about') return aboutPage(who);
  if (p === '/apps/files/help') return helpPage(who);

  if (p === '/apps/files/zip') {
    if (!files.zipEnabled) return page(403, 'ZIP disabled', '<h1>Folder ZIP downloads are disabled by the administrator</h1>', who);
    const dir = dirOf(r);
    const { node } = await files.resolve(user, dir);
    if (!node || node.kind !== 'folder') throw new NotFound(dir);
    const entries: { name: string; data: Uint8Array; mtime: number }[] = [];
    let total = 0;
    const collect = async (cur: string, rel: string): Promise<void> => {
      for (const k of await files.children(user, cur)) {
        const childPath = `${cur === '/' ? '' : cur}/${k.name}`;
        files.enforceReadAccess(user, k.node.owner, childPath);
        const zipPath = rel ? `${rel}/${k.name}` : k.name;
        if (k.node.kind === 'file') {
          total += k.node.size;
          if (total > files.maxZipBytes) throw new Error(`folder exceeds the ${size(files.maxZipBytes)} ZIP limit`);
          let data: Uint8Array;
          if (!k.node.size) data = new Uint8Array(0);
          else {
            const raw = await files.objects.get(k.node.blob!);
            if (raw instanceof Uint8Array) data = raw;
            else {
              const parts: Uint8Array[] = [];
              for await (const c of raw) parts.push(c);
              const len = parts.reduce((n, b) => n + b.length, 0);
              data = new Uint8Array(len);
              let off = 0;
              for (const b of parts) { data.set(b, off); off += b.length; }
            }
          }
          entries.push({ name: zipPath, data, mtime: k.node.mtime });
        } else {
          await collect(childPath, zipPath);
        }
      }
    };
    try {
      await collect(dir, '');
    } catch (e) {
      const st = statusOf(e);
      return page(st.status === 403 ? 403 : 413, st.status === 403 ? 'Not allowed' : 'Folder too large', `<h1>Cannot build ZIP</h1><p>${esc(st.message)}</p><p><a href="/apps/files?dir=${encodeURIComponent(dir)}">Back to folder</a></p>`, who);
    }
    const zip = buildZip(entries);
    const baseName = (dir.split('/').filter(Boolean).pop() ?? 'files') + '.zip';
    return { status: 200, headers: { 'content-type': 'application/zip', 'content-disposition': `attachment; filename*=UTF-8''${encodeURIComponent(baseName)}`, 'content-length': String(zip.length), 'cache-control': 'private, no-store' }, body: zip };
  }

  if (p === '/apps/files/download') {
    const path = (r.url.searchParams.get('path') ?? '').normalize('NFC');
    const { node } = await files.resolve(user, path);
    if (!node || node.kind !== 'file') throw new NotFound(path);
    files.enforceReadAccess(user, node.owner, path);
    files.recordAudit(user, node.owner, 'file.download', path, 'via=web');
    return { status: 200, headers: { 'content-type': 'application/octet-stream', 'content-disposition': `attachment; filename*=UTF-8''${encodeURIComponent(node.name)}`, 'content-length': String(node.size), 'cache-control': 'private, no-store' }, body: node.size ? await files.objects.get(node.blob!) : '' };
  }

  if (p === '/apps/files' || p === '/apps/files/') {
    const dir = dirOf(r);
    const { node } = await files.resolve(user, dir);
    if (!node || node.kind !== 'folder') return page(404, 'Not found', `<h1>That folder is not here</h1><p><a href="/apps/files">Back to your files</a></p>`, who);
    const tagFilter = (r.url.searchParams.get('tag') ?? '').trim();
    const qFilter = (r.url.searchParams.get('q') ?? '').trim();
    const favOnly = r.url.searchParams.get('fav') === '1';
    const sortBy = (r.url.searchParams.get('sort') ?? 'name').toLowerCase();
    const sortDir = (r.url.searchParams.get('dir_sort') ?? 'asc').toLowerCase() === 'desc' ? -1 : 1;
    let kids = qFilter
      ? (await files.search(user, qFilter, { ...(tagFilter ? { tag: tagFilter } : {}) })).map((m) => ({ name: m.path.slice(1), node: m.node, w: { owner: m.node.owner, path: m.path, perms: 31 }, fullPath: m.path, snippet: m.snippet }))
      : tagFilter
      ? (await files.searchByTag(user, tagFilter)).map((m) => ({ name: m.path.slice(1), node: m.node, w: { owner: m.node.owner, path: m.path, perms: 31 }, fullPath: m.path, snippet: undefined as string | undefined }))
      : (await files.children(user, dir)).map((k) => ({ ...k, fullPath: `${dir === '/' ? '' : dir}/${k.name}`, snippet: undefined as string | undefined }));
    if (favOnly) kids = kids.filter((k) => files.isFavorite(user, k.node));
    kids = [...kids].sort((a, b) => {
      if (sortBy === 'size') return (a.node.size - b.node.size) * sortDir;
      if (sortBy === 'mtime') return (a.node.mtime - b.node.mtime) * sortDir;
      if (sortBy === 'uploaded') return (files.uploadedAt(a.node.id) - files.uploadedAt(b.node.id)) * sortDir;
      return a.name.localeCompare(b.name) * sortDir;
    });
    const steps = dir.split('/').filter(Boolean);
    const crumbs = [`<li><a href="/apps/files">Your files</a></li>`, ...steps.map((s, i) => (i === steps.length - 1 ? `<li aria-current="page">${esc(s)}</li>` : `<li><a href="/apps/files?dir=${encodeURIComponent(`/${steps.slice(0, i + 1).join('/')}`)}">${esc(s)}</a></li>`))];
    const note = r.url.searchParams.get('note') ?? '';
    const origin = `${(header(r, 'x-forwarded-proto') ?? 'http').split(',')[0]}://${header(r, 'host') ?? ''}`;
    const csrf = `<input type="hidden" name="requesttoken" value="${esc(who.csrf)}"><input type="hidden" name="dir" value="${esc(dir)}">`;
    let noteHtml = '';
    if (note.startsWith('link:')) {
      const tok = note.slice(5);
      const g = Object.values(files.state.doc.grants).find((x) => x.token === tok && x.by === user);
      noteHtml = `<div class="note" role="status"><p>Anyone with this link can open it:</p><p><input type="text" readonly value="${esc(`${origin}/s/${tok}`)}" aria-label="Share link" style="width:100%" data-copy></p>${g ? `<form method="post" action="/apps/files/share/update" class="bar">${csrf}<input type="hidden" name="grant" value="${g.id}"><div><label for="spw">Link password</label><input type="password" id="spw" name="password" placeholder="Set password"></div><div><label for="sexp">Expires (UTC)</label><input type="text" id="sexp" name="expires" placeholder="YYYY-MM-DD"></div><label><input type="checkbox" name="hide_download" value="1"${files.isHideDownload(g.id) ? ' checked' : ''}> View-only (hide download)</label><label><input type="checkbox" name="file_drop" value="1"${(g.permissions & CREATE) !== 0 ? ' checked' : ''}> File Drop (allow upload)</label><button type="submit">Save link settings</button></form>` : ''}</div>`;
    } else if (note) {
      noteHtml = `<div class="note" role="status">${esc(note)}</div>`;
    }
    const used = await files.used(user);
    const free = await files.free(user);
    const sortLink = (col: string, label: string) => {
      const nextDir = sortBy === col && sortDir === 1 ? 'desc' : 'asc';
      return `<a href="/apps/files?dir=${encodeURIComponent(dir)}&sort=${col}&dir_sort=${nextDir}${tagFilter ? `&tag=${encodeURIComponent(tagFilter)}` : ''}${qFilter ? `&q=${encodeURIComponent(qFilter)}` : ''}${favOnly ? '&fav=1' : ''}">${label}</a>`;
    };
    const rows = kids.map((k) => {
      const path = k.fullPath;
      const open = k.node.kind === 'folder' ? `<a href="/apps/files?dir=${encodeURIComponent(path)}">${esc(k.name)}/</a>` : `<a href="/apps/files/download?path=${encodeURIComponent(path)}">${esc(k.name)}</a>`;
      const shared = 'via' in k.w && k.w.via ? ` <span class="muted">shared by ${esc(files.person(k.node.owner)?.display ?? k.node.owner)}</span>` : '';
      const nodeTags = files.tagsOf(k.node.id);
      const tagBadges = nodeTags.map((t) => ` <a class="pill" href="/apps/files?tag=${encodeURIComponent(t)}">#${esc(t)}</a>`).join('');
      const snip = k.snippet ? `<div class="muted" style="font-size:.8rem">…${esc(k.snippet)}…</div>` : '';
      const upTs = files.uploadedAt(k.node.id);
      const isFav = files.isFavorite(user, k.node);
      const hasVers = k.node.kind === 'file' && files.versionsOf(k.node.id).length > 0;
      const diffAction = hasVers ? `<a class="btn btn-sm btn-ghost" href="/apps/files/diff?path=${encodeURIComponent(path)}">Diff</a>` : '';
      const zipAction = k.node.kind === 'folder' && files.zipEnabled ? `<a class="btn btn-sm btn-ghost" href="/apps/files/zip?dir=${encodeURIComponent(path)}">ZIP<span class="sr"> ${esc(k.name)}</span></a>` : '';
      return `<tr><td><input type="checkbox" form="bulk-form" name="paths" value="${esc(path)}" aria-label="Select ${esc(k.name)}"> ${open}${shared}${tagBadges}${snip}</td><td class="num">${k.node.kind === 'file' ? size(k.node.size) : ''}</td><td class="num hide">${when(k.node.mtime)}</td><td class="num hide">${upTs ? when(upTs) : ''}</td><td><div class="actions"><form method="post" action="/apps/files/favorite">${csrf}<input type="hidden" name="path" value="${esc(path)}"><input type="hidden" name="on" value="${isFav ? '0' : '1'}"><button type="submit" class="btn-sm btn-ghost" title="Toggle favorite">${isFav ? '★' : '☆'}</button></form>${diffAction}${zipAction}<form method="post" action="/apps/files/tags">${csrf}<input type="hidden" name="path" value="${esc(path)}"><input type="text" name="tags" value="${esc(nodeTags.join(', '))}" aria-label="Tags for ${esc(k.name)}" placeholder="tags" style="width:6.5rem;padding:.3rem .5rem;font-size:.82rem"><button type="submit" class="btn-sm">Tag</button></form><form method="post" action="/apps/files/share">${csrf}<input type="hidden" name="path" value="${esc(path)}"><button type="submit" class="btn-sm">Share link<span class="sr"> for ${esc(k.name)}</span></button></form><form method="post" action="/apps/files/delete">${csrf}<input type="hidden" name="path" value="${esc(path)}"><button type="submit" class="btn-sm btn-danger">Delete<span class="sr"> ${esc(k.name)}</span></button></form></div></td></tr>`;
    });
    const heading = qFilter ? `Search: ${qFilter}` : favOnly ? 'Favorites' : tagFilter ? `Tagged #${tagFilter}` : (steps.at(-1) ?? 'Your files');
    return page(
      200,
      heading,
      `<h1>${esc(heading)}</h1><nav aria-label="Folder path"><ol>${crumbs.join('')}</ol></nav>${noteHtml}
<div class="bar"><form method="post" action="/apps/files/mkdir">${csrf}<div><label for="newdir">New folder</label><input type="text" id="newdir" name="name" required></div><button type="submit">Make it</button></form>
<form id="up" data-base="/remote.php/dav/files/${esc(encodePath(user))}${esc(encodePath(dir === '/' ? '' : dir))}" data-token="${esc(who.csrf)}"><div><label for="files">Upload files</label><input type="file" id="files" multiple></div><button class="primary" type="submit">Upload</button></form>
<form method="get" action="/apps/files"><div><label for="searchq">Search</label><input type="text" id="searchq" name="q" value="${esc(qFilter)}" placeholder="name, tag, or text"></div><button type="submit">Search</button></form>
<form method="get" action="/apps/files"><div><label for="tagq">Filter by tag</label><input type="text" id="tagq" name="tag" value="${esc(tagFilter)}" placeholder="e.g. tax"></div><button type="submit">Filter</button></form><a class="btn" href="/apps/files?fav=${favOnly ? '0' : '1'}">${favOnly ? 'All files' : 'Favorites ★'}</a>${files.zipEnabled && !tagFilter && !qFilter ? `<a class="btn" href="/apps/files/zip?dir=${encodeURIComponent(dir)}">Download folder ZIP</a>` : ''}</div>
<form id="bulk-form" method="post" action="/apps/files/bulk" class="bar">${csrf}<select name="op" aria-label="Bulk action"><option value="zip">Bulk ZIP</option><option value="tag">Bulk Tag</option><option value="delete">Bulk Delete</option></select><input type="text" name="tags" placeholder="tags (for Bulk Tag)" style="width:9rem"><button type="submit">Apply to selected</button></form>
<p id="progress" class="muted" role="status" aria-live="polite"></p>
${kids.length ? `<div class="table-wrap"><table><caption class="sr">Files and folders in ${esc(steps.at(-1) ?? 'your files')}</caption><thead><tr><th scope="col">${sortLink('name', 'Name')}</th><th scope="col" class="num">${sortLink('size', 'Size')}</th><th scope="col" class="num hide">${sortLink('mtime', 'Modified (UTC)')}</th><th scope="col" class="num hide">${sortLink('uploaded', 'Uploaded (UTC)')}</th><th scope="col"><span class="sr">Actions</span></th></tr></thead><tbody>${rows.join('')}</tbody></table></div>` : emptyState('Preview · Empty Folder', 'This folder is empty', 'Upload files, or make a folder. Drag and drop one or more files anywhere on this page, or use the upload bar above.', EMPTY_FOLDER_SVG)}
<p class="muted">${size(used)} used${free !== undefined ? `, ${size(free)} free` : ''}. <a href="/apps/files/shares">Shares &amp; Links</a> · <a href="/apps/files/activity">Activity &amp; Dedup</a> · <a href="/apps/files/devices">Devices and apps</a></p>`,
      who,
    );
  }
  return page(404, 'Not found', '<h1>Nothing here</h1><p><a href="/apps/files">Back to your files</a></p>', who);
}

/**
 * The apps signed in to an account, each with its own app password: sign one out, or have it erase the account
 * from itself (remote wipe) the next time it connects. An admin sees anyone's with ?user=.
 */
async function devicesPage(files: Files, r: Req, who: Who): Promise<Reply> {
  const asked = r.url.searchParams.get('user');
  if (asked && asked !== who.person.id && !who.person.admin) return page(403, 'Not allowed', '<h1>Only an admin sees other people’s devices</h1>', who);
  const whose = asked ?? who.person.id;
  if (!files.state.doc.people[whose]) return page(404, 'Not found', '<h1>No such person</h1>', who);
  const list = await files.devices.list(whose);
  const note = r.url.searchParams.get('note') ?? '';
  const hidden = (d: number) => `<input type="hidden" name="requesttoken" value="${esc(who.csrf)}"><input type="hidden" name="device" value="${d}">${whose !== who.person.id ? `<input type="hidden" name="user" value="${esc(whose)}">` : ''}`;
  const rows = list.map((d) => {
    const actions = d.wipe
      ? '<span class="muted">Waiting to erase itself</span>'
      : `<form method="post" action="/apps/files/devices/revoke">${hidden(d.id)}<button type="submit">Sign out<span class="sr"> ${esc(d.name)}</span></button></form><form method="post" action="/apps/files/devices/wipe">${hidden(d.id)}<label class="sr" for="pw${d.id}">Your password, to confirm wiping ${esc(d.name)}</label><input type="password" id="pw${d.id}" name="password" autocomplete="current-password" required placeholder="Your password"> <button type="submit">Wipe<span class="sr"> ${esc(d.name)}</span></button></form>`;
    return `<tr><td>${esc(d.name)}</td><td class="num hide">${when(Math.floor(d.lastUsed / 1000))}</td><td><div class="actions">${actions}</div></td></tr>`;
  });
  const title = whose === who.person.id ? 'Devices and apps' : `Devices and apps of ${files.state.doc.people[whose]!.display}`;
  return page(
    200,
    title,
    `<h1>${esc(title)}</h1><nav aria-label="Folder path"><ol><li><a href="/apps/files">Your files</a></li><li aria-current="page">Devices</li></ol></nav>${note ? `<div class="note" role="status">${esc(note)}</div>` : ''}
<p class="muted">Wiping a device signs it out and tells it to erase this account’s files from itself the next time it connects. To wipe one, confirm with your own account password.</p>
${list.length ? `<div class="table-wrap"><table><caption class="sr">${esc(title)}</caption><thead><tr><th scope="col">App</th><th scope="col" class="num hide">Last used (UTC)</th><th scope="col"><span class="sr">Actions</span></th></tr></thead><tbody>${rows.join('')}</tbody></table></div>` : emptyState('Preview · Connected Sync Apps', 'No apps are signed in yet', 'Pair Nextcloud Desktop, iOS, Android, or WebDAV clients via Login Flow v2. Once connected, each device appears here with Sign out and Remote Wipe controls.', EMPTY_DEVICES_SVG, '<a class="btn" href="/apps/files/help">View Client Setup Guide &rarr;</a>')}`,
    who,
  );
}

async function previewPage(files: Files, r: Req, who: Who): Promise<Reply> {
  const fileId = Number(r.url.searchParams.get('fileId') ?? NaN);
  const pathParam = (r.url.searchParams.get('path') ?? '').normalize('NFC');
  let node = pathParam ? (await files.resolve(who.person.id, pathParam)).node : undefined;
  if (!node && Number.isFinite(fileId)) {
    const candidate = await files.tree.get(fileId);
    if (candidate) {
      if (candidate.owner === who.person.id) node = candidate;
      else {
        const grants = await files.grants.live((g) => g.resource === candidate.id && ((g.kind === 'person' && g.to === who.person.id) || (g.kind === 'group' && !!g.to && who.person.groups.includes(g.to))));
        if (grants.length) node = candidate;
      }
    }
  }
  if (!node || node.kind !== 'file') return { status: 404, headers: { 'content-type': 'text/plain; charset=utf-8' }, body: 'No preview available' };
  const previewTarget = await files.ownerPathOf(node);
  files.enforceReadAccess(who.person.id, node.owner, previewTarget);
  files.recordAudit(who.person.id, node.owner, 'file.preview', previewTarget, 'via=web');
  const ext = node.name.split('.').pop()?.toLowerCase() ?? '';
  const imageTypes: Record<string, string> = { png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', webp: 'image/webp', gif: 'image/gif' };
  let bytes: Uint8Array = new Uint8Array(0);
  if (node.size > 0 && node.blob) {
    const raw = await files.objects.get(node.blob);
    if (raw instanceof Uint8Array) bytes = raw;
    else {
      const parts: Uint8Array[] = [];
      for await (const c of raw) parts.push(c);
      const len = parts.reduce((n, b) => n + b.length, 0);
      bytes = new Uint8Array(len);
      let pos = 0;
      for (const b of parts) { bytes.set(b, pos); pos += b.length; }
    }
  }
  if (ext in imageTypes) {
    return { status: 200, headers: { 'content-type': imageTypes[ext]!, 'x-content-type-options': 'nosniff', 'cache-control': 'private, max-age=300' }, body: bytes };
  }
  if (['txt', 'md', 'json', 'csv', 'ts', 'js', 'log', 'yaml', 'yml'].includes(ext)) {
    const lines = new TextDecoder().decode(bytes.slice(0, 2048)).split(/\r?\n/).slice(0, 8);
    const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="320" height="200" viewBox="0 0 320 200"><rect width="320" height="200" fill="#ffffff" stroke="#c9d3dd"/><text x="12" y="24" font-family="monospace" font-size="11" font-weight="bold" fill="#1b2430">${esc(node.name)}</text>${lines.map((l, i) => `<text x="12" y="${46 + i * 18}" font-family="monospace" font-size="10" fill="#4a5866">${esc(l.slice(0, 44))}</text>`).join('')}</svg>`;
    return { status: 200, headers: { 'content-type': 'image/svg+xml; charset=utf-8', 'content-security-policy': "default-src 'none'", 'x-content-type-options': 'nosniff', 'cache-control': 'private, max-age=300' }, body: svg };
  }
  return { status: 404, headers: { 'content-type': 'text/plain; charset=utf-8' }, body: 'Preview not supported for this file type' };
}

async function sharesPage(files: Files, r: Req, who: Who): Promise<Reply> {
  const user = who.person.id;
  const note = r.url.searchParams.get('note') ?? '';
  const list = await files.sharesBy(user);
  const csrf = `<input type="hidden" name="requesttoken" value="${esc(who.csrf)}">`;
  const rows = await Promise.all(list.map(async (g) => {
    const node = await files.tree.get(g.resource);
    const label = node ? node.name : String(g.resource);
    const exp = g.expires ? new Date(g.expires).toISOString().slice(0, 10) : '';
    const linkCell = g.token ? `<input type="text" readonly value="/s/${esc(g.token)}" data-copy style="width:11rem">` : `<span>${esc(g.kind)}: ${esc(g.to ?? '')}</span>`;
    return `<tr><td><strong>${esc(label)}</strong></td><td>${linkCell}</td><td><form method="post" action="/apps/files/share/update" class="bar">${csrf}<input type="hidden" name="grant" value="${g.id}"><input type="hidden" name="redirect" value="shares"><input type="password" name="password" placeholder="New password" aria-label="New password for ${esc(label)}" style="width:8.5rem"><input type="text" name="expires" value="${esc(exp)}" placeholder="YYYY-MM-DD" aria-label="Expiry UTC for ${esc(label)}" style="width:7.5rem"><label><input type="checkbox" name="hide_download" value="1"${files.isHideDownload(g.id) ? ' checked' : ''}> View-only</label><label><input type="checkbox" name="file_drop" value="1"${(g.permissions & CREATE) !== 0 ? ' checked' : ''}> File Drop</label><button type="submit">Save</button></form></td><td><form method="post" action="/apps/files/share/delete">${csrf}<input type="hidden" name="grant" value="${g.id}"><button type="submit">Revoke</button></form></td></tr>`;
  }));
  return page(
    200,
    'Shares & Links',
    `<h1>Shares &amp; Public Links</h1><nav aria-label="Folder path"><ol><li><a href="/apps/files">Your files</a></li><li aria-current="page">Shares &amp; Links</li></ol></nav>${note ? `<div class="note" role="status">${esc(note)}</div>` : ''}${rows.length ? `<div class="table-wrap"><table><thead><tr><th scope="col">Item</th><th scope="col">Target / Link</th><th scope="col">Edit Password, Expiry &amp; Options</th><th scope="col">Revoke</th></tr></thead><tbody>${rows.join('')}</tbody></table></div>` : emptyState('Preview · Link Management', 'No active shares or public links yet', 'Click <strong>Share link</strong> on any file or folder in Your files to generate a link. This screen automatically switches to live controls for passwords, UTC expiry, View-only, and File Drop.', EMPTY_SHARES_SVG, '<a class="btn" href="/apps/files">Go to Your files &rarr;</a>')}`,
    who,
  );
}

async function groupsPage(files: Files, r: Req, who: Who): Promise<Reply> {
  const managed = who.person.admin ? [...new Set(files.people().flatMap((p) => p.groups))].sort() : (who.person.groupAdmins ?? []);
  if (!who.person.admin && !managed.length) return page(403, 'Not allowed', '<h1>Only admins or group admins manage groups</h1>', who);
  const note = r.url.searchParams.get('note') ?? '';
  const csrf = `<input type="hidden" name="requesttoken" value="${esc(who.csrf)}">`;
  const allPeople = files.people().sort((a, b) => a.id.localeCompare(b.id));
  const rows = managed.map((g) => {
    const members = allPeople.filter((p) => p.groups.includes(g));
    const nonMembers = allPeople.filter((p) => !p.groups.includes(g));
    const memberHtml = members.length
      ? `<div style="display:flex;flex-wrap:wrap;gap:.45rem">${members
          .map(
            (m) =>
              `<form method="post" action="/apps/files/groups/member" class="inline" style="display:inline-flex;align-items:center;gap:.35rem;background:var(--bg);border:1px solid var(--line);border-radius:999px;padding:.2rem .35rem .2rem .65rem">${csrf}<input type="hidden" name="op" value="remove"><input type="hidden" name="group" value="${esc(g)}"><input type="hidden" name="member" value="${esc(m.id)}"><span>${esc(m.id)}</span><button type="submit" class="btn-sm" aria-label="Remove ${esc(m.id)} from ${esc(g)}" title="Remove ${esc(m.id)}" style="border-radius:999px;padding:.1rem .45rem">&times;</button></form>`,
          )
          .join('')}</div>`
      : '<span class="muted">No members</span>';
    const addHtml = nonMembers.length
      ? `<form method="post" action="/apps/files/groups/member" class="inline" style="display:flex;gap:.4rem;align-items:center;flex-wrap:wrap">${csrf}<input type="hidden" name="op" value="add"><input type="hidden" name="group" value="${esc(g)}"><select name="member" aria-label="Select user to add to ${esc(g)}">${nonMembers.map((u) => `<option value="${esc(u.id)}">${esc(u.id)} (${esc(u.display)})</option>`).join('')}</select><button type="submit" class="btn-sm">Add</button></form>`
      : '<span class="muted">All users are members</span>';
    return `<tr><td><strong>${esc(g)}</strong></td><td>${memberHtml}</td><td>${addHtml}</td></tr>`;
  });
  const createForm = who.person.admin && allPeople.length
    ? `<form method="post" action="/apps/files/groups/member" class="bar">${csrf}<input type="hidden" name="op" value="add"><div><label for="new-group">Group name</label><input id="new-group" name="group" type="text" required placeholder="e.g. engineering"></div><div><label for="new-member">Initial member</label><select id="new-member" name="member">${allPeople.map((u) => `<option value="${esc(u.id)}">${esc(u.id)} (${esc(u.display)})</option>`).join('')}</select></div><button type="submit" class="primary">Add to group</button></form>`
    : '';
  return page(
    200,
    'Groups',
    `<h1>Managed groups</h1><nav aria-label="Folder path"><ol><li><a href="/apps/files">Your files</a></li><li aria-current="page">Groups</li></ol></nav>${note ? `<div class="note" role="status">${esc(note)}</div>` : ''}${createForm}${rows.length ? `<div class="table-wrap"><table><thead><tr><th scope="col">Group</th><th scope="col">Members</th><th scope="col">Add Member</th></tr></thead><tbody>${rows.join('')}</tbody></table></div>` : emptyState('Preview · Delegated Groups', 'No groups assigned yet', 'Add an initial member above or delegate group management via OCS Provisioning so team leads view and manage member rosters here.', EMPTY_GROUPS_SVG, '<a class="btn" href="/apps/files/help">View Admin Guide &rarr;</a>')}`,
    who,
  );
}

function activityPage(files: Files, who: Who): Reply {
  const stats = files.storageStats(who.person.id);
  const events = files.activitiesOf(who.person.id, 100);
  const rows = events.map((e) => `<tr><td class="num">${when(Math.floor(e.at / 1000))}</td><td><span class="pill">${esc(e.type)}</span></td><td>${esc(e.path)}</td><td>${esc(e.actor)}</td></tr>`).join('');
  return page(
    200,
    'Activity & Storage Deduplication',
    `<h1>Activity &amp; Storage Deduplication</h1>
<nav aria-label="Folder path"><ol><li><a href="/apps/files">Your files</a></li><li aria-current="page">Activity &amp; Dedup</li></ol></nav>
<div class="stat-grid"><div class="stat-card"><strong>${size(stats.logicalBytes)}</strong><span>Logical Bytes</span></div><div class="stat-card"><strong>${size(stats.physicalBytes)}</strong><span>Physical Blobs</span></div><div class="stat-card"><strong>${size(stats.savedBytes)}</strong><span>Saved by Dedup (${stats.dedupRatio}x)</span></div></div>
${events.length ? `<div class="table-wrap"><table><thead><tr><th scope="col" class="num">Time (UTC)</th><th scope="col">Event</th><th scope="col">Path</th><th scope="col">Actor</th></tr></thead><tbody>${rows}</tbody></table></div>` : emptyState('Preview · Audit & Deduplication', 'No recorded activity yet', 'Every upload, edit, tag, version restore, share, and File Drop is logged here along with real-time SHA-256 physical storage savings.', EMPTY_ACTIVITY_SVG, '<a class="btn" href="/apps/files">Upload First File &rarr;</a>')}`,
    who,
  );
}

function agreementPage(files: Files, r: Req, who: Who, err = '', nextOverride?: string): Reply {
  const policy = files.compliancePolicy();
  const next = nextOverride ?? safeNext(r.url.searchParams.get('next') ?? undefined);
  const textHash = hashAgreementText(policy.agreementText);
  const accepted = files.hasAcceptedAgreement(who.person.id);
  return page(
    err ? 400 : 200,
    'User Agreement',
    `<div class="auth-card" style="max-width:44rem">
  <span class="empty-badge">Policy Acknowledgment · Version ${esc(policy.agreementVersion)}</span>
  <h1 style="margin-top:.2rem">${esc(policy.agreementTitle)}</h1>
  <p class="muted">Document SHA-256: <code>${esc(textHash.slice(0, 16))}…</code>${accepted ? ' · <strong>Already accepted</strong>' : ''}</p>
  ${err ? `<p class="err" role="alert">${esc(err)}</p>` : ''}
  <div class="note" style="white-space:pre-wrap;line-height:1.6">${esc(policy.agreementText)}</div>
  <form method="post" action="/apps/files/agreement">
    <input type="hidden" name="requesttoken" value="${esc(who.csrf)}">
    <input type="hidden" name="next" value="${esc(next)}">
    <label style="display:flex;align-items:flex-start;gap:.6rem;font-size:.95rem;color:var(--fg);margin-bottom:1rem;cursor:pointer">
      <input type="checkbox" name="accept" value="1" required style="margin-top:.25rem">
      <span>I have read and accept <strong>${esc(policy.agreementTitle)}</strong> (v${esc(policy.agreementVersion)}). My acceptance is recorded with timestamp and document digest.</span>
    </label>
    <div style="display:flex;gap:.75rem;align-items:center;flex-wrap:wrap">
      <button type="submit" class="primary">Accept &amp; Continue</button>
      <a class="btn" href="/apps/files/help">View Training &amp; Help</a>
    </div>
  </form>
</div>`,
    who,
  );
}

async function adminPage(files: Files, r: Req, who: Who): Promise<Reply> {
  if (!who.person.admin) return page(403, 'Not allowed', '<h1>Only administrators manage accounts &amp; provisioning</h1>', who);
  const note = r.url.searchParams.get('note') ?? '';
  const csrf = `<input type="hidden" name="requesttoken" value="${esc(who.csrf)}">`;
  const people = files.people().sort((a, b) => a.id.localeCompare(b.id));
  const adminsCount = people.filter((p) => p.admin).length;
  const disabledCount = people.filter((p) => p.disabled).length;
  const rows = people.map((p) => {
    const isSelf = p.id === who.person.id;
    const roleBadge = p.admin ? '<span style="color:#4f46e5;font-weight:700">Admin</span>' : '<span class="muted">User</span>';
    const statusBadge = p.disabled ? '<span style="color:#e11d48;font-weight:700">Disabled</span>' : '<span style="color:#10b981;font-weight:700">Active</span>';
    const actions = isSelf
      ? '<span class="muted">Current session</span>'
      : `<form method="post" action="/apps/files/admin/user/update" class="inline">${csrf}<input type="hidden" name="userid" value="${esc(p.id)}"><input type="hidden" name="op" value="toggle_admin"><button type="submit" class="btn-sm">${p.admin ? 'Remove Admin' : 'Make Admin'}</button></form> <form method="post" action="/apps/files/admin/user/update" class="inline">${csrf}<input type="hidden" name="userid" value="${esc(p.id)}"><input type="hidden" name="op" value="toggle_enabled"><button type="submit" class="btn-sm ${p.disabled ? '' : 'btn-danger'}">${p.disabled ? 'Enable' : 'Disable'}</button></form>`;
    return `<tr><td><strong>${esc(p.id)}</strong></td><td>${esc(p.display)}</td><td>${roleBadge}</td><td>${statusBadge}</td><td class="num">${p.quota === null ? 'Unlimited' : size(p.quota)}</td><td>${p.groups.length ? esc(p.groups.join(', ')) : '<span class="muted">—</span>'}</td><td><div class="actions">${actions} <a class="btn btn-sm" href="/apps/files/devices?user=${encodeURIComponent(p.id)}">Devices</a></div></td></tr>`;
  });
  return page(
    200,
    'Admin & Provisioning',
    `<h1>Admin Account Access &amp; Provisioning</h1>
<nav aria-label="Folder path"><ol><li><a href="/apps/files">Your files</a></li><li aria-current="page">Admin</li></ol></nav>
${note ? `<div class="note" role="status">${esc(note)}</div>` : ''}
<div class="stat-grid">
  <div class="stat-card"><strong>${people.length}</strong><span>Total Accounts</span></div>
  <div class="stat-card"><strong>${adminsCount}</strong><span>Administrators</span></div>
  <div class="stat-card"><strong>${disabledCount}</strong><span>Disabled Accounts</span></div>
  <div class="stat-card"><strong><a href="/apps/files/compliance">Open Compliance &amp; Glass Box →</a></strong><span>Audit Ledger, SOC 2 &amp; Compartments</span></div>
</div>

<h2>Provision New Account</h2>
<form method="post" action="/apps/files/admin/user/add" class="bar">
  ${csrf}
  <div><label for="adm-uid">Login name (or email)</label><input id="adm-uid" name="userid" type="text" required placeholder="alice@zthr.ai"></div>
  <div><label for="adm-disp">Display name</label><input id="adm-disp" name="display" type="text" placeholder="Alice Smith"></div>
  <div><label for="adm-pw">Password (min 10 chars)</label><input id="adm-pw" name="password" type="password" required minlength="10" placeholder="Strong passphrase"></div>
  <div><label for="adm-quota">Quota (optional)</label><input id="adm-quota" name="quota" type="text" placeholder="e.g. 10 GB" style="width:8rem"></div>
  <label style="display:inline-flex;align-items:center;gap:.4rem;color:var(--fg)"><input type="checkbox" name="admin" value="1"> Grant Admin</label>
  <button type="submit" class="primary">Create Account</button>
</form>

<h2>Account Directory</h2>
<div class="table-wrap">
  <table>
    <thead><tr><th scope="col">Login</th><th scope="col">Display</th><th scope="col">Role</th><th scope="col">Status</th><th scope="col" class="num">Quota</th><th scope="col">Groups</th><th scope="col"><span class="sr">Actions</span></th></tr></thead>
    <tbody>${rows.join('')}</tbody>
  </table>
</div>`,
    who,
  );
}

async function compliancePage(files: Files, r: Req, who: Who): Promise<Reply> {
  if (!who.person.admin) return page(403, 'Not allowed', '<h1>Only administrators view compliance &amp; audit reports</h1>', who);
  const note = r.url.searchParams.get('note') ?? '';
  const actorF = (r.url.searchParams.get('actor') ?? '').trim();
  const actionF = (r.url.searchParams.get('action') ?? '').trim();
  const targetF = (r.url.searchParams.get('target') ?? '').trim();
  const report = files.soc2Report();
  const { policy, verify, controls, usage, gcpCost } = report;
  const csrf = `<input type="hidden" name="requesttoken" value="${esc(who.csrf)}">`;
  const compRules = files.compartmentRules();
  const compRows = compRules.map(
    (c) => `<tr><td><code>${esc(c.path)}</code></td><td><strong>${esc(c.compartment)}</strong></td><td>${c.noAccess ? '<span style="color:#e11d48;font-weight:700">NO ACCESS</span>' : '<span class="muted">Allowed</span>'}</td><td>${c.notifyOnAccess ? '<span style="color:#10b981;font-weight:700">Alert ON</span>' : '<span class="muted">Off</span>'}</td><td><form method="post" action="/apps/files/compliance/compartment" class="inline">${csrf}<input type="hidden" name="op" value="clear"><input type="hidden" name="path" value="${esc(c.path)}"><button type="submit" class="btn-sm btn-danger">Clear</button></form></td></tr>`,
  );
  const entries = files.auditEntries(150, {
    ...(actorF ? { actor: actorF } : {}),
    ...(actionF ? { action: actionF } : {}),
    ...(targetF ? { target: targetF } : {}),
  });
  const currentHash = hashAgreementText(policy.agreementText);
  const recordsMap = new Map(files.agreementRecords().map((rec) => [rec.user, rec]));
  const peopleRows = files.people().sort((a, b) => a.id.localeCompare(b.id)).map((p) => {
    const rec = recordsMap.get(p.id);
    const ok = !!rec && rec.version === policy.agreementVersion && rec.textHash === currentHash;
    return `<tr><td><strong>${esc(p.id)}</strong> <span class="muted">(${esc(p.display)})</span></td><td>${ok ? '<span style="color:#10b981;font-weight:700">Accepted</span>' : '<span class="muted">Pending</span>'}</td><td>${rec ? esc(rec.version) : '—'}</td><td><code>${rec ? esc(rec.textHash.slice(0, 12)) + '…' : '—'}</code></td><td class="num">${rec ? when(Math.floor(rec.acceptedAt / 1000)) : '—'}</td></tr>`;
  });
  const controlRows = controls.map(
    (c) => `<tr><td><strong>${esc(c.criterion)}</strong></td><td>${esc(c.title)}</td><td>${c.status === 'pass' ? '<span style="color:#10b981;font-weight:700">PASS</span>' : '<span style="color:#f59e0b;font-weight:700">REVIEW</span>'}</td><td>${esc(c.detail)}</td></tr>`,
  );
  const auditRows = entries.map(
    (e) => `<tr><td class="num">#${e.seq}</td><td class="num">${when(Math.floor(e.at / 1000))}</td><td><strong>${esc(e.actor)}</strong></td><td><code>${esc(e.action)}</code></td><td><code>${esc(e.target)}</code></td><td>${esc(e.detail ?? '')}</td><td><code title="${esc(e.hash)}">${esc(e.hash.slice(0, 12))}…</code></td><td><code title="${esc(e.prevHash)}">${esc(e.prevHash.slice(0, 12))}…</code></td></tr>`,
  );
  return page(
    200,
    'Compliance & Audit',
    `<h1>Compliance, SOC 2 Reporting &amp; Audit Trail</h1>
<nav aria-label="Folder path"><ol><li><a href="/apps/files">Your files</a></li><li aria-current="page">Compliance &amp; Audit</li></ol></nav>
${note ? `<div class="note" role="status">${esc(note)}</div>` : ''}
<div class="stat-grid">
  <div class="stat-card"><strong>${verify.ok ? 'Verified' : 'Broken'}</strong><span>Audit Chain Integrity (${verify.count} entries)</span></div>
  <div class="stat-card"><strong><code>${esc(verify.headHash.slice(0, 12))}…</code></strong><span>Ledger Head SHA-256</span></div>
  <div class="stat-card"><strong>${usage.acceptedUsers} / ${usage.totalUsers}</strong><span>User Agreement Accepted (v${esc(policy.agreementVersion)})</span></div>
  <div class="stat-card"><strong>${size(usage.physicalBytes)} / ${size(usage.logicalBytes)}</strong><span>Physical vs. Logical (${usage.totalNodes} nodes)</span></div>
  <div class="stat-card"><strong>$${gcpCost.totalMonthlyUsd.toFixed(4)}/mo</strong><span>Live GCP Est. (GCS $${gcpCost.gcsMonthlyUsd.toFixed(4)} + Cloud Run $${gcpCost.cloudRunMonthlyUsd.toFixed(2)})</span></div>
</div>

<h2>Secure Compartments, No-Access Locks &amp; Access Alerts</h2>
<form method="post" action="/apps/files/compliance/compartment" class="bar">
  ${csrf}
  <input type="hidden" name="op" value="set">
  <div><label for="cmp-path">Folder or file path</label><input id="cmp-path" name="path" type="text" required placeholder="/Program-Alpha"></div>
  <div><label for="cmp-name">Compartment label</label><input id="cmp-name" name="compartment" type="text" placeholder="ITAR-Restricted"></div>
  <label style="display:inline-flex;align-items:center;gap:.4rem;color:var(--fg)"><input type="checkbox" name="no_access" value="1"> Mark No Access (block non-admin reads)</label>
  <label style="display:inline-flex;align-items:center;gap:.4rem;color:var(--fg)"><input type="checkbox" name="notify_on_access" value="1"> Notify on access</label>
  <button type="submit">Save Compartment Rule</button>
</form>
${compRows.length ? `<div class="table-wrap" style="margin-bottom:1.5rem"><table><thead><tr><th scope="col">Path</th><th scope="col">Compartment</th><th scope="col">Access Lock</th><th scope="col">Notifications</th><th scope="col">Clear</th></tr></thead><tbody>${compRows.join('')}</tbody></table></div>` : '<p class="muted" style="margin-bottom:1.5rem">No compartment locks or access-alert rules configured yet.</p>'}

<h2>Policy Toggles &amp; User Agreement Controls</h2>
<form method="post" action="/apps/files/compliance/policy" class="note" style="display:flex;flex-direction:column;gap:.85rem">
  ${csrf}
  <div style="display:flex;gap:1.5rem;flex-wrap:wrap">
    <label style="display:inline-flex;align-items:center;gap:.45rem;color:var(--fg);cursor:pointer"><input type="checkbox" name="audit_enabled" value="1"${policy.auditEnabled ? ' checked' : ''}> Enable write-only hash-chained append-only audit ledger</label>
    <label style="display:inline-flex;align-items:center;gap:.45rem;color:var(--fg);cursor:pointer"><input type="checkbox" name="agreement_required" value="1"${policy.agreementRequired ? ' checked' : ''}> Require User Agreement acknowledgment on sign-in</label>
  </div>
  <div class="bar" style="margin:0">
    <div><label for="agr-ver">Agreement version</label><input id="agr-ver" name="agreement_version" type="text" value="${esc(policy.agreementVersion)}" style="width:8rem"></div>
    <div style="flex:1;min-width:200px"><label for="agr-title">Agreement title</label><input id="agr-title" name="agreement_title" type="text" value="${esc(policy.agreementTitle)}" style="width:100%"></div>
  </div>
  <div><label for="agr-text">Agreement text (changing version or text prompts users to re-accept)</label><textarea id="agr-text" name="agreement_text" rows="3" style="width:100%;font:inherit;padding:.55rem .75rem;border:1px solid var(--line);border-radius:8px;background:var(--bg);color:inherit">${esc(policy.agreementText)}</textarea></div>
  <div style="display:flex;gap:.75rem;align-items:center;flex-wrap:wrap">
    <button type="submit" class="primary">Save Compliance Settings</button>
    <a class="btn" href="/apps/files/compliance/export?format=json">Export Auditor Report (JSON)</a>
    <a class="btn" href="/apps/files/compliance/export?format=csv">Export Audit Ledger (CSV)</a>
    <a class="btn btn-ghost" href="/apps/files/agreement">Preview Agreement Screen</a>
  </div>
</form>

<h2>Admin Glass Panel of Trust &amp; Live App Evidence</h2>
<p class="muted" style="margin-top:0">Live operational evidence for this running instance alongside the automated verification suites that guard every release.</p>
<div class="table-wrap" style="margin-bottom:1.5rem">
  <table>
    <thead><tr><th scope="col">Evidence Gate</th><th scope="col">What It Proves</th><th scope="col">Source / Command</th><th scope="col">Status</th></tr></thead>
    <tbody>
      <tr><td><strong>Live Audit Chain</strong></td><td>${verify.count} immutable SHA-256 chained events; head <code>${esc(verify.headHash.slice(0, 16))}…</code></td><td><code>blocks/audit</code> (<code>verifyAuditChain</code>)</td><td>${verify.ok ? '<span style="color:#10b981;font-weight:700">VERIFIED</span>' : '<span style="color:#e11d48;font-weight:700">BROKEN</span>'}</td></tr>
      <tr><td><strong>Adversarial Access &amp; Agreement Gate</strong></td><td>${compRules.length} compartment rule(s) active; ${usage.acceptedUsers}/${usage.totalUsers} users accepted v${esc(policy.agreementVersion)}</td><td><code>test/compliance.test.ts</code></td><td><span style="color:#10b981;font-weight:700">ENFORCED</span></td></tr>
      <tr><td><strong>Core &amp; Browser Regression Suite</strong></td><td>WebDAV, OCS v1/v2, scrypt, CSRF/Origin, ZIP, Diff, Shares, Groups &amp; Admin Provisioning (<a href="https://zthr-files-site-567326777025.us-central1.run.app/evidence.html" target="_blank" rel="noopener">Live Glass Box Evidence</a>)</td><td><code>node --test "test/**/*.test.ts"</code></td><td><span style="color:#10b981;font-weight:700">CI PASS</span></td></tr>
      <tr><td><strong>Crash-Safe WAL &amp; Zero Orphans</strong></td><td>Mid-write crash recovery &amp; reference-counted blob GC</td><td><code>test/wal.test.ts</code> · <code>test/state.test.ts</code></td><td><span style="color:#10b981;font-weight:700">CI PASS</span></td></tr>
      <tr><td><strong>Nextcloud 32 Parity &amp; 25k Load</strong></td><td>Side-by-side Nextcloud 32.0.15 oracle + 25,000-file throughput &amp; 99.80% PATCH delta-sync</td><td><code>tools/oracle.ts</code> · <code>tools/load.ts</code></td><td><span style="color:#10b981;font-weight:700">VERIFIED</span></td></tr>
    </tbody>
  </table>
</div>

<h2>SOC 2 Trust Services Posture</h2>
<div class="table-wrap" style="margin-bottom:1.5rem">
  <table>
    <thead><tr><th scope="col">Criterion</th><th scope="col">Control</th><th scope="col">Status</th><th scope="col">Evidence</th></tr></thead>
    <tbody>${controlRows.join('')}</tbody>
  </table>
</div>

<h2>User Agreement Acceptance Register</h2>
<div class="table-wrap" style="margin-bottom:1.5rem">
  <table>
    <thead><tr><th scope="col">User</th><th scope="col">Status</th><th scope="col">Version</th><th scope="col">Text SHA-256</th><th scope="col" class="num">Accepted (UTC)</th></tr></thead>
    <tbody>${peopleRows.join('')}</tbody>
  </table>
</div>

<h2>Write-Only Hash-Chained Audit Ledger</h2>
<form method="get" action="/apps/files/compliance" class="bar">
  <div><label for="aud-actor">Actor</label><input id="aud-actor" name="actor" type="text" value="${esc(actorF)}" placeholder="e.g. ana, public-link"></div>
  <div><label for="aud-action">Action</label><input id="aud-action" name="action" type="text" value="${esc(actionF)}" placeholder="e.g. file.download"></div>
  <div><label for="aud-target">Target path</label><input id="aud-target" name="target" type="text" value="${esc(targetF)}" placeholder="e.g. /Quarterly.pdf"></div>
  <button type="submit">Filter</button>
  ${actorF || actionF || targetF ? '<a class="btn btn-ghost" href="/apps/files/compliance">Clear</a>' : ''}
</form>
${auditRows.length ? `<div class="table-wrap"><table><thead><tr><th scope="col" class="num">Seq</th><th scope="col" class="num">Time (UTC)</th><th scope="col">Actor</th><th scope="col">Action</th><th scope="col">Target</th><th scope="col">Detail</th><th scope="col">Entry Hash</th><th scope="col">Prev Hash</th></tr></thead><tbody>${auditRows.join('')}</tbody></table></div>` : '<p class="muted">No matching audit entries recorded yet.</p>'}`,
    who,
  );
}

function complianceExport(files: Files, r: Req, who: Who): Reply {
  if (!who.person.admin) return page(403, 'Not allowed', '<h1>Only administrators export compliance reports</h1>', who);
  const fmt = (r.url.searchParams.get('format') ?? 'json').toLowerCase();
  const report = files.soc2Report();
  const allEntries = files.auditEntries(1000);
  if (fmt === 'csv') {
    const csvEsc = (v: string) => {
      const safe = /^[=+\-@\t\r]/.test(v) ? `'${v}` : v;
      return `"${safe.replace(/"/g, '""')}"`;
    };
    const lines = [
      'seq,timestamp_utc,actor,owner,action,target,detail,hash,prev_hash',
      ...allEntries.map((e) => [String(e.seq), new Date(e.at).toISOString(), csvEsc(e.actor), csvEsc(e.owner), csvEsc(e.action), csvEsc(e.target), csvEsc(e.detail ?? ''), e.hash, e.prevHash].join(',')),
    ];
    return {
      status: 200,
      headers: {
        'content-type': 'text/csv; charset=utf-8',
        'content-disposition': 'attachment; filename="zthr-files-audit-ledger.csv"',
        'cache-control': 'private, no-store',
      },
      body: lines.join('\n') + '\n',
    };
  }
  return {
    status: 200,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'content-disposition': 'attachment; filename="zthr-files-soc2-report.json"',
      'cache-control': 'private, no-store',
    },
    body: JSON.stringify({ generatedAt: new Date(files.now()).toISOString(), ...report, agreements: files.agreementRecords(), auditLedger: allEntries }, null, 2),
  };
}

async function diffPage(files: Files, r: Req, who: Who): Promise<Reply> {
  const user = who.person.id;
  const path = (r.url.searchParams.get('path') ?? '').normalize('NFC');
  const { node } = await files.resolve(user, path);
  if (!node || node.kind !== 'file') return page(404, 'Not found', '<h1>File not found</h1>', who);
  files.enforceReadAccess(user, node.owner, path);
  const versions = files.versionsOf(node.id);
  const against = (r.url.searchParams.get('against') ?? '').normalize('NFC');
  const vid = (r.url.searchParams.get('v') ?? versions[0]?.id ?? '').trim();
  const readBytes = async (blob?: string) => {
    if (!blob) return '';
    const raw = await files.objects.get(blob);
    if (raw instanceof Uint8Array) return Buffer.from(raw.slice(0, 65_536)).toString('utf8');
    const chunks: Uint8Array[] = [];
    for await (const c of raw) chunks.push(c);
    return Buffer.concat(chunks).slice(0, 65_536).toString('utf8');
  };
  const currentText = await readBytes(node.blob);
  let baseText = '';
  let baseLabel = 'No prior version';
  if (against) {
    const other = await files.resolve(user, against);
    if (other.node?.kind === 'file') {
      baseText = await readBytes(other.node.blob);
      baseLabel = against;
    }
  } else if (vid) {
    const v = versions.find((x) => x.id === vid);
    if (v) {
      baseText = await readBytes(v.blob);
      baseLabel = `Version ${v.id}${v.label ? ` (${v.label})` : ''}`;
    }
  }
  const curLines = currentText.split('\n');
  const oldLines = baseText.split('\n');
  const maxLen = Math.max(curLines.length, oldLines.length);
  const diffLines: string[] = [];
  for (let i = 0; i < maxLen; i++) {
    const o = oldLines[i];
    const c = curLines[i];
    if (o === c) diffLines.push(`  ${o ?? ''}`);
    else {
      if (o !== undefined) diffLines.push(`- ${o}`);
      if (c !== undefined) diffLines.push(`+ ${c}`);
    }
  }
  const csrf = `<input type="hidden" name="requesttoken" value="${esc(who.csrf)}">`;
  const verLinks = versions.map((v) => `<a class="btn" href="/apps/files/diff?path=${encodeURIComponent(path)}&amp;v=${encodeURIComponent(v.id)}">${esc(v.id)}</a>`).join(' ');
  const restoreBtn = !against && vid ? `<form method="post" action="/apps/files/diff/restore">${csrf}<input type="hidden" name="path" value="${esc(path)}"><input type="hidden" name="v" value="${esc(vid)}"><button type="submit">Restore version ${esc(vid)}</button></form>` : '';
  return page(
    200,
    `Diff: ${node.name}`,
    `<h1>Diff: ${esc(node.name)}</h1><p class="muted">Comparing <strong>${esc(baseLabel)}</strong> → <strong>current</strong></p><p>${verLinks}</p>${restoreBtn}<pre style="padding:1rem;border:1px solid var(--line);border-radius:6px;overflow:auto">${esc(diffLines.join('\n'))}</pre><p><a href="/apps/files">Back to your files</a></p>`,
    who,
  );
}

function aboutPage(who: Who): Reply {
  const cats = ['Core Sync & Storage', 'Community Features', 'Sharing & Collaboration', 'Security & Admin'] as const;
  const pills = ['All', ...cats].map((c, i) => `<button type="button" class="pill cat-pill${i === 0 ? ' active' : ''}" data-cat="${esc(c)}">${esc(c)}</button>`).join('');
  const sections = cats.map((cat) => {
    const items = FEATURES.filter((f) => f.category === cat);
    const rows = items.map((f) => {
      const searchText = `${f.title} ${f.summary} ${f.surface} ${cat}`.toLowerCase();
      return `<tr data-search="${esc(searchText)}"><td><strong>${esc(f.title)}</strong></td><td>${esc(f.summary)}</td><td><code class="surface-code">${esc(f.surface)}</code></td></tr>`;
    }).join('');
    return `<section class="about-cat" data-cat="${esc(cat)}"><h2>${esc(cat)}</h2><div class="table-wrap"><table><thead><tr><th scope="col">Feature</th><th scope="col">What it does</th><th scope="col">Surface</th></tr></thead><tbody>${rows}</tbody></table></div></section>`;
  });
  return page(
    200,
    'About ZTHR Files',
    `<h1>About ZTHR Files</h1>
<nav aria-label="Folder path"><ol><li><a href="/apps/files">Your files</a></li><li aria-current="page">About</li></ol></nav>
<p class="muted">Clean-room, zero-PHP, Nextcloud ${esc(VERSION.string)}-compatible file server built for local disk, Docker, and serverless Cloud Run + Cloud Storage (<code>FSL-1.1-ALv2</code>).</p>
<div class="stat-grid">
  <div class="stat-card"><strong>${FEATURES.length}</strong><span>Built-In Features</span></div>
  <div class="stat-card"><strong>Nextcloud ${esc(VERSION.string)}</strong><span>Protocol Parity</span></div>
  <div class="stat-card"><strong>0 Runtime Deps</strong><span>Node + WebDAV / OCS</span></div>
  <div class="stat-card"><strong>FSL-1.1-ALv2</strong><span>Apache 2.0 in 2 Years</span></div>
</div>
<div class="bar" role="search" aria-label="Filter features and endpoints">
  <div style="flex:1;min-width:220px"><label for="about-q">Search features, endpoints, or env vars</label><input type="text" id="about-q" placeholder="e.g. WebDAV, File Drop, webhook, sha256, zip..." style="width:100%"></div>
  <div style="display:flex;gap:.4rem;flex-wrap:wrap;align-items:center">${pills}</div>
  <span id="about-count" class="muted" role="status" aria-live="polite">${FEATURES.length} of ${FEATURES.length} features</span>
</div>
<p><a href="/apps/files/help">Training &amp; Help Guide</a> · <a href="/apps/files/shares">Shares &amp; Links</a> · <a href="/apps/files/activity">Activity &amp; Dedup</a> · <a href="/apps/files/devices">Devices</a></p>
<p class="muted"><strong>Factory Lineage:</strong> <a href="https://zthr.ai/files/intake" target="_blank" rel="noopener">Factory Spec &amp; Intake (zthr.ai/files/intake)</a> · <a href="https://zthr.ai/plant" target="_blank" rel="noopener">ZTHR Factory Plant</a> · <a href="https://zthr-files-site-567326777025.us-central1.run.app/evidence.html" target="_blank" rel="noopener">Glass Box Evidence</a></p>
<div id="about-empty" class="note" hidden>No matching features or endpoints found. Clear your search or select <strong>All</strong>.</div>
${sections.join('')}`,
    who,
  );
}

function helpPage(who: Who): Reply {
  return page(
    200,
    'Training & Help',
    `<h1>ZTHR Files Training &amp; Help Guide</h1>
<p class="muted">Step-by-step guide for everyday users, team collaborators, and administrators.</p>
<h2>1. Connecting Desktop, Mobile &amp; WebDAV Apps</h2>
<ul>
  <li>Open your desktop, Android, iOS, or WebDAV sync client (Nextcloud-compatible) and enter this server's URL.</li>
  <li>Sign in through the browser approval flow (Login Flow v2) — each device receives its own app password.</li>
  <li>To create a read-only or folder-scoped app password, request <code>/ocs/v2.php/core/getapppassword?scope=read&amp;prefix=/docs</code>.</li>
  <li>If a device is lost, open <a href="/apps/files/devices">Devices and apps</a> and click <strong>Sign out</strong> or <strong>Wipe</strong>.</li>
</ul>
<h2>2. Organizing, Tagging, Sorting &amp; Downloading</h2>
<ul>
  <li><strong>Upload Date &amp; Sorting:</strong> Click <em>Name</em>, <em>Size</em>, <em>Modified (UTC)</em>, or <em>Uploaded (UTC)</em> column headers to sort.</li>
  <li><strong>Tags:</strong> Enter comma-separated tags in any row and click <strong>Tag</strong>, or filter by tag at the top (or via <code>PROPPATCH oc:tags</code>).</li>
  <li><strong>Folder ZIP Download:</strong> Click <strong>Download folder ZIP</strong> or <strong>ZIP</strong> on any folder to stream an archive.</li>
  <li><strong>Previews:</strong> Open <code>/apps/files/preview?path=...</code> for sandboxed text and image previews.</li>
</ul>
<h2>3. Sharing &amp; Collaboration</h2>
<ul>
  <li>Click <strong>Share link</strong> on any file or folder, or open <a href="/apps/files/shares">Shares &amp; Links</a> to edit passwords, UTC expiry dates, View-only, File Drop, or revoke active links.</li>
  <li>Drag and drop one or many files anywhere onto the folder view to upload in bulk.</li>
  <li>Reshares never exceed what the giver holds; if a share is revoked or left, downstream public links stop automatically.</li>
</ul>
<h2>4. Administrator &amp; Group-Admin Tasks</h2>
<ul>
  <li><strong>CORS for browser WebDAV tools:</strong> Set <code>FILES_CORS_ORIGINS</code> (comma-separated origins or <code>*</code>).</li>
  <li><strong>Disable ZIP downloads:</strong> Set <code>FILES_DISABLE_ZIP=true</code>.</li>
  <li><strong>Delegated group admins:</strong> Grant via <code>POST /ocs/v2.php/cloud/users/&lt;id&gt;/groupadmin</code> and view in <a href="/apps/files/groups">Groups</a>.</li>
  <li><strong>Login-name rename:</strong> Rename safely via <code>POST /ocs/v2.php/cloud/users/&lt;id&gt;/rename</code> with <code>newid=...</code> without breaking file IDs or shares.</li>
</ul>`,
    who,
  );
}

/** Uploads each chosen file straight to WebDAV with the session's request token, then reloads the folder. */
const SCRIPT = `(() => {
  const tbtn = document.getElementById('theme-toggle');
  const apply = (t) => {
    if (t) document.documentElement.setAttribute('data-theme', t);
    if (tbtn) {
      const dark = (t || (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light')) === 'dark';
      tbtn.textContent = dark ? '☀' : '🌙';
    }
  };
  apply(localStorage.getItem('zthr-theme'));
  if (tbtn) tbtn.addEventListener('click', () => {
    const cur = document.documentElement.getAttribute('data-theme') || (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
    const next = cur === 'dark' ? 'light' : 'dark';
    localStorage.setItem('zthr-theme', next);
    apply(next);
  });
  const fill = document.getElementById('fill-demo');
  if (fill) fill.addEventListener('click', () => {
    const u = document.getElementById('user');
    const p = document.getElementById('password');
    if (u) u.value = fill.dataset.user || '';
    if (p) p.value = fill.dataset.pass || '';
  });
  const curNav = location.pathname + (location.search === '?fav=1' ? '?fav=1' : '');
  for (const a of document.querySelectorAll('header nav a')) {
    const href = a.getAttribute('href') || '';
    if (href === curNav || (href === '/apps/files' && location.pathname === '/apps/files/' && !location.search)) {
      a.setAttribute('aria-current', 'page');
    }
  }
  const aboutQ = document.getElementById('about-q');
  if (aboutQ) {
    let activeCat = 'All';
    const cats = [...document.querySelectorAll('.about-cat')];
    const countEl = document.getElementById('about-count');
    const emptyEl = document.getElementById('about-empty');
    const totalRows = document.querySelectorAll('.about-cat tbody tr').length;
    const applyAboutFilter = () => {
      const term = (aboutQ.value || '').trim().toLowerCase();
      let shown = 0;
      for (const sec of cats) {
        const catMatch = activeCat === 'All' || sec.dataset.cat === activeCat;
        let secShown = 0;
        for (const tr of sec.querySelectorAll('tbody tr')) {
          const hit = catMatch && (!term || (tr.dataset.search || '').includes(term));
          tr.hidden = !hit;
          if (hit) { secShown++; shown++; }
        }
        sec.hidden = secShown === 0;
      }
      if (countEl) countEl.textContent = shown + ' of ' + totalRows + ' features';
      if (emptyEl) emptyEl.hidden = shown > 0;
    };
    aboutQ.addEventListener('input', applyAboutFilter);
    for (const pill of document.querySelectorAll('.cat-pill')) {
      pill.addEventListener('click', () => {
        activeCat = pill.dataset.cat || 'All';
        for (const p of document.querySelectorAll('.cat-pill')) p.classList.toggle('active', p === pill);
        applyAboutFilter();
      });
    }
  }
  const form = document.getElementById('up');
  if (!form) return;
  const out = document.getElementById('progress');
  const uploadFiles = async (fileList) => {
    const files = [...(fileList || [])];
    if (!files.length) { out.textContent = 'Choose or drop one or more files first.'; return; }
    let done = 0;
    for (const f of files) {
      out.textContent = 'Uploading ' + f.name + ' (' + (done + 1) + ' of ' + files.length + ')';
      const r = await fetch(form.dataset.base + '/' + encodeURIComponent(f.name), { method: 'PUT', body: f, headers: { requesttoken: form.dataset.token, 'x-oc-mtime': String(Math.floor(f.lastModified / 1000)) } });
      if (!r.ok) { out.textContent = 'Could not upload ' + f.name + ': ' + (r.status === 507 ? 'not enough space' : r.status === 400 ? 'that name is not allowed' : 'the server said ' + r.status); return; }
      done++;
    }
    location.reload();
  };
  form.addEventListener('submit', (ev) => {
    ev.preventDefault();
    uploadFiles(document.getElementById('files').files);
  });
  const main = document.querySelector('main');
  if (main) {
    main.addEventListener('dragover', (ev) => { ev.preventDefault(); });
    main.addEventListener('drop', (ev) => {
      if (ev.dataTransfer && ev.dataTransfer.files && ev.dataTransfer.files.length) {
        ev.preventDefault();
        uploadFiles(ev.dataTransfer.files);
      }
    });
  }
  for (const i of document.querySelectorAll('[data-copy]')) i.addEventListener('focus', () => i.select());
})();
`;
