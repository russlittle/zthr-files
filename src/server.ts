/**
 * The router: one HTTP server answering the paths Nextcloud's apps call. It signs each request in, sends it to
 * WebDAV, OCS or a page, and records every request as one structured log line (method, route, status, time, who),
 * never with a password, a token or a file name in it.
 */
import { randomBytes } from 'node:crypto';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { clientIpByHops } from '../blocks/access-policy/index.ts';
import type { Files } from './app.ts';
import { authenticate, davError, header, json, send, statusOf, type Reply, type Req } from './http.ts';
import { ocs, ocsRoute } from './ocs.ts';
import { link, loginFlow, status, wipe } from './pages.ts';
import { davPath, webdav } from './webdav.ts';
import { cookieAuth, web } from './web.ts';

export interface ServeOptions {
  /** The address people use, when a proxy sits in front; otherwise it is read from the request. */
  readonly origin?: string;
  readonly log?: (line: Record<string, unknown>) => void;
  /**
   * How many proxies the deployment puts in front (Cloud Run: 1). Each appends the address it saw to
   * X-Forwarded-For, so the client's address is that many entries from the right; anything to the left of it was
   * written by the client and is never trusted. With 0 the header is ignored and the connection's address is used.
   */
  readonly proxyHops?: number;
  /** Allowed CORS origins for cross-origin WebDAV/OCS requests (or ['*']). */
  readonly corsOrigins?: readonly string[];
}

const READS = new Set(['GET', 'HEAD', 'PROPFIND', 'OPTIONS', 'REPORT']);

function corsHeaders(r: Req, origins: readonly string[] | undefined): Record<string, string> {
  if (!origins?.length || !(r.path.startsWith('/remote.php') || r.path.startsWith('/ocs/'))) return {};
  const reqOrigin = header(r, 'origin');
  if (!reqOrigin) return {};
  const allow = origins.includes('*') ? '*' : origins.includes(reqOrigin) ? reqOrigin : '';
  if (!allow) return {};
  return {
    'access-control-allow-origin': allow,
    'access-control-allow-methods': 'GET, HEAD, PUT, POST, DELETE, OPTIONS, PROPFIND, PROPPATCH, MKCOL, COPY, MOVE, LOCK, UNLOCK',
    'access-control-allow-headers': 'Authorization, Content-Type, Depth, Destination, If, If-Match, If-None-Match, Lock-Token, Overwrite, Range, X-Requested-With, OCS-APIRequest',
    'access-control-expose-headers': 'DAV, ETag, OC-ETag, OC-FileId, OC-Checksum, X-Request-Id',
    ...(allow !== '*' ? { 'access-control-allow-credentials': 'true', vary: 'Origin' } : {}),
  };
}

const routeOf = (path: string) => (path.startsWith('/remote.php') ? 'dav' : path.startsWith('/ocs/') ? 'ocs' : path.startsWith('/s/') ? 'link' : path.startsWith('/index.php/login') ? 'login' : path.split('/').slice(0, 2).join('/') || '/');

export function handler(files: Files, o: ServeOptions = {}) {
  return async (raw: IncomingMessage, res: ServerResponse) => {
    const started = Date.now();
    const headers = Object.fromEntries(Object.entries(raw.headers).map(([k, v]) => [k, Array.isArray(v) ? v.join(', ') : (v ?? '')]));
    const proto = (headers['x-forwarded-proto'] ?? '').split(',')[0]?.trim() || 'http';
    const host = headers['host'] ?? 'localhost';
    const origin = o.origin ?? `${proto}://${host}`;
    let url: URL;
    try {
      url = new URL(raw.url ?? '/', origin);
    } catch {
      res.writeHead(400).end();
      return;
    }
    // The apps reach some endpoints with and without index.php; both mean the same.
    const path = url.pathname.replace(/^\/index\.php(?=\/(apps|ocs|s)\/)/, '');
    const r: Req = { method: (raw.method ?? 'GET').toUpperCase(), url, path, headers, ip: clientIpByHops(headers['x-forwarded-for'], raw.socket.remoteAddress ?? '', o.proxyHops ?? 0), raw };
    const cors = corsHeaders(r, o.corsOrigins);
    if (r.method === 'OPTIONS' && Object.keys(cors).length && header(r, 'access-control-request-method')) {
      await send(res, r.method, { status: 204, headers: { ...wireHeaders(path, { status: 204 }), ...cors } });
      return;
    }
    let out: Reply;
    try {
      out = await route(files, r, origin);
      // A change is answered only once it is in the log, so nothing a client was told is saved can be lost.
      if (!READS.has(r.method)) await files.state.flush();
    } catch (e) {
      const s = statusOf(e);
      out = path.startsWith('/remote.php') ? davError(s.status, s.message) : json(s.status, { message: s.message });
      if (s.retryAfter) out.headers = { ...(out.headers ?? {}), 'retry-after': String(s.retryAfter) };
      if (s.status >= 500) o.log?.({ severity: 'ERROR', message: e instanceof Error ? e.stack : String(e) });
    }
    if (out.status === 401 && !out.headers?.['www-authenticate']) out.headers = { ...(out.headers ?? {}), 'www-authenticate': 'Basic realm="Files", charset="UTF-8"' };
    out.headers = { ...wireHeaders(path, out), ...cors, ...(out.headers ?? {}) };
    try {
      await send(res, r.method, out);
    } catch {
      res.destroy();
    }
    o.log?.({ severity: out.status >= 500 ? 'ERROR' : 'INFO', httpRequest: { requestMethod: r.method, status: out.status, latency: `${(Date.now() - started) / 1000}s` }, route: routeOf(path), user: r.person ? 'signed-in' : 'anonymous' });
  };
}

/**
 * The headers Nextcloud puts on answers whatever the route, so a client that reads them finds them here too: a
 * request id on every answer but status.php and a WebDAV error (Nextcloud adds it after a WebDAV method completes,
 * so an exception goes without), and, as PHP does, text/html on an empty WebDAV answer other than 204 and 304.
 */
export function wireHeaders(path: string, out: Reply): Record<string, string> {
  const h: Record<string, string> = {};
  const dav = path.startsWith('/remote.php');
  if (path !== '/status.php' && !(dav && out.status >= 400)) h['x-request-id'] = randomBytes(15).toString('base64url');
  const empty = out.body === undefined || out.body === '' || (out.body instanceof Uint8Array && out.body.length === 0);
  if (dav && empty && out.status !== 204 && out.status !== 304 && !out.headers?.['content-type']) h['content-type'] = 'text/html; charset=UTF-8';
  return h;
}

const signedIn = (files: Files, r: Req) => authenticate(files, r);

async function route(files: Files, r: Req, origin: string): Promise<Reply> {
  const p = r.path;
  if (p === '/status.php') return status();
  if (p === '/' || p === '/index.php') return { status: 303, headers: { location: '/apps/files' } };
  if (p === '/login' || p === '/logout' || p.startsWith('/apps/files') || p === '/index.php/core/preview' || p === '/core/img/logo/logo.svg' || p === '/apps/theming/img/background/zthr-bg.svg') return web(files, r, origin);
  if (p === '/.well-known/caldav' || p === '/.well-known/carddav') return { status: 301, headers: { location: '/remote.php/dav/' } };
  if (p === '/robots.txt') return { status: 200, headers: { 'content-type': 'text/plain' }, body: 'User-agent: *\nDisallow: /\n' };
  if (p.startsWith('/index.php/login/v2')) return loginFlow(files, r, p.slice('/index.php/login/v2'.length), origin);
  if (p.startsWith('/index.php/core/wipe')) return wipe(files, r, p.slice('/index.php/core/wipe'.length));
  const s = /^\/s\/([A-Za-z0-9]{15,32})(\/.*)?$/.exec(p);
  if (s) return link(files, r, s[1]!, s[2] ?? '');
  const o = /^\/ocs\/v([12])\.php(\/.*)$/.exec(p);
  if (o) {
    const v = Number(o[1]) as 1 | 2;
    if (o[2] !== '/cloud/capabilities' || header(r, 'authorization')) {
      try {
        await signedIn(files, r);
      } catch (e) {
        const st = statusOf(e);
        return ocs(r, v, st.status, [], st.message);
      }
    }
    return ocsRoute(files, r, v, o[2]!, origin);
  }
  const d = davPath(p);
  if (d) {
    if (r.method === 'OPTIONS' && !header(r, 'authorization')) return { status: 200, headers: { dav: '1, 3', allow: 'OPTIONS, PROPFIND' } };
    if (!(await signedIn(files, r)) && !cookieAuth(files, r, origin)) return davError(401, 'sign in with your login name and an app password');
    return webdav(files, r, d);
  }
  return json(404, { message: 'nothing here' });
}

export function serve(files: Files, port: number, o: ServeOptions = {}): Promise<Server> {
  // A hop count that is not a whole number, 0 or more, stops the server here rather than failing every request.
  clientIpByHops(undefined, '', o.proxyHops ?? 0);
  return new Promise((ok) => {
    const s = createServer(handler(files, o));
    s.requestTimeout = 0;
    s.headersTimeout = 60_000;
    s.keepAliveTimeout = 65_000;
    s.listen(port, () => ok(s));
  });
}
