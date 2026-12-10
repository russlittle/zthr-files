import { randomBytes } from 'node:crypto';
import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';

const files = {
  '/': { body: readFileSync(new URL('./index.html', import.meta.url)), type: 'text/html; charset=utf-8' },
  '/index.html': { body: readFileSync(new URL('./index.html', import.meta.url)), type: 'text/html; charset=utf-8' },
  '/docs': { body: readFileSync(new URL('./docs.html', import.meta.url)), type: 'text/html; charset=utf-8' },
  '/docs.html': { body: readFileSync(new URL('./docs.html', import.meta.url)), type: 'text/html; charset=utf-8' },
  '/security': { body: readFileSync(new URL('./security.html', import.meta.url)), type: 'text/html; charset=utf-8' },
  '/security.html': { body: readFileSync(new URL('./security.html', import.meta.url)), type: 'text/html; charset=utf-8' },
  '/evidence': { body: readFileSync(new URL('./evidence.html', import.meta.url)), type: 'text/html; charset=utf-8' },
  '/evidence.html': { body: readFileSync(new URL('./evidence.html', import.meta.url)), type: 'text/html; charset=utf-8' },
  '/training': { body: readFileSync(new URL('./training.html', import.meta.url)), type: 'text/html; charset=utf-8' },
  '/training.html': { body: readFileSync(new URL('./training.html', import.meta.url)), type: 'text/html; charset=utf-8' },
  '/styles.css': { body: readFileSync(new URL('./styles.css', import.meta.url)), type: 'text/css; charset=utf-8' },
  '/app.js': { body: readFileSync(new URL('./app.js', import.meta.url)), type: 'text/javascript; charset=utf-8' },
  '/favicon.svg': { body: readFileSync(new URL('./favicon.svg', import.meta.url)), type: 'image/svg+xml; charset=utf-8' },
};

const startedAt = new Date().toISOString();
const visitors = new Map(); // vid -> visit count (capped at 50,000 in memory)
const byPath = new Map();
let totalPageviews = 0;

function parseVid(cookieHeader) {
  if (!cookieHeader) return null;
  const m = /(?:^|;\s*)zthr_vid=([a-f0-9]{16,32})/.exec(cookieHeader);
  return m ? m[1] : null;
}

function statsPayload() {
  let repeatVisitors = 0;
  for (const count of visitors.values()) {
    if (count >= 2) repeatVisitors++;
  }
  return {
    uniqueVisitors: visitors.size,
    repeatVisitors,
    totalPageviews,
    byPath: Object.fromEntries(byPath),
    startedAt,
  };
}

const port = Number(process.env.PORT ?? 8080);

createServer((req, res) => {
  const path = (req.url ?? '/').split('?')[0] ?? '/';
  if (path === '/healthz') {
    res.writeHead(200, { 'content-type': 'text/plain' }).end('ok');
    return;
  }
  if (path === '/stats.json') {
    res.writeHead(200, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' }).end(JSON.stringify(statsPayload()));
    return;
  }
  const hit = files[path] ?? files['/'];
  const headers = { 'content-type': hit.type, 'cache-control': hit.type.startsWith('text/html') ? 'no-store' : 'public, max-age=300' };
  if (hit.type.startsWith('text/html')) {
    totalPageviews++;
    byPath.set(path, (byPath.get(path) ?? 0) + 1);
    let vid = parseVid(req.headers['cookie']);
    const isNew = !vid || !visitors.has(vid);
    if (!vid) {
      vid = randomBytes(12).toString('hex');
      headers['set-cookie'] = `zthr_vid=${vid}; Path=/; Max-Age=31536000; SameSite=Lax; HttpOnly`;
    }
    if (visitors.size > 50_000 && !visitors.has(vid)) visitors.clear();
    const count = (visitors.get(vid) ?? 0) + 1;
    visitors.set(vid, count);
    const snap = statsPayload();
    console.log(JSON.stringify({
      severity: 'INFO',
      service: 'zthr-files-site',
      event: 'page_visit',
      path,
      visitorType: isNew ? 'unique' : 'repeat',
      uniqueVisitors: snap.uniqueVisitors,
      repeatVisitors: snap.repeatVisitors,
      totalPageviews: snap.totalPageviews,
    }));
  }
  res.writeHead(200, headers).end(hit.body);
}).listen(port, () => console.log(`zthr-files-site listening on ${port}`));
