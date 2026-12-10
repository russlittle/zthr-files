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
};

const port = Number(process.env.PORT ?? 8080);

createServer((req, res) => {
  const path = (req.url ?? '/').split('?')[0] ?? '/';
  if (path === '/healthz') {
    res.writeHead(200, { 'content-type': 'text/plain' }).end('ok');
    return;
  }
  const hit = files[path] ?? files['/'];
  res.writeHead(200, { 'content-type': hit.type, 'cache-control': 'public, max-age=300' }).end(hit.body);
}).listen(port, () => console.log(`zthr-files-site listening on ${port}`));
