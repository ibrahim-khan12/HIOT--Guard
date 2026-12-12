import { timingSafeEqual } from 'node:crypto';

function equal(a, b) {
  const x = Buffer.from(a || ''), y = Buffer.from(b || '');
  return x.length === y.length && timingSafeEqual(x, y);
}

export default async function handler(req, res) {
  res.setHeader('Cache-Control', 'private, no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('X-Robots-Tag', 'noindex, nofollow');
  const bridge = process.env.HIOT_BRIDGE_URL?.trim();
  const token = process.env.HIOT_BRIDGE_TOKEN?.trim();
  const password = process.env.HIOT_VIEWER_PASSWORD?.trim();
  const presenterPassword = process.env.HIOT_PRESENTER_PASSWORD?.trim();
  if (!bridge || !token || !password) return res.status(503).json({ error: 'Presenter connection is not configured' });
  let credentials = '';
  if (req.headers.authorization?.startsWith('Basic ')) {
    credentials = Buffer.from(req.headers.authorization.slice(6), 'base64').toString('utf8');
  }
  const presenter = !!presenterPassword && equal(credentials, 'presenter:' + presenterPassword);
  if (!presenter && !equal(credentials, 'team:' + password)) {
    res.setHeader('WWW-Authenticate', 'Basic realm="HIoT-Guard team", charset="UTF-8"');
    return res.status(401).send('Sign in with the team viewing credentials.');
  }
  const incoming = new URL(req.url, 'https://viewer.invalid');
  const routed = incoming.searchParams.get('__path') ?? req.query?.__path;
  const path = typeof routed === 'string' ? '/' + routed : incoming.pathname;
  incoming.searchParams.delete('__path');
  if (req.method !== 'GET' && !(presenter && req.method === 'POST' && path === '/api/action' && incoming.searchParams.get('run') === 'live')) return res.status(403).json({error:'This login cannot perform that action'});
  if (req.method === 'POST' && req.headers.origin !== 'https://' + req.headers.host) return res.status(403).json({error:'Use the presenter dashboard for actions'});
  if (path.startsWith('/api/proxy') || path.startsWith('//') || path.includes('\\')) return res.status(404).end();
  // The origin comes only from a server-side environment variable, never a query parameter.
  const origin = new URL(bridge);
  if (origin.protocol !== 'https:' || !/^[a-z0-9-]+\.trycloudflare\.com$/.test(origin.hostname) || origin.username || origin.password || origin.port) {
    return res.status(503).json({ error: 'Invalid presenter connection' });
  }
  try {
    const upstream = await fetch(origin.origin + path + incoming.search, {
      method: req.method,
      body: req.method === 'POST' ? JSON.stringify(req.body) : undefined,
      headers: { Authorization: 'Bearer ' + token, 'Content-Type':'application/json', 'X-HIoT-Role':presenter?'presenter':'viewer' }, redirect: 'error', signal: AbortSignal.timeout(57000)
    });
    const data = Buffer.from(await upstream.arrayBuffer());
    if (data.length > 4 * 1024 * 1024 - 16384) return res.status(413).json({ error: 'Use the presenter laptop for large evidence downloads' });
    for (const name of ['content-type', 'content-disposition']) {
      const value = upstream.headers.get(name); if (value) res.setHeader(name, value);
    }
    return res.status(upstream.status).send(data);
  } catch {
    return res.status(503).json({ error: 'Presenter connection is offline. The laptop, lab and sharing bridge must be running.' });
  }
}
