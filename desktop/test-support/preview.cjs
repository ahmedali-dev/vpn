// Shows the real window with sample data: no engine, no network, no saved
// servers. Run: node desktop/test-support/preview.cjs, then open
// http://127.0.0.1:4173/?state=on (off, connecting, retry, server, internet, backup, blocked, failed, empty)
const http = require('node:http'), fs = require('node:fs'), path = require('node:path');
const ui = path.join(__dirname, '../ui');
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.png': 'image/png' };

/* Runs in the page, before the scripts of the app. */
function sample() {
  const query = new URLSearchParams(location.search), state = query.get('state') || 'off';
  const ago = (s) => new Date(Date.now() - s * 1000).toISOString();
  const ssh = (host, sni) => ['-mode', 'ssh', '-H', host, '-P', '443', '-u', 'user', '-p', 'secret', '-S', sni, '-socks-port', '1082'];
  const server = (id, name, mode, args, sni) => ({ id, name, mode, args, sni, group: '', favorite: id === 1, updatedAt: ago(9e5) });
  const profiles = state === 'empty' ? [] : [
    server(1, 'Amsterdam', 'xray', ['-mode', 'xray', '-v2ray-link', 'vless://0@ams.example.net:443?type=ws&security=tls&sni=cdn.example.com', '-tun'], 'cdn.example.com'),
    server(2, 'Paris with a rather long server name', 'ssh', ssh('paris.example.net', 'web.example.com'), 'web.example.com'),
    server(3, 'Home', 'wireguard', ['-mode', 'wireguard', '-wg-config', '[Interface]\nPrivateKey = x\n[Peer]\nEndpoint = home.example.net:51820'], ''),
    { ...server(5, 'No TLS', 'xray', ['-mode', 'xray', '-v2ray-link', 'vless://0@plain.example.net:80?type=ws&security=none&host=web.example.com'], 'web.example.com'), sniIsHost: true },
    server(4, 'Old login', 'ssh', ssh('old.example.net', ''), ''),
  ];
  const checks = { 1: { login: 'accepted', delayMs: 119, downloadMbps: 24.3, checkedAt: ago(300) }, 3: { login: 'accepted', delayMs: 46, checkedAt: ago(300) }, 4: { login: 'rejected', checkedAt: ago(300) } };
  const started = Date.now() - 754e3;
  let down = 9e8, up = 1e8, running = !['off', 'empty', 'failed'].includes(state), pending = null;
  const events = {
    on: [['connecting'], ['failed', 'E-TRANSPORT'], ['connected'], ['outage', 'internet'], ['lost', 'E-TRANSPORT'], ['failed', 'E-TRANSPORT', 3], ['connected'], ['lost', 'E-TRANSPORT'], ['connected']],
    retry: [['connected'], ['lost', 'E-TRANSPORT'], ['failed', 'E-TRANSPORT', 3]],
    server: [['connected'], ['outage', 'server']], internet: [['connected'], ['outage', 'internet']],
    backup: [['connected'], ['lost', 'E-TRANSPORT'], ['failed', 'E-TRANSPORT', 2], ['server', '', 1, 'Home'], ['connected', '', 1, 'Home']],
    blocked: [['lost', 'E-TRANSPORT'], ['failed', 'E-TRANSPORT', 5], ['blocked']],
    failed: [['connecting'], ['failed', 'E-SSH-AUTH'], ['stopped', 'E-SSH-AUTH']], connecting: [['connecting']],
  }[state] || [];
  const SAMPLE_LOG = [['INFO', 'CONNECT', 'Attempt 1; server=ams.example.net:443'],
    ['WARN', 'SSH', 'The server closed the connection after saying: HTTP/1.1 503 Too many users'],
    ['INFO', 'CONNECT', 'Connected in 1.3s; recovered after 6.3s']]
    .map(([level, part, text]) => `${ago(60)} [${level}] [${part}] [session=a attempt=1] ${text}`).join('\n');
  const status = () => {
    const flowing = ['on', 'backup'].includes(state) || pending;
    if (flowing) { down += (8 + 5 * Math.sin(Date.now() / 4000)) * 1.9e5; up += (2 + Math.sin(Date.now() / 3000)) * 1.9e5; }
    const live = !['retry', 'blocked', 'connecting'].includes(state);
    return {
      version: '12.0.0', administrator: false, helperAvailable: true, logs: running ? SAMPLE_LOG : '', logFile: '',
      state: !running ? (state === 'failed' ? 'error' : 'disconnected') : state === 'connecting' ? 'connecting' : live ? 'connected' : 'reconnecting',
      errorCode: state === 'failed' ? 'E-SSH-AUTH' : null, error: state === 'failed' ? 'login refused' : '',
      health: { state: live ? (['server', 'internet'].includes(state) ? 'degraded' : 'healthy') : 'connecting', verifiedAt: ago(4) },
      outage: ['server', 'internet'].includes(state) ? { cause: state } : null,
      connection: { chosenId: 1, profileId: state === 'backup' ? 3 : 1, profileName: state === 'backup' ? 'Home' : 'Amsterdam', backup: state === 'backup', tlsTrust: 'certificate_verified' },
      recovery: { attempt: 3, attemptsUsed: 3, maxAttempts: 5, trafficBlocked: state === 'blocked', lastFailure: { errorCode: state === 'failed' ? 'E-SSH-AUTH' : 'E-TRANSPORT' },
        waitStartedAt: ago(2), nextRetryAt: state === 'retry' ? ago(-8) : null, tunHeldFailClosed: true },
      quality: { bytesAvailable: true, bytesDown: Math.round(down), bytesUp: Math.round(up), uptimeSec: Math.round((Date.now() - started) / 1000), probeRttP50Ms: 119, exitIpv4: '203.0.113.7' },
      interruptions: events.filter(([kind]) => kind === 'lost').length, tunActive: running, socksPort: 1082,
      dnsCache: running ? { queries: 214, hitRate: 0.62 } : null,
      events: events.map(([kind, detail = '', times = 1, name = 'Amsterdam'], i) => ({ at: ago((events.length - i) * 60), kind, detail, times, server: name })),
    };
  };
  const answers = {
    status, profiles: () => profiles, 'profiles/checks': () => checks, 'profiles/legacy': () => ({}), 'profiles/last': () => ({ id: 1 }),
    prefs: () => ({ failoverEnabled: true }), stop: () => { running = false; return {}; }, start: () => { running = pending = true; return {}; },
    'profiles/sni': ({ id, sni }) => { profiles.find((p) => p.id === id).sni = sni; return {}; },
    'profiles/check': ({ speed }) => ({ login: 'accepted', delayMs: 121, downloadMbps: speed ? 18.2 : null, checkedAt: ago(0) }),
    'profiles/delete': ({ id }) => { profiles.splice(profiles.findIndex((p) => p.id === id), 1); return {}; },
    import: ({ link }) => link.includes('plain')
      ? { Protocol: 'vless', Address: 'plain.example.net', Port: 80, Network: 'ws', Security: 'none', SNI: '', Host: 'web.example.com', Path: '/' }
      : { Protocol: 'vless', Address: 'ams.example.net', Port: 443, Network: 'ws', Security: 'tls', SNI: 'cdn.example.com', Host: '', Path: '/' },
  };
  window.tunnelDesktop = {
    request: async (name, body) => { await new Promise((r) => setTimeout(r, name === 'profiles/check' ? 700 : 5)); return structuredClone(answers[name]?.(body) ?? {}); },
    connectPrivileged: async () => answers.start(),
  };
}

if (require.main === module) http.createServer((request, response) => {
  const name = new URL(request.url, 'http://x').pathname.slice(1) || 'index.html';
  const file = path.join(ui, name);
  if (!file.startsWith(ui + path.sep) || !fs.existsSync(file)) { response.writeHead(404).end(); return; }
  let body = fs.readFileSync(file);
  if (name === 'index.html') body = body.toString().replace('<script src', `<script>(${sample})()</script><script src`);
  response.writeHead(200, { 'content-type': TYPES[path.extname(file)] || 'text/plain', 'cache-control': 'no-store' }).end(body);
}).listen(4173, '127.0.0.1', () => console.log('http://127.0.0.1:4173'));
