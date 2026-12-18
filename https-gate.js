'use strict';
/*
  MT CNC-Group intranet - HTTPS gate on port 3001.

  Browsers reach the intranet at https://intranet.microtechcnc.in:3001/. HTTP and HTTPS
  cannot share one port in IIS, so this small program owns port 3001 instead:

    browser --http--> :3001 gate --301--> https://intranet.microtechcnc.in:3001/...
    browser --https-> :3001 gate (TLS, *.microtechcnc.in certificate)
                                 --http--> IIS 127.0.0.1:3011 --> frontend.html, /api -> Node 3000

  The gate tells IIS the visitor's real address in X-Forwarded-For, so per-computer
  limits (visitor gate logins) keep working. It reads the first byte of each
  connection: 0x16 starts a TLS handshake, anything else is plain HTTP.

  Settings (environment variables, all optional):
    GATE_HOST        address to listen on                (default 0.0.0.0)
    GATE_PORT        public port                         (default 3001)
    GATE_PUBLIC_URL  where plain HTTP is redirected      (default https://intranet.microtechcnc.in:3001)
    GATE_IIS_HOST    IIS address                         (default 127.0.0.1)
    GATE_IIS_PORT    IIS port (http binding)             (default 3011)
    GATE_PFX         certificate file                    (default certs\intranet.pfx next to this file)
    GATE_PFX_PASS    file holding the PFX password       (default certs\intranet.pfx.pass)

  Installed and started by INSTALL-HTTPS-GATE.bat (scheduled task "Server-Plant-HTTPS-Gate").
*/
const fs = require('fs');
const path = require('path');
const net = require('net');
const http = require('http');
const https = require('https');
const tls = require('tls');

const HOST = process.env.GATE_HOST || '0.0.0.0';
const PORT = Number(process.env.GATE_PORT || 3001);
const PUBLIC_URL = String(process.env.GATE_PUBLIC_URL || 'https://intranet.microtechcnc.in:3001').replace(/\/+$/, '');
const IIS_HOST = process.env.GATE_IIS_HOST || '127.0.0.1';
const IIS_PORT = Number(process.env.GATE_IIS_PORT || 3011);
const PFX = process.env.GATE_PFX || path.join(__dirname, 'certs', 'intranet.pfx');
const PFX_PASS = process.env.GATE_PFX_PASS || path.join(__dirname, 'certs', 'intranet.pfx.pass');

const log = (...a) => console.log(new Date().toISOString(), ...a);

/* ---------- certificate (reloaded when the PFX file changes) ---------- */
function loadCert() {
  const pfx = fs.readFileSync(PFX);
  const passphrase = fs.existsSync(PFX_PASS) ? fs.readFileSync(PFX_PASS, 'utf8').trim() : undefined;
  const ctx = tls.createSecureContext({ pfx, passphrase }); // throws on a bad file or password
  let cert = null; // details are only for the log; never fatal
  try { cert = new (require('crypto').X509Certificate)(ctx.context.getCertificate()); } catch {}
  return { options: { pfx, passphrase }, cert };
}
function describe(cert) {
  try {
    const days = Math.floor((new Date(cert.validTo) - Date.now()) / 86400000);
    return `${cert.subject.replace(/\n/g, ', ')} | valid until ${cert.validTo} (${days} days)`;
  } catch { return 'certificate loaded'; }
}

let current;
try { current = loadCert(); }
catch (e) { log(`FATAL: cannot load certificate ${PFX}: ${e.message}`); process.exit(1); }
log(`Certificate: ${describe(current.cert)}`);

/* ---------- HTTPS side: proxy every request to IIS ---------- */
const HOP = new Set(['connection', 'keep-alive', 'proxy-connection', 'te', 'trailer', 'transfer-encoding', 'upgrade', 'proxy-authorization', 'proxy-authenticate']);
const clientIp = (sock) => String(sock.remoteAddress || '').replace(/^::ffff:/, '');
const iisAgent = new http.Agent({ keepAlive: true, maxSockets: 512 });

function forwardHeaders(req) {
  const h = {};
  for (const [k, v] of Object.entries(req.headers)) {
    if (HOP.has(k) || k.startsWith('x-forwarded-')) continue; // drop anything the visitor claims
    h[k] = v;
  }
  h['x-forwarded-for'] = clientIp(req.socket);
  h['x-forwarded-proto'] = 'https';
  if (req.headers.host) h['x-forwarded-host'] = req.headers.host;
  return h;
}

const httpsServer = https.createServer({ ...current.options, minVersion: 'TLSv1.2' }, (req, res) => {
  const up = http.request({ host: IIS_HOST, port: IIS_PORT, method: req.method, path: req.url, headers: forwardHeaders(req), agent: iisAgent }, (ires) => {
    const h = {};
    for (const [k, v] of Object.entries(ires.headers)) if (!HOP.has(k)) h[k] = v;
    res.writeHead(ires.statusCode, ires.statusMessage, h);
    ires.pipe(res);
    ires.on('error', () => res.destroy());
  });
  up.on('error', (e) => {
    log(`IIS request failed (${req.method} ${req.url}): ${e.message}`);
    if (!res.headersSent) { res.writeHead(502, { 'Content-Type': 'text/plain; charset=utf-8' }); res.end('Intranet is starting or unavailable. Please try again in a minute.'); }
    else res.destroy();
  });
  req.on('aborted', () => up.destroy());
  req.pipe(up);
});
httpsServer.requestTimeout = 0;      // long uploads/downloads and Socket.IO polling are handled by IIS/Node
httpsServer.keepAliveTimeout = 65000;

// WebSocket (Socket.IO) upgrades: replay the request to IIS, then join the two sockets.
httpsServer.on('upgrade', (req, sock, head) => {
  const h = forwardHeaders(req);
  h.connection = 'Upgrade';
  h.upgrade = req.headers.upgrade;
  const upstream = net.connect(IIS_PORT, IIS_HOST, () => {
    let raw = `${req.method} ${req.url} HTTP/1.1\r\n`;
    for (const [k, v] of Object.entries(h)) for (const one of [].concat(v)) raw += `${k}: ${one}\r\n`;
    upstream.write(raw + '\r\n');
    if (head && head.length) upstream.write(head);
    sock.pipe(upstream).pipe(sock);
  });
  const close = () => { sock.destroy(); upstream.destroy(); };
  upstream.on('error', close); sock.on('error', close);
  upstream.on('close', close); sock.on('close', close);
});
httpsServer.on('tlsClientError', () => {}); // scanners and old clients; nothing to log
httpsServer.on('clientError', (e, sock) => { if (sock.writable) sock.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n'); else sock.destroy(); });

/* ---------- HTTP side: redirect to the HTTPS address ---------- */
const httpServer = http.createServer((req, res) => {
  const target = PUBLIC_URL + (String(req.url || '/').startsWith('/') ? req.url : '/');
  res.writeHead(301, { Location: target, 'Content-Type': 'text/html; charset=utf-8', Connection: 'close', 'Cache-Control': 'no-store' });
  res.end(`<!DOCTYPE html><title>Moved</title><p>The intranet now uses a secure address: <a href="${target.replace(/[&"<>]/g, (c) => `&#${c.charCodeAt(0)};`)}">${PUBLIC_URL}</a></p>`);
});
httpServer.on('clientError', (e, sock) => sock.destroy());

/* ---------- port 3001: look at the first byte, hand the connection to the right side ---------- */
const gate = net.createServer((sock) => {
  sock.setTimeout(15000, () => sock.destroy()); // nothing sent: drop it
  sock.on('error', () => {});
  sock.once('readable', () => {
    const chunk = sock.read();
    if (!chunk) { sock.destroy(); return; }
    sock.setTimeout(0);
    sock.unshift(chunk);
    (chunk[0] === 0x16 ? httpsServer : httpServer).emit('connection', sock);
  });
});
gate.on('error', (e) => { log(`FATAL: cannot listen on ${HOST}:${PORT}: ${e.message}`); process.exit(1); });
gate.listen(PORT, HOST, () => log(`HTTPS gate listening on ${HOST}:${PORT} -> IIS ${IIS_HOST}:${IIS_PORT}; plain HTTP redirects to ${PUBLIC_URL}`));

/* ---------- pick up a renewed certificate without a restart ---------- */
fs.watchFile(PFX, { interval: 30000 }, (now, prev) => {
  if (now.mtimeMs === prev.mtimeMs) return;
  try {
    const next = loadCert();
    httpsServer.setSecureContext({ ...next.options, minVersion: 'TLSv1.2' });
    current = next;
    log(`Certificate reloaded: ${describe(next.cert)}`);
  } catch (e) { log(`Certificate change ignored, keeping the old one: ${e.message}`); }
});
// Daily reminder in the log when the certificate is close to expiry.
setInterval(() => { try { const d = (new Date(current.cert.validTo) - Date.now()) / 86400000; if (d < 14) log(`WARNING: certificate expires in ${Math.floor(d)} days. Renew it in the Windows certificate store; the daily task exports it.`); } catch {} }, 86400000).unref();
