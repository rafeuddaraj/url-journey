// TCP, TLS and HTTP/2, each timed separately on one connection, using only Node's
// built-in modules. HTTP/3 and the TLS key exchange group come from curl and
// openssl when they are installed, because Node cannot report them.
import net from 'node:net';
import tls from 'node:tls';
import http2 from 'node:http2';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const run = promisify(execFile);

export function tcpConnect(ip, port = 443) {
  return new Promise((resolve, reject) => {
    const t0 = performance.now();
    const socket = net.connect({ host: ip, port });
    socket.setTimeout(5000, () => { socket.destroy(); reject(new Error(`TCP timeout to ${ip}`)); });
    socket.once('error', reject);
    socket.once('connect', () => resolve({ socket, ms: performance.now() - t0 }));
  });
}

/** Several fresh TCP handshakes: the handshake time is one round trip, so this estimates RTT. */
export async function measureRtt(ip, samples = 3) {
  const times = [];
  for (let i = 0; i < samples; i++) {
    const { socket, ms } = await tcpConnect(ip);
    socket.destroy();
    times.push(ms);
  }
  times.sort((a, b) => a - b);
  return { samples: times, median: times[Math.floor(times.length / 2)] };
}

export function tlsHandshake(socket, servername) {
  return new Promise((resolve, reject) => {
    const t0 = performance.now();
    const secure = tls.connect({ socket, servername, ALPNProtocols: ['h2', 'http/1.1'] });
    secure.once('error', reject);
    secure.once('secureConnect', () => {
      const ms = performance.now() - t0;
      const leaf = secure.getPeerCertificate(true);
      const chain = [];
      const seen = new Set();
      for (let c = leaf; c && c.fingerprint256 && !seen.has(c.fingerprint256); c = c.issuerCertificate) {
        seen.add(c.fingerprint256);
        chain.push(c.subject?.CN ?? c.subject?.O ?? '(unnamed)');
      }
      const daysLeft = Math.round((new Date(leaf.valid_to) - Date.now()) / 86400000);
      const lifetime = Math.round((new Date(leaf.valid_to) - new Date(leaf.valid_from)) / 86400000);
      resolve({
        secure,
        ms,
        protocol: secure.getProtocol(),
        cipher: secure.getCipher().name,
        alpn: secure.alpnProtocol || 'none',
        authorized: secure.authorized,
        certificate: {
          subject: leaf.subject?.CN,
          issuer: [leaf.issuer?.O, leaf.issuer?.CN].filter(Boolean).join(', '),
          validFrom: leaf.valid_from,
          validTo: leaf.valid_to,
          lifetimeDays: lifetime,
          daysLeft,
          names: (leaf.subjectaltname ?? '').split(', ').filter(Boolean).length,
          chain,
        },
      });
    });
  });
}

/** Send one GET over HTTP/2 on the already-secured socket. */
export function http2Get(secure, origin, path) {
  return new Promise((resolve, reject) => {
    const session = http2.connect(origin, { createConnection: () => secure });
    session.once('error', reject);
    const t0 = performance.now();
    const req = session.request({ ':method': 'GET', ':path': path, 'user-agent': 'url-journey', 'accept-encoding': 'identity' });
    let headers, ttfb, bytes = 0;
    req.once('response', (h) => { headers = h; ttfb = performance.now() - t0; });
    req.on('data', (chunk) => { bytes += chunk.length; });
    req.once('end', () => {
      const total = performance.now() - t0;
      session.close();
      resolve({ status: headers[':status'], ttfb, download: total - ttfb, total, bytes, headers });
    });
    req.once('error', reject);
    req.end();
  });
}

async function findBinary(candidates, args, test) {
  for (const bin of candidates) {
    try {
      const { stdout } = await run(bin, args, { timeout: 5000 });
      if (test(stdout)) return bin;
    } catch { /* not installed or too old */ }
  }
  return null;
}

/** HTTP/3 timings from curl, if this machine's curl was built with HTTP/3. */
export async function http3WithCurl(url) {
  const curl = await findBinary(['/opt/homebrew/opt/curl/bin/curl', '/usr/local/opt/curl/bin/curl', 'curl'], ['--version'], (o) => /\bHTTP3\b/.test(o));
  if (!curl) return { available: false, reason: 'no curl with HTTP/3 support found' };
  const format = '{"dns":%{time_namelookup},"connect":%{time_connect},"tls":%{time_appconnect},"ttfb":%{time_starttransfer},"total":%{time_total},"http":"%{http_version}","bytes":%{size_download}}';
  try {
    const { stdout } = await run(curl, ['-s', '-o', '/dev/null', '--http3-only', '-w', format, url], { timeout: 15000 });
    return { available: true, curl, ...JSON.parse(stdout) };
  } catch (error) {
    return { available: false, reason: `curl could not use HTTP/3: ${error.message.split('\n')[0]}` };
  }
}

/** The TLS 1.3 key exchange group (for example X25519MLKEM768), from openssl 3.5 or newer. */
export async function keyExchangeGroup(host) {
  const openssl = await findBinary(['/opt/homebrew/bin/openssl', '/usr/local/bin/openssl', 'openssl'], ['version'], (o) => /^OpenSSL (3\.([5-9]|\d{2})|[4-9])/.test(o));
  if (!openssl) return { available: false, reason: 'needs OpenSSL 3.5 or newer' };
  try {
    const { stdout, stderr } = await run('/bin/sh', ['-c', `echo | "${openssl}" s_client -connect ${host}:443 -servername ${host} -tls1_3 -brief 2>&1`], { timeout: 10000 });
    const text = stdout + stderr;
    const group = text.match(/Negotiated TLS1\.3 group:\s*(\S+)/)?.[1] ?? text.match(/Server Temp Key:\s*([^,\n]+)/)?.[1];
    return group ? { available: true, group } : { available: false, reason: 'openssl did not report a group' };
  } catch (error) {
    return { available: false, reason: error.message.split('\n')[0] };
  }
}
