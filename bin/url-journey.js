#!/usr/bin/env node
// Follow one URL from the address bar to the first byte: DNS from a root server,
// TCP, TLS, HTTP/2 and HTTP/3, with every step timed on your own network.
import { writeFile } from 'node:fs/promises';
import { lookup } from 'node:dns/promises';
import { resolveIteratively, query, TYPES } from '../src/dns.js';
import { measureRtt, tcpConnect, tlsHandshake, http2Get, http3WithCurl, keyExchangeGroup } from '../src/connect.js';
import { waterfallSvg } from '../src/svg.js';

const args = process.argv.slice(2);
const flag = (name) => { const i = args.indexOf(name); return i >= 0 ? args.splice(i, 2)[1] : undefined; };
const svgPath = flag('--svg');
const jsonPath = flag('--json');
const input = args[0];
if (!input) {
  console.error('usage: url-journey <url> [--svg waterfall.svg] [--json result.json]');
  process.exit(1);
}

const ms = (v) => `${v.toFixed(1)} ms`;
const pad = (s, n) => String(s).padEnd(n);
const heading = (n, title) => console.log(`\n${n}. ${title}`);

const url = new URL(/^[a-z]+:\/\//i.test(input) ? input : `https://${input}`);
const host = url.hostname;
const result = { url: url.href, measuredAt: new Date().toISOString() };

console.log(`url-journey ${url.href}`);

heading(1, 'URL');
console.log(`   scheme ${url.protocol.replace(':', '')}, host ${host}, port ${url.port || 443}, path ${url.pathname}${url.search}`);

heading(2, 'DNS, resolved from a root server with no cache');
const dnsStart = performance.now();
const resolved = await resolveIteratively(host, TYPES.A);
const dnsIterative = performance.now() - dnsStart;
for (const h of resolved.hops) {
  console.log(`   ${pad(h.server, 30)} ${pad(h.zone, 20)} ${pad(ms(h.ms), 10)} ${h.result}`);
  if (h.sideLookup) console.log(`   ${pad('', 30)} ${pad('', 20)} ${pad(`+${ms(h.sideLookup.ms)}`, 10)} looked up ${h.sideLookup.name} first (no glue record)`);
}
const ips = resolved.answers.map((a) => a.data);
console.log(`   A      ${ips.join(', ')}   TTL ${resolved.answers[0]?.ttl ?? '?'} s`);
let httpsRecord = null;
try {
  const r = await query(resolved.authoritativeServer.ip, host, TYPES.HTTPS);
  httpsRecord = r.answers.find((a) => a.type === 'HTTPS')?.data ?? null;
} catch { /* the server may not answer HTTPS queries */ }
if (httpsRecord) {
  const p = httpsRecord.params;
  const parts = [p.alpn && `alpn ${p.alpn.join(',')}`, p.ipv4hint && `ipv4hint ${p.ipv4hint.join(' ')}`, p.ech && `ech ${p.ech}`, p.ipv6hint && `ipv6hint ${p.ipv6hint.join(' ')}`].filter(Boolean);
  console.log(`   HTTPS  ${parts.join('\n          ')}`);
} else {
  console.log('   HTTPS  no HTTPS record published');
}
const sysStart = performance.now();
await lookup(host);
const dnsSystem = performance.now() - sysStart;
console.log(`   For comparison, your system resolver answered in ${ms(dnsSystem)} (it can use its cache).`);
result.dns = { iterativeMs: dnsIterative, systemMs: dnsSystem, hops: resolved.hops, addresses: ips, ttl: resolved.answers[0]?.ttl, httpsRecord };

const ip = ips[0];
heading(3, `TCP to ${ip}:443`);
const rtt = await measureRtt(ip);
const { socket, ms: tcpMs } = await tcpConnect(ip);
console.log(`   handshake ${ms(tcpMs)}. Three more handshakes took ${rtt.samples.map((s) => s.toFixed(1)).join(', ')} ms, so one round trip is about ${ms(rtt.median)}.`);
result.tcp = { ms: tcpMs, rttSamples: rtt.samples, rtt: rtt.median };

heading(4, 'TLS');
const t = await tlsHandshake(socket, host);
const kex = await keyExchangeGroup(host);
console.log(`   ${t.protocol}, ${t.cipher}, ALPN ${t.alpn}, key exchange ${kex.available ? kex.group : `unknown (${kex.reason})`}`);
console.log(`   handshake ${ms(t.ms)}, certificate ${t.authorized ? 'trusted' : 'NOT trusted'}`);
console.log(`   certificate for ${t.certificate.subject}, issued by ${t.certificate.issuer}`);
console.log(`   valid for ${t.certificate.lifetimeDays} days (${t.certificate.daysLeft} left), covers ${t.certificate.names} name(s)`);
console.log(`   chain: ${t.certificate.chain.join(' -> ')}`);
result.tls = { ms: t.ms, protocol: t.protocol, cipher: t.cipher, alpn: t.alpn, group: kex.group ?? null, certificate: t.certificate };

heading(5, `HTTP/2 GET ${url.pathname}${url.search}`);
const h = await http2Get(t.secure, url.origin, `${url.pathname}${url.search}`);
console.log(`   status ${h.status}, first byte after ${ms(h.ttfb)}, ${h.bytes} bytes downloaded in ${ms(h.download)}`);
const interesting = ['location', 'server', 'cf-ray', 'cf-cache-status', 'age', 'alt-svc', 'strict-transport-security', 'cache-control', 'content-type'];
for (const name of interesting) if (h.headers[name]) console.log(`   ${pad(name, 26)} ${h.headers[name]}`);
if (h.status >= 300 && h.status < 400 && h.headers.location) console.log(`   This is a redirect. A browser would now repeat the journey for ${new URL(h.headers.location, url).href}`);
result.http2 = { status: h.status, ttfb: h.ttfb, download: h.download, bytes: h.bytes, headers: Object.fromEntries(interesting.filter((n) => h.headers[n]).map((n) => [n, h.headers[n]])) };

heading(6, 'HTTP/3 over QUIC (through curl)');
const h3 = await http3WithCurl(url.href);
if (h3.available) {
  console.log(`   connection and TLS together ${ms(h3.tls * 1000 - h3.dns * 1000)}, first byte after ${ms(h3.ttfb * 1000)}, total ${ms(h3.total * 1000)} (HTTP/${h3.http})`);
} else {
  console.log(`   skipped: ${h3.reason}`);
}
result.http3 = h3;

const phases = [
  ['DNS from the root', dnsIterative],
  ['TCP handshake', tcpMs],
  ['TLS handshake', t.ms],
  ['Waiting for the first byte', h.ttfb],
  ['Download', h.download],
];
const total = phases.reduce((s, [, v]) => s + v, 0);
heading(7, 'Timeline of this fresh connection');
const width = 40;
let elapsed = 0;
for (const [name, v] of phases) {
  const start = Math.round((elapsed / total) * width);
  const len = Math.max(1, Math.round((v / total) * width));
  console.log(`   ${pad(name, 28)} ${' '.repeat(start)}${'#'.repeat(len)}${' '.repeat(Math.max(0, width - start - len))} ${ms(v)}`);
  elapsed += v;
}
console.log(`   ${pad('Total', 28)} ${' '.repeat(width)} ${ms(total)}`);
result.timeline = phases.map(([name, v]) => ({ name, ms: v }));

if (svgPath) { await writeFile(svgPath, waterfallSvg(url.href, phases)); console.log(`\nWaterfall written to ${svgPath}`); }
if (jsonPath) { await writeFile(jsonPath, JSON.stringify(result, null, 2)); console.log(`Result written to ${jsonPath}`); }
