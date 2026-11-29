// A tiny DNS client that speaks the wire format from RFC 1035 directly over UDP,
// so you can watch a name being resolved one server at a time, the way a
// recursive resolver does it, starting from a root server.
import dgram from 'node:dgram';
import { randomInt } from 'node:crypto';

export const TYPES = { A: 1, NS: 2, CNAME: 5, SOA: 6, AAAA: 28, HTTPS: 65 };
const TYPE_NAMES = Object.fromEntries(Object.entries(TYPES).map(([k, v]) => [v, k]));

// The 13 root server identities and their IPv4 addresses (root-servers.org).
export const ROOT_SERVERS = [
  ['a.root-servers.net', '198.41.0.4'], ['b.root-servers.net', '170.247.170.2'],
  ['c.root-servers.net', '192.33.4.12'], ['d.root-servers.net', '199.7.91.13'],
  ['e.root-servers.net', '192.203.230.10'], ['f.root-servers.net', '192.5.5.241'],
  ['g.root-servers.net', '192.112.36.4'], ['h.root-servers.net', '198.97.190.53'],
  ['i.root-servers.net', '192.36.148.17'], ['j.root-servers.net', '192.58.128.30'],
  ['k.root-servers.net', '193.0.14.129'], ['l.root-servers.net', '199.7.83.42'],
  ['m.root-servers.net', '202.12.27.33'],
];

function encodeName(name) {
  const parts = name.replace(/\.$/, '').split('.').filter(Boolean);
  const bufs = parts.map((p) => Buffer.concat([Buffer.from([p.length]), Buffer.from(p, 'ascii')]));
  return Buffer.concat([...bufs, Buffer.from([0])]);
}

function buildQuery(id, name, type, recursionDesired) {
  const header = Buffer.alloc(12);
  header.writeUInt16BE(id, 0);
  header.writeUInt16BE(recursionDesired ? 0x0100 : 0x0000, 2); // standard query, RD bit
  header.writeUInt16BE(1, 4); // one question
  const tail = Buffer.alloc(4);
  tail.writeUInt16BE(type, 0);
  tail.writeUInt16BE(1, 2); // class IN
  return Buffer.concat([header, encodeName(name), tail]);
}

function readName(buf, offset) {
  const labels = [];
  let jumped = false;
  let end = offset;
  for (let guard = 0; guard < 128; guard++) {
    const len = buf[offset];
    if (len === 0) { if (!jumped) end = offset + 1; break; }
    if ((len & 0xc0) === 0xc0) { // compression pointer
      if (!jumped) end = offset + 2;
      offset = ((len & 0x3f) << 8) | buf[offset + 1];
      jumped = true;
      continue;
    }
    labels.push(buf.toString('ascii', offset + 1, offset + 1 + len));
    offset += len + 1;
  }
  return { name: labels.join('.') + '.', end };
}

function parseSvcb(buf, offset, length) {
  const stop = offset + length;
  const priority = buf.readUInt16BE(offset);
  const target = readName(buf, offset + 2);
  const params = {};
  let p = target.end;
  while (p + 4 <= stop) {
    const key = buf.readUInt16BE(p);
    const len = buf.readUInt16BE(p + 2);
    const v = buf.subarray(p + 4, p + 4 + len);
    if (key === 1) { // alpn
      const list = []; let i = 0;
      while (i < v.length) { list.push(v.toString('ascii', i + 1, i + 1 + v[i])); i += v[i] + 1; }
      params.alpn = list;
    } else if (key === 3) params.port = v.readUInt16BE(0);
    else if (key === 4) params.ipv4hint = Array.from({ length: v.length / 4 }, (_, i) => [...v.subarray(i * 4, i * 4 + 4)].join('.'));
    else if (key === 5) params.ech = `${v.length} bytes of ECH configuration`;
    else if (key === 6) params.ipv6hint = Array.from({ length: v.length / 16 }, (_, i) => formatIPv6(v.subarray(i * 16, i * 16 + 16)));
    else params[`key${key}`] = `${v.length} bytes`;
    p += 4 + len;
  }
  return { priority, target: target.name, params };
}

function formatIPv6(b) {
  const groups = Array.from({ length: 8 }, (_, i) => b.readUInt16BE(i * 2).toString(16));
  return groups.join(':').replace(/(^|:)0(:0)+(:|$)/, '::');
}

function parseRecords(buf, offset, count) {
  const records = [];
  for (let i = 0; i < count; i++) {
    const { name, end } = readName(buf, offset);
    const type = buf.readUInt16BE(end);
    const ttl = buf.readUInt32BE(end + 4);
    const rdlength = buf.readUInt16BE(end + 8);
    const rd = end + 10;
    let data;
    if (type === TYPES.A) data = [...buf.subarray(rd, rd + 4)].join('.');
    else if (type === TYPES.AAAA) data = formatIPv6(buf.subarray(rd, rd + 16));
    else if (type === TYPES.NS || type === TYPES.CNAME) data = readName(buf, rd).name;
    else if (type === TYPES.HTTPS) data = parseSvcb(buf, rd, rdlength);
    else if (type === TYPES.SOA) data = readName(buf, rd).name;
    else data = `${rdlength} bytes`;
    records.push({ name, type: TYPE_NAMES[type] ?? String(type), ttl, data });
    offset = rd + rdlength;
  }
  return { records, offset };
}

function parseResponse(buf) {
  const flags = buf.readUInt16BE(2);
  const counts = [4, 6, 8, 10].map((o) => buf.readUInt16BE(o));
  let offset = readName(buf, 12).end + 4; // skip the question
  const answers = parseRecords(buf, offset, counts[1]); offset = answers.offset;
  const authority = parseRecords(buf, offset, counts[2]); offset = authority.offset;
  const additional = parseRecords(buf, offset, counts[3]);
  return {
    rcode: flags & 0x000f,
    truncated: Boolean(flags & 0x0200),
    authoritative: Boolean(flags & 0x0400),
    answers: answers.records,
    authority: authority.records,
    additional: additional.records,
    bytes: buf.length,
  };
}

/** Send one query to one server and time the round trip. */
export function query(serverIp, name, type, { recursionDesired = false, timeoutMs = 2500 } = {}) {
  return new Promise((resolve, reject) => {
    const socket = dgram.createSocket('udp4');
    const id = randomInt(0, 65536);
    const msg = buildQuery(id, name, type, recursionDesired);
    const t0 = performance.now();
    const timer = setTimeout(() => { socket.close(); reject(new Error(`timeout asking ${serverIp}`)); }, timeoutMs);
    socket.on('message', (buf) => {
      if (buf.readUInt16BE(0) !== id) return;
      clearTimeout(timer);
      socket.close();
      resolve({ ...parseResponse(buf), ms: performance.now() - t0, server: serverIp });
    });
    socket.on('error', (e) => { clearTimeout(timer); socket.close(); reject(e); });
    socket.send(msg, 53, serverIp);
  });
}

/**
 * Resolve a name iteratively, the way a recursive resolver does:
 * ask a root server, follow the referral to the TLD servers, follow the next
 * referral to the domain's own servers, and stop when someone answers.
 */
export async function resolveIteratively(name, type = TYPES.A, depth = 0) {
  if (depth > 6) throw new Error('too many levels of indirection');
  const [rootName, rootIp] = ROOT_SERVERS[randomInt(0, ROOT_SERVERS.length)];
  let servers = [{ name: rootName, ip: rootIp, zone: '.' }];
  const hops = [];
  for (let step = 0; step < 10; step++) {
    let res, used;
    for (const s of servers.slice(0, 3)) {
      try { res = await query(s.ip, name, type); used = s; break; } catch { /* try the next server */ }
    }
    if (!res) throw new Error(`no server answered for ${name}`);
    const hop = { server: used.name, ip: used.ip, zone: used.zone, ms: res.ms, bytes: res.bytes };
    hops.push(hop);

    const direct = res.answers.filter((r) => r.type === TYPE_NAMES[type]);
    if (direct.length) {
      hop.result = 'answer';
      return { hops, answers: direct, authoritativeServer: used };
    }
    const cname = res.answers.find((r) => r.type === 'CNAME');
    if (cname) {
      hop.result = `alias: ${cname.data}`;
      const next = await resolveIteratively(cname.data, type, depth + 1);
      return { hops: [...hops, ...next.hops], answers: next.answers, authoritativeServer: next.authoritativeServer, cname: cname.data };
    }
    const ns = res.authority.filter((r) => r.type === 'NS');
    if (!ns.length) { hop.result = 'no answer'; return { hops, answers: [], authoritativeServer: used }; }
    const zone = ns[0].name;
    hop.result = `referral to ${zone} (${ns.length} name servers)`;
    hop.referral = ns.map((r) => r.data);
    const glue = new Map(res.additional.filter((r) => r.type === 'A').map((r) => [r.name, r.data]));
    let next = ns.filter((r) => glue.has(r.data)).map((r) => ({ name: r.data, ip: glue.get(r.data), zone }));
    if (!next.length) {
      // No glue: the referral names servers in another zone, so their addresses
      // need a lookup of their own before we can continue.
      const t0 = performance.now();
      const nsAddr = await resolveIteratively(ns[0].data, TYPES.A, depth + 1);
      next = nsAddr.answers.map((a) => ({ name: ns[0].data, ip: a.data, zone }));
      hop.sideLookup = { name: ns[0].data, ms: performance.now() - t0, hops: nsAddr.hops.length };
    }
    servers = next;
  }
  throw new Error('resolution did not finish');
}
