// Pure helpers (no DOM): router, table filters, grouping, container state, log demux, parsers.
// Tested by ui/test/lib.test.mjs.

const safeDecode = (s) => { try { return decodeURIComponent(s); } catch { return s; } };

/** Parses a hash like "#/containers/abc?tab=logs" into { path, parts, query }. */
export function parseHash(hash) {
  const raw = (hash || '').replace(/^#/, '') || '/';
  const [p, q = ''] = raw.split('?');
  const path = '/' + p.split('/').filter(Boolean).join('/');
  return { path, parts: path.split('/').filter(Boolean).map(safeDecode), query: Object.fromEntries(new URLSearchParams(q)) };
}

/** Matches a route pattern ("/containers/:id") against a path; returns params or null. */
export function matchRoute(pattern, path) {
  const a = pattern.split('/').filter(Boolean);
  const b = path.split('/').filter(Boolean);
  if (a.length !== b.length) return null;
  const params = {};
  for (let i = 0; i < a.length; i++) {
    if (a[i].startsWith(':')) params[a[i].slice(1)] = safeDecode(b[i]);
    else if (a[i] !== b[i]) return null;
  }
  return params;
}

/** Keeps rows whose column text contains every non-empty filter (case-insensitive). */
export function applyFilters(rows, columns, filters) {
  const byKey = new Map(columns.map((c) => [c.key, c]));
  const active = Object.entries(filters)
    .map(([key, v]) => [key, (v || '').trim().toLowerCase(), byKey.get(key)])
    .filter(([, v]) => v);
  if (!active.length) return rows;
  return rows.filter((r) => active.every(([key, needle, col]) => {
    const text = col && col.text ? col.text(r) : r[key];
    return String(text ?? '').toLowerCase().includes(needle);
  }));
}

/** Rows a list shows after its quick-filter chip test, column filters and search text q. */
export function visibleRows(rows, columns, { chip, filters = {}, q = '' } = {}) {
  const needle = q.trim().toLowerCase();
  return applyFilters(chip ? rows.filter(chip) : rows, columns, filters)
    .filter((r) => !needle || columns.some((c) => String(c.text ? c.text(r) : r[c.key] ?? '').toLowerCase().includes(needle)));
}

/** Groups rows by key(row) into [{ name, rows }], groups sorted by name, '' last. */
export function groupRows(rows, key) {
  const m = new Map();
  for (const r of rows) {
    const k = key(r) ?? '';
    if (!m.has(k)) m.set(k, []);
    m.get(k).push(r);
  }
  return [...m.entries()]
    .sort(([a], [b]) => (a === '') - (b === '') || String(a).localeCompare(String(b)))
    .map(([name, rows]) => ({ name, rows }));
}

/** running | unhealthy | failed | stopped, from a /containers/json entry. */
export function containerState(c) {
  const status = c.Status || '';
  if (c.State === 'running') return /\(unhealthy\)/.test(status) ? 'unhealthy' : 'running';
  const code = /Exited \((-?\d+)\)/.exec(status);
  if (c.State === 'dead' || (code && code[1] !== '0')) return 'failed';
  return 'stopped';
}

/** Docker container name without the leading slash. */
export const containerName = (c) => ((c.Names && c.Names[0]) || c.Id || '').replace(/^\//, '');

/** Compose project or swarm stack a container belongs to, '' when none. */
export const stackOf = (c) => (c.Labels && (c.Labels['com.docker.compose.project'] || c.Labels['com.docker.stack.namespace'])) || '';

/** Published ports as "8080:80/tcp" strings, de-duplicated (IPv4/IPv6 report the same port twice). */
export function portList(c) {
  return [...new Set((c.Ports || []).map((p) => (p.PublicPort ? `${p.PublicPort}:` : '') + `${p.PrivatePort}/${p.Type}`))];
}

const MAX_LOG_FRAME = 2 * 1024 * 1024;

/** Demuxer for a streamed (follow=1) log body: feed(chunk) -> text; keeps frames split across chunks. */
export function logStream(tty) {
  const dec = new TextDecoder();
  let buf = new Uint8Array(0);
  let raw = !!tty;
  return (chunk) => {
    if (raw) return dec.decode(chunk, { stream: true });
    const u = new Uint8Array(buf.length + chunk.length);
    u.set(buf); u.set(chunk, buf.length);
    let out = '';
    let i = 0;
    while (i + 8 <= u.length) {
      const n = ((u[i + 4] << 24) >>> 0) + (u[i + 5] << 16) + (u[i + 6] << 8) + u[i + 7];
      if (u[i] > 2 || u[i + 1] !== 0 || u[i + 2] !== 0 || u[i + 3] !== 0 || n > MAX_LOG_FRAME) {
        raw = true;
        buf = new Uint8Array(0);
        return out + dec.decode(u.subarray(i), { stream: true });
      }
      if (i + 8 + n > u.length) break;
      out += dec.decode(u.subarray(i + 8, i + 8 + n), { stream: true });
      i += 8 + n;
    }
    buf = u.slice(i);
    return out;
  };
}

/** Parses port bindings like "8080:80", "127.0.0.1:8080:80/tcp", "[::1]:8080:80", or "80". */
export function parsePorts(lines) {
  const ExposedPorts = {};
  const PortBindings = {};
  for (const raw of lines) {
    const line = raw.trim();
    if (!line) continue;
    const lastColon = line.lastIndexOf(':');
    let hostIp = '';
    let hostPort = '';
    let cont = line;
    if (lastColon >= 0) {
      cont = line.slice(lastColon + 1);
      const hostPart = line.slice(0, lastColon);
      const ipSep = hostPart.lastIndexOf(':');
      if (ipSep >= 0) {
        hostIp = hostPart.slice(0, ipSep).replace(/^\[|\]$/g, '');
        hostPort = hostPart.slice(ipSep + 1);
      } else {
        hostPort = hostPart;
      }
    }
    const key = cont.includes('/') ? cont : `${cont}/tcp`;
    ExposedPorts[key] = {};
    const bind = hostIp ? { HostIp: hostIp, HostPort: hostPort } : { HostPort: hostPort };
    (PortBindings[key] ||= []).push(bind);
  }
  return { ExposedPorts, PortBindings };
}

/** Splits an image reference into { name, tag }, preserving @sha256: digests. */
export function parseImageRef(image) {
  const s = image.trim();
  const dig = s.indexOf('@');
  if (dig > 0) return { name: s.slice(0, dig), tag: s.slice(dig + 1) };
  const at = s.lastIndexOf(':');
  return at > s.lastIndexOf('/') ? { name: s.slice(0, at), tag: s.slice(at + 1) } : { name: s, tag: 'latest' };
}

/** Parses KEY=value lines (CRLF/LF), skipping blank lines and # comments. */
export function parseEnvText(text) {
  return String(text || '')
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith('#') && l.includes('='))
    .map((l) => {
      const i = l.indexOf('=');
      return { name: l.slice(0, i).trim(), value: l.slice(i + 1) };
    });
}

/** Parses newline-delimited JSON event output, slicing to the last limit lines before JSON.parse. */
export function parseEvents(text, limit = 0) {
  if (Array.isArray(text)) return limit > 0 ? text.slice(-limit) : text;
  if (text && typeof text === 'object') return [text];
  const lines = String(text || '').split('\n').filter(Boolean);
  const tail = limit > 0 ? lines.slice(-limit) : lines;
  return tail.map((l) => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean);
}

/** Encodes a UTF-8 string as base64 without deprecated unescape(). */
export function encodeUtf8Base64(str) {
  const bytes = new TextEncoder().encode(String(str ?? ''));
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

export function formatBytes(n) {
  if (!n && n !== 0) return '';
  const u = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return `${n.toFixed(i ? 1 : 0)} ${u[i]}`;
}

/** CPU percentage from a /containers/{id}/stats?stream=false sample. */
export function cpuPercent(s) {
  const cpu = s.cpu_stats || {};
  const pre = s.precpu_stats || {};
  const d = (cpu.cpu_usage?.total_usage || 0) - (pre.cpu_usage?.total_usage || 0);
  const sys = (cpu.system_cpu_usage || 0) - (pre.system_cpu_usage || 0);
  const n = cpu.online_cpus || cpu.cpu_usage?.percpu_usage?.length || 1;
  return sys > 0 && d > 0 ? (d / sys) * n * 100 : 0;
}

/** Environment types. */
export const envKind = (t) => ({ 1: 'docker', 2: 'docker', 3: 'azure', 4: 'docker', 5: 'kubernetes', 6: 'kubernetes', 7: 'kubernetes' }[t] || 'docker');
