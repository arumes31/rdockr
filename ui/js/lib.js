// Pure helpers (no DOM): router, table filters, grouping, container state, log demux.
// Tested by ui/test/lib.test.mjs.

/** Parses a hash like "#/containers/abc?tab=logs" into { path, parts, query }. */
export function parseHash(hash) {
  const raw = (hash || '').replace(/^#/, '') || '/';
  const [p, q = ''] = raw.split('?');
  const path = '/' + p.split('/').filter(Boolean).join('/');
  return { path, parts: path.split('/').filter(Boolean).map(decodeURIComponent), query: Object.fromEntries(new URLSearchParams(q)) };
}

/** Matches a route pattern ("/containers/:id") against a path; returns params or null. */
export function matchRoute(pattern, path) {
  const a = pattern.split('/').filter(Boolean);
  const b = path.split('/').filter(Boolean);
  if (a.length !== b.length) return null;
  const params = {};
  for (let i = 0; i < a.length; i++) {
    if (a[i].startsWith(':')) params[a[i].slice(1)] = decodeURIComponent(b[i]);
    else if (a[i] !== b[i]) return null;
  }
  return params;
}

/** Keeps rows whose column text contains every non-empty filter (case-insensitive). */
export function applyFilters(rows, columns, filters) {
  const active = Object.entries(filters).filter(([, v]) => v && v.trim());
  if (!active.length) return rows;
  return rows.filter((r) => active.every(([key, v]) => {
    const col = columns.find((c) => c.key === key);
    const text = col && col.text ? col.text(r) : r[key];
    return String(text ?? '').toLowerCase().includes(v.trim().toLowerCase());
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

/** Splits a non-TTY Docker log stream (8-byte frame headers) into text; TTY streams pass through. */
export function demuxLogs(bytes) {
  const u = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const dec = new TextDecoder();
  if (!(u.length >= 8 && u[0] <= 2 && u[1] === 0 && u[2] === 0 && u[3] === 0)) return dec.decode(u);
  let out = '';
  let i = 0;
  while (i + 8 <= u.length) {
    const n = (u[i + 4] << 24 >>> 0) + (u[i + 5] << 16) + (u[i + 6] << 8) + u[i + 7];
    out += dec.decode(u.subarray(i + 8, i + 8 + n));
    i += 8 + n;
  }
  return out;
}

/** Demuxer for a streamed (follow=1) log body: feed(chunk) -> text; keeps frames split across chunks. */
export function logStream(tty) {
  const dec = new TextDecoder();
  let buf = new Uint8Array(0);
  return (chunk) => {
    if (tty) return dec.decode(chunk, { stream: true });
    const u = new Uint8Array(buf.length + chunk.length);
    u.set(buf); u.set(chunk, buf.length);
    let out = '';
    let i = 0;
    while (i + 8 <= u.length) {
      const n = (u[i + 4] << 24 >>> 0) + (u[i + 5] << 16) + (u[i + 6] << 8) + u[i + 7];
      if (i + 8 + n > u.length) break;
      out += dec.decode(u.subarray(i + 8, i + 8 + n), { stream: true });
      i += 8 + n;
    }
    buf = u.slice(i);
    return out;
  };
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
