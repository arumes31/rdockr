// Run: docker run --rm -v "$PWD/ui:/ui" -w /ui node:22-alpine node --test test/*.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  parseHash, matchRoute, applyFilters, visibleRows, groupRows, containerState,
  portList, logStream, stackOf, cpuPercent, formatBytes,
  parsePorts, parseImageRef, parseEnvText, parseEvents, encodeUtf8Base64,
} from '../js/lib.js';

test('parseHash handles valid and malformed percent escapes', () => {
  assert.deepEqual(parseHash('#/containers/abc?tab=logs'), { path: '/containers/abc', parts: ['containers', 'abc'], query: { tab: 'logs' } });
  assert.equal(parseHash('').path, '/');
  assert.equal(parseHash('#//x//').path, '/x');
  assert.deepEqual(parseHash('#/containers/%E0%A4%A').parts, ['containers', '%E0%A4%A']);
});

test('matchRoute handles valid and malformed percent escapes', () => {
  assert.deepEqual(matchRoute('/containers/:id', '/containers/a%20b'), { id: 'a b' });
  assert.deepEqual(matchRoute('/containers/:id', '/containers/%ZZ'), { id: '%ZZ' });
  assert.equal(matchRoute('/containers/:id', '/containers'), null);
  assert.equal(matchRoute('/stacks/new', '/stacks/3'), null);
  assert.deepEqual(matchRoute('/stacks/new', '/stacks/new'), {});
});

test('visibleRows combines chip, column filters and search', () => {
  const cols = [{ key: 'n' }, { key: 's' }];
  const rows = [{ n: 'web', s: 'running' }, { n: 'db', s: 'running' }, { n: 'web-old', s: 'stopped' }];
  const running = (r) => r.s === 'running';
  assert.deepEqual(visibleRows(rows, cols, { chip: running, q: 'WEB' }), [rows[0]]);
  assert.deepEqual(visibleRows(rows, cols, { filters: { n: 'web' }, q: 'stopped' }), [rows[2]]);
  assert.equal(visibleRows(rows, cols).length, 3);
});

test('applyFilters uses column text and ANDs filters', () => {
  const cols = [{ key: 'n' }, { key: 'p', text: (r) => r.p.join(' ') }];
  const rows = [{ n: 'Web', p: ['80/tcp'] }, { n: 'db', p: ['5432/tcp'] }, { n: 'web2', p: [] }];
  assert.equal(applyFilters(rows, cols, { n: 'WEB' }).length, 2);
  assert.deepEqual(applyFilters(rows, cols, { n: 'web', p: '80' }), [rows[0]]);
  assert.equal(applyFilters(rows, cols, { n: '  ' }).length, 3);
});

test('groupRows sorts names, empty group last', () => {
  const g = groupRows([{ s: 'b' }, { s: '' }, { s: 'a' }, { s: 'b' }], (r) => r.s);
  assert.deepEqual(g.map((x) => [x.name, x.rows.length]), [['a', 1], ['b', 2], ['', 1]]);
});

test('containerState', () => {
  assert.equal(containerState({ State: 'running', Status: 'Up 2 hours' }), 'running');
  assert.equal(containerState({ State: 'running', Status: 'Up 2 hours (unhealthy)' }), 'unhealthy');
  assert.equal(containerState({ State: 'exited', Status: 'Exited (137) 1 hour ago' }), 'failed');
  assert.equal(containerState({ State: 'exited', Status: 'Exited (0) 1 hour ago' }), 'stopped');
  assert.equal(containerState({ State: 'created', Status: 'Created' }), 'stopped');
  assert.equal(containerState({ State: 'dead', Status: '' }), 'failed');
});

test('portList dedupes v4/v6', () => {
  const c = { Ports: [{ PrivatePort: 80, PublicPort: 8080, Type: 'tcp' }, { PrivatePort: 80, PublicPort: 8080, Type: 'tcp' }, { PrivatePort: 443, Type: 'tcp' }] };
  assert.deepEqual(portList(c), ['8080:80/tcp', '443/tcp']);
});

test('stackOf', () => {
  assert.equal(stackOf({ Labels: { 'com.docker.compose.project': 'web' } }), 'web');
  assert.equal(stackOf({ Labels: { 'com.docker.stack.namespace': 'sw' } }), 'sw');
  assert.equal(stackOf({}), '');
});

test('logStream joins split frames and falls back to plain UTF-8 on invalid header or huge frame', () => {
  const frame = (t, s) => { const b = new TextEncoder().encode(s); return [t, 0, 0, 0, 0, 0, 0, b.length, ...b]; };
  const all = new Uint8Array([...frame(1, 'héllo\n'), ...frame(2, 'err\n')]);
  const feed = logStream(false);
  const out = [all.slice(0, 3), all.slice(3, 10), all.slice(10, 16), all.slice(16)].map(feed).join('');
  assert.equal(out, 'héllo\nerr\n');

  const tty = logStream(true);
  const t = new TextEncoder().encode('é!');
  assert.equal(tty(t.slice(0, 1)) + tty(t.slice(1)), 'é!');

  const plain = logStream(false);
  assert.equal(plain(new TextEncoder().encode('plain text log\n')), 'plain text log\n');
  assert.equal(plain(new TextEncoder().encode('more text')), 'more text');

  const huge = new Uint8Array([1, 0, 0, 0, 0x01, 0x00, 0x00, 0x00, 65, 66]);
  const hugeFeed = logStream(false);
  assert.equal(hugeFeed(huge).endsWith('AB'), true);
});

test('parsePorts supports IP:Host:Cont, IPv6, and multiple bindings per container port', () => {
  const { ExposedPorts, PortBindings } = parsePorts([
    '127.0.0.1:8080:80',
    '[::1]:8081:80/tcp',
    '8443:443',
    '53/udp',
  ]);
  assert.deepEqual(Object.keys(ExposedPorts).sort(), ['443/tcp', '53/udp', '80/tcp']);
  assert.deepEqual(PortBindings['80/tcp'], [
    { HostIp: '127.0.0.1', HostPort: '8080' },
    { HostIp: '::1', HostPort: '8081' },
  ]);
  assert.deepEqual(PortBindings['443/tcp'], [{ HostPort: '8443' }]);
  assert.deepEqual(PortBindings['53/udp'], [{ HostPort: '' }]);
});

test('parseImageRef handles registries, tags, and @sha256 digests', () => {
  assert.deepEqual(parseImageRef('nginx'), { name: 'nginx', tag: 'latest' });
  assert.deepEqual(parseImageRef('localhost:5000/app'), { name: 'localhost:5000/app', tag: 'latest' });
  assert.deepEqual(parseImageRef('localhost:5000/app:1.2'), { name: 'localhost:5000/app', tag: '1.2' });
  assert.deepEqual(
    parseImageRef('ghcr.io/org/app@sha256:abcdef0123'),
    { name: 'ghcr.io/org/app', tag: 'sha256:abcdef0123' },
  );
});

test('parseEnvText handles CRLF, trimming, blanks, and comments', () => {
  assert.deepEqual(parseEnvText('  # comment\r\n\r\nFOO=bar=baz\r\n  KEY = val \nnoequals'), [
    { name: 'FOO', value: 'bar=baz' },
    { name: 'KEY', value: ' val' },
  ]);
});

test('parseEvents slices tail before JSON.parse and skips bad lines', () => {
  const txt = 'not-json\n{"a":1}\n{"a":2}\n{"a":3}\n\n';
  assert.deepEqual(parseEvents(txt, 2), [{ a: 2 }, { a: 3 }]);
  assert.deepEqual(parseEvents([{ a: 1 }, { a: 2 }, { a: 3 }], 2), [{ a: 2 }, { a: 3 }]);
  assert.deepEqual(parseEvents({ a: 9 }), [{ a: 9 }]);
});

test('encodeUtf8Base64 encodes multibyte UTF-8 cleanly', () => {
  const b64 = encodeUtf8Base64('héllo 🚀');
  const raw = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  assert.equal(new TextDecoder().decode(raw), 'héllo 🚀');
});

test('cpuPercent and formatBytes', () => {
  const s = { cpu_stats: { cpu_usage: { total_usage: 200 }, system_cpu_usage: 2000, online_cpus: 2 }, precpu_stats: { cpu_usage: { total_usage: 100 }, system_cpu_usage: 1000 } };
  assert.equal(cpuPercent(s), 20);
  assert.equal(cpuPercent({}), 0);
  assert.equal(formatBytes(1536), '1.5 KB');
  assert.equal(formatBytes(0), '0 B');
});
