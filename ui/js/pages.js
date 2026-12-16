// Page renderers. Each route: { path, title, render(el, { params, query, ctx }) }.
import { h, clear, icon, iconBtn, pill, toast, modal, field, confirmDialog } from './dom.js';
import { get, post, put, del, api, docker } from './api.js';
import { listPage, statTiles } from './table.js';
import { containerState, containerName, stackOf, portList, logStream, formatBytes, cpuPercent, envKind } from './lib.js';
import { RC, accessSection, policyModal, teamDetail } from './access.js';

const D = (ctx, p) => docker(ctx.env.Id, p);
const go = (hash) => { location.hash = hash; };
const ago = (sec) => (sec ? new Date(sec * 1000).toLocaleString() : '');
const shortId = (id) => (id || '').replace(/^sha256:/, '').slice(0, 12);
const STATE_CLASS = { running: 'st-up', unhealthy: 'st-warn', failed: 'st-down', stopped: 'st-off' };
const stateCell = (s, label = s) => h('span', { class: `st ${STATE_CLASS[s]}` }, label);
const stackCell = (name) => (name ? h('span', { class: 'stack' }, name) : '');
const nameCell = (text, href) => (href ? h('a', { class: 'rname', href }, text) : h('strong', {}, text));
const pills = (arr, tone) => h('span', { class: 'pills' }, arr.map((t) => pill(t, tone)));
const json = (o) => h('pre', { class: 'code' }, JSON.stringify(o, null, 2));
const needEnv = (el, ctx, kind = 'docker') => {
  if (ctx.env && envKind(ctx.env.Type) === kind) return false;
  el.append(h('p', { class: 'muted' }, `Select a ${kind} environment first.`));
  return true;
};

/** Simple form modal: fields [{name,label,type?,value?,options?,hint?}] -> onSubmit(values). */
function formModal(title, fields, onSubmit, submit = 'Create') {
  const inputs = {};
  const form = h('form', { id: 'mf', onsubmit: async (e) => {
    e.preventDefault();
    const v = Object.fromEntries(Object.entries(inputs).map(([k, i]) => [k, i.type === 'checkbox' ? i.checked : i.value]));
    try { await onSubmit(v); m.close(); toast(`${title}: done`); } catch (err) { toast(err.message, 'err'); }
  } }, fields.map((f) => {
    let i;
    if (f.options) i = h('select', {}, f.options.map(([val, lab]) => h('option', { value: val, selected: String(val) === String(f.value) }, lab)));
    else if (f.type === 'textarea') i = h('textarea', { rows: '12', class: 'mono', spellcheck: 'false' }, f.value || '');
    else i = h('input', { type: f.type || 'text', value: f.type === 'checkbox' ? null : f.value, checked: f.type === 'checkbox' ? f.value : null, required: f.required });
    inputs[f.name] = i;
    return field(f.label, i, f.hint);
  }));
  const m = modal(title, form, [h('button', { type: 'submit', form: 'mf', class: 'btn btn-primary' }, submit)]);
  return m;
}

// ---------- Dashboard ----------
async function dashboard(el, { ctx }) {
  const grid = h('div', { class: 'widgets' });
  el.append(h('h1', {}, 'Dashboard'), grid);
  const w = (title, body, cls = '') => grid.appendChild(h('section', { class: `widget ${cls}`, 'aria-label': title }, h('h2', {}, title), body));
  const i = ctx.info;
  w('System information', i ? h('dl', { class: 'kv' }, [
    ['Hostname', i.Name], ['Docker', i.ServerVersion], ['OS', i.OperatingSystem], ['Kernel', i.KernelVersion],
    ['CPUs', i.NCPU], ['Memory', formatBytes(i.MemTotal)], ['rdockr API', ctx.version]].flatMap(([k, v]) => [h('dt', {}, k), h('dd', {}, String(v ?? ''))])) : h('p', { class: 'muted' }, 'No Docker environment selected.'));
  w('Environments', h('ul', { class: 'envlist' }, ctx.envs.map((e) => h('li', {},
    stateCell(e.Status === 1 ? 'running' : 'failed', e.Status === 1 ? 'up' : 'down'), h('a', { href: '#/dashboard', onclick: () => { localStorage.setItem('rdockr.env', e.Id); } }, e.Name),
    pill(envKind(e.Type), envKind(e.Type) === 'kubernetes' ? 'violet' : 'blue')))));
  if (!i) return;
  const [cs, ims, vols, nets, stacks] = await Promise.all([
    get(D(ctx, '/containers/json?all=1')), get(D(ctx, '/images/json')), get(D(ctx, '/volumes')), get(D(ctx, '/networks')),
    get('/api/stacks').catch(() => [])]);
  const states = cs.map(containerState);
  const n = (s) => states.filter((x) => x === s).length;
  grid.before(statTiles([['Running', n('running'), 'up', '#/containers'], ['Stopped', n('stopped'), 'off', '#/containers'],
    ['Unhealthy', n('failed') + n('unhealthy'), 'down', '#/containers'], ['Images', ims.length, 'accent', '#/images'],
    ['Volumes', (vols.Volumes || []).length, 'accent', '#/volumes'], ['Networks', nets.length, 'accent', '#/networks'],
    ['Stacks', stacks.filter((s) => s.EndpointId === ctx.env.Id).length, 'accent', '#/stacks']]));
  const now = Math.floor(Date.now() / 1000);
  const evs = parseEvents(await get(D(ctx, `/events?since=${now - 86400}&until=${now}`)).catch(() => '')).slice(-8).reverse();
  w('Recent events', evs.length ? h('ul', { class: 'events' }, evs.map((e) => h('li', {}, h('time', {}, new Date(e.time * 1000).toLocaleTimeString()),
    pill(e.Type, 'grey'), ` ${e.Action} `, h('strong', {}, e.Actor?.Attributes?.name || shortId(e.Actor?.ID))))) : h('p', { class: 'muted' }, 'No events in the last 24 hours.'), 'wide');
}

function parseEvents(text) {
  if (Array.isArray(text)) return text;
  if (text && typeof text === 'object') return [text];
  return String(text || '').split('\n').filter(Boolean).map((l) => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean);
}

// ---------- Containers ----------
function containers(el, { ctx }) {
  if (needEnv(el, ctx)) return;
  const act = (verb) => (rows) => Promise.all(rows.map((r) => post(D(ctx, `/containers/${r.Id}/${verb}`)))).then(() => toast(`${verb}: ${rows.length} container(s)`));
  const STATE_ORDER = { failed: 0, unhealthy: 1, running: 2, stopped: 3 };
  const counts = { images: '…', volumes: '…' };
  const page = listPage(el, {
    title: 'Containers',
    load: async () => (await get(D(ctx, '/containers/json?all=1'))).map((c, i) => ({ ...c, _ref: i + 1, _state: containerState(c), _name: containerName(c) })),
    rowId: (r) => r.Id,
    chips: [{ label: 'All' }, { label: 'Running', test: (r) => r._state === 'running' }, { label: 'Stopped', test: (r) => r._state === 'stopped' },
      { label: 'Unhealthy', test: (r) => r._state === 'unhealthy' || r._state === 'failed' }],
    stats: (rows) => {
      const n = (...st) => rows.filter((r) => st.includes(r._state)).length;
      return statTiles([['Running', n('running'), 'up'], ['Stopped', n('stopped'), 'off'], ['Unhealthy', n('failed', 'unhealthy'), 'down'],
        ['Images', counts.images, 'accent', '#/images'], ['Volumes', counts.volumes, 'accent', '#/volumes']]);
    },
    columns: [
      { key: '_state', label: 'Status', render: (r) => stateCell(r._state), text: (r) => r._state },
      { key: '_name', label: 'Name', render: (r) => nameCell(r._name, `#/containers/${r.Id}`) },
      { key: 'Image', label: 'Image', render: (r) => h('span', { class: 'clip img', title: r.Image }, r.Image.replace(/^sha256:/, '').slice(0, 60)) },
      { key: 'Status', label: 'State' },
      { key: 'ports', label: 'Published ports', render: (r) => pills(portList(r), 'chip'), text: (r) => portList(r).join(' ') },
      { key: 'stack', label: 'Stack', render: (r) => (stackOf(r) ? stackCell(stackOf(r)) : ''), text: stackOf },
      { key: 'Created', label: 'Created', render: (r) => ago(r.Created), text: (r) => ago(r.Created) },
      { key: '_ref', label: 'Ref.', num: true },
    ],
    views: [
      { label: 'By Stack', group: stackOf, none: 'No stack' },
      { label: 'By Status', group: (r) => `${STATE_ORDER[r._state]} ${r._state}`.slice(2) },
      { label: 'Alphabetically', sort: (a, b) => a._name.localeCompare(b._name) },
    ],
    create: { label: 'Create New', menu: [
      { label: 'Container', onClick: () => go('#/containers/new') },
      { label: 'Stack', onClick: () => go('#/stacks/new') },
      { label: 'From app template', onClick: () => go('#/templates') }] },
    edit: (r) => go(`#/containers/${r.Id}`),
    remove: (rows) => Promise.all(rows.map((r) => del(D(ctx, `/containers/${r.Id}?force=true&v=0`)))),
    actions: [{ label: 'Start', icon: 'play', multi: true, run: act('start') }, { label: 'Stop', icon: 'stop', multi: true, run: act('stop') },
      { label: 'Restart', icon: 'restart', multi: true, run: act('restart') }],
    open: (r) => go(`#/containers/${r.Id}`),
  });
  Promise.all([get(D(ctx, '/images/json')), get(D(ctx, '/volumes'))])
    .then(([ims, vols]) => { counts.images = ims.length; counts.volumes = (vols.Volumes || []).length; page.reload(); }).catch(() => {});
}

async function containerDetail(el, { id, query, ctx }) {
  if (needEnv(el, ctx)) return;
  const c = await get(D(ctx, `/containers/${encodeURIComponent(id)}/json`));
  const tab = query.tab || 'inspect';
  const tabs = [['inspect', 'Inspect', 'info'], ['logs', 'Logs', 'logs'], ['stats', 'Stats', 'stats'], ['console', 'Console', 'term'], ['access', 'Access', 'key']];
  const running = c.State.Running;
  const action = (verb) => h('button', { type: 'button', class: 'btn', onclick: async () => {
    try { await post(D(ctx, `/containers/${c.Id}/${verb}`)); toast(`${verb}: ${c.Name.slice(1)}`); go(`#/containers/${c.Id}?tab=${tab}&r=${Date.now()}`); } catch (e) { toast(e.message, 'err'); }
  } }, icon({ start: 'play', stop: 'stop', restart: 'restart' }[verb]), verb[0].toUpperCase() + verb.slice(1));
  const body = h('div', { class: 'tabbody' });
  el.append(
    h('div', { class: 'detail-head' }, stateCell(containerState({ State: c.State.Status, Status: c.State.Health ? `(${c.State.Health.Status})` : `Exited (${c.State.ExitCode})` })),
      h('h1', {}, c.Name.slice(1)), pill(c.Config.Image, 'grey'), h('span', { class: 'grow' }),
      running ? action('stop') : action('start'), action('restart'),
      h('button', { type: 'button', class: 'btn', onclick: async () => {
        if (!(await confirmDialog(`Delete container ${c.Name.slice(1)}?`))) return;
        try { await del(D(ctx, `/containers/${c.Id}?force=true`)); go('#/containers'); } catch (e) { toast(e.message, 'err'); }
      } }, icon('trash'), 'Delete')),
    h('div', { class: 'tabs', role: 'tablist' }, tabs.map(([k, l, ic]) => h('a', { role: 'tab', 'aria-selected': String(k === tab), class: k === tab ? 'on' : '', href: `#/containers/${c.Id}?tab=${k}` }, icon(ic), l))),
    body);
  if (tab === 'inspect') {
    const env = c.Config.Env || [];
    body.append(h('div', { class: 'cols' },
      h('section', { class: 'widget' }, h('h2', {}, 'Summary'), h('dl', { class: 'kv' }, [
        ['ID', shortId(c.Id)], ['Status', c.State.Status], ['Created', new Date(c.Created).toLocaleString()], ['Image', c.Config.Image],
        ['Command', (c.Config.Cmd || []).join(' ')], ['Restart policy', c.HostConfig.RestartPolicy?.Name || 'no'],
        ['Networks', Object.keys(c.NetworkSettings.Networks || {}).join(', ')], ['IP', Object.values(c.NetworkSettings.Networks || {}).map((n) => n.IPAddress).filter(Boolean).join(', ')],
      ].flatMap(([k, v]) => [h('dt', {}, k), h('dd', {}, String(v || '—'))]))),
      h('section', { class: 'widget' }, h('h2', {}, 'Environment'), pills(env.map((e) => e.replace(/=.*/, '=…')), 'grey'),
        h('h2', {}, 'Mounts'), pills((c.Mounts || []).map((m) => `${m.Name || m.Source} → ${m.Destination}`), 'blue'),
        h('h2', {}, 'Labels'), pills(Object.entries(c.Config.Labels || {}).map(([k, v]) => `${k}=${v}`), 'green'))),
    h('details', {}, h('summary', {}, 'Raw inspect JSON'), json(c)));
  } else if (tab === 'logs') {
    const pre = h('pre', { class: 'code logs', tabindex: '0', 'aria-label': 'Container logs', 'aria-live': 'off' });
    const follow = h('input', { type: 'checkbox', checked: true });
    const tail = h('select', {}, ['100', '500', '2000', 'all'].map((t) => h('option', { value: t, selected: t === '500' }, t)));
    const ts = h('input', { type: 'checkbox' });
    const MAX = 400000;
    let ctrl;
    // follow=1 keeps the response open; the body is read as it arrives (no polling).
    const load = async () => {
      ctrl?.abort();
      const my = (ctrl = new AbortController());
      pre.textContent = '';
      try {
        const res = await api('GET', D(ctx, `/containers/${c.Id}/logs?stdout=1&stderr=1&tail=${tail.value}&timestamps=${ts.checked ? 1 : 0}&follow=${follow.checked ? 1 : 0}`), undefined, { raw: true, signal: my.signal });
        const feed = logStream(!!c.Config.Tty);
        const reader = res.body.getReader();
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          if (!pre.isConnected) { my.abort(); break; }
          const atEnd = pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 20;
          pre.append(feed(value));
          if (pre.textContent.length > MAX) pre.textContent = pre.textContent.slice(-MAX / 2);
          if (atEnd) pre.scrollTop = pre.scrollHeight;
        }
        if (!pre.textContent) pre.textContent = '(no output)';
      } catch (e) { if (e.name !== 'AbortError') pre.textContent = e.message; }
    };
    tail.onchange = load; ts.onchange = load; follow.onchange = load;
    window.addEventListener('hashchange', () => ctrl?.abort(), { once: true });
    body.append(h('div', { class: 'toolbar' }, h('label', { class: 'chk' }, follow, 'Follow'), h('label', { class: 'chk' }, ts, 'Timestamps'),
      h('label', { class: 'chk' }, 'Lines ', tail), iconBtn('refresh', 'Reload logs', load)), pre);
    load();
  } else if (tab === 'stats') {
    const out = h('div', { class: 'tiles' });
    const hist = [];
    const spark = h('div', { class: 'spark', role: 'img', 'aria-label': 'CPU history' });
    body.append(running ? h('div', {}, out, h('h2', {}, 'CPU % (last minute)'), spark) : h('p', { class: 'muted' }, 'Container is not running.'));
    const tick = async () => {
      if (!out.isConnected) return clearInterval(t);
      try {
        const s = await get(D(ctx, `/containers/${c.Id}/stats?stream=false`));
        const cpu = cpuPercent(s);
        const mem = s.memory_stats || {};
        const nets = Object.values(s.networks || {});
        hist.push(cpu); if (hist.length > 20) hist.shift();
        const max = Math.max(1, ...hist);
        clear(spark, hist.map((v) => h('span', { style: { height: `${(v / max) * 100}%` }, title: `${v.toFixed(1)}%` })));
        clear(out,
          h('div', { class: 'tile' }, h('span', { class: 'tv' }, `${cpu.toFixed(1)}%`), h('span', { class: 'tl' }, 'CPU')),
          h('div', { class: 'tile' }, h('span', { class: 'tv' }, formatBytes(mem.usage)), h('span', { class: 'tl' }, 'Memory'), h('small', {}, `limit ${formatBytes(mem.limit)}`)),
          h('div', { class: 'tile' }, h('span', { class: 'tv' }, formatBytes(nets.reduce((a, n) => a + n.rx_bytes, 0))), h('span', { class: 'tl' }, 'Net RX')),
          h('div', { class: 'tile' }, h('span', { class: 'tv' }, formatBytes(nets.reduce((a, n) => a + n.tx_bytes, 0))), h('span', { class: 'tl' }, 'Net TX')),
          h('div', { class: 'tile' }, h('span', { class: 'tv' }, String(s.pids_stats?.current ?? '')), h('span', { class: 'tl' }, 'PIDs')));
      } catch (e) { clearInterval(t); toast(e.message, 'err'); }
    };
    const t = running ? setInterval(tick, 3000) : 0;
    if (running) tick();
  } else if (tab === 'console') {
    await consoleTab(body, c, ctx);
  } else if (tab === 'access') {
    body.append(await accessSection(c.Rdockr?.ResourceControl, c.Id, RC.container, () => go(`#/containers/${c.Id}?tab=access&r=${Date.now()}`)));
  }
}

async function consoleTab(body, c, ctx) {
  if (!c.State.Running) { body.append(h('p', { class: 'muted' }, 'Container is not running.')); return; }
  const shell = h('select', {}, ['/bin/sh', '/bin/bash', '/bin/ash'].map((s) => h('option', { value: s }, s)));
  const user = h('input', { placeholder: 'root', size: '10' });
  const termEl = h('div', { class: 'term', 'aria-label': 'Terminal' });
  let ws;
  const connect = h('button', { type: 'button', class: 'btn btn-primary' }, icon('term'), 'Connect');
  const disconnect = h('button', { type: 'button', class: 'btn', disabled: true, onclick: () => ws && ws.close() }, 'Disconnect');
  body.append(h('div', { class: 'toolbar' }, h('label', { class: 'chk' }, 'Command ', shell), h('label', { class: 'chk' }, 'User ', user), connect, disconnect), termEl);
  const [{ Terminal }, { FitAddon }] = await Promise.all([import('../vendor/xterm/xterm.js'), import('../vendor/xterm/addon-fit.js')]);
  connect.onclick = async () => {
    try {
      const ex = await post(D(ctx, `/containers/${c.Id}/exec`), { AttachStdin: true, AttachStdout: true, AttachStderr: true, Tty: true, Cmd: [shell.value], User: user.value || undefined });
      clear(termEl);
      const term = new Terminal({ cursorBlink: true, fontFamily: 'ui-monospace, Consolas, monospace', fontSize: 13, theme: { background: getComputedStyle(document.documentElement).getPropertyValue('--code-bg').trim() || '#0f1115' } });
      const fit = new FitAddon();
      term.loadAddon(fit);
      term.open(termEl);
      fit.fit();
      const proto = location.protocol === 'https:' ? 'wss' : 'ws';
      ws = new WebSocket(`${proto}://${location.host}/api/websocket/exec?endpointId=${ctx.env.Id}&id=${ex.Id}`);
      const resize = () => { fit.fit(); post(D(ctx, `/exec/${ex.Id}/resize?h=${term.rows}&w=${term.cols}`)).catch(() => {}); };
      ws.onopen = () => { connect.disabled = true; disconnect.disabled = false; resize(); term.focus(); };
      ws.onmessage = (e) => term.write(typeof e.data === 'string' ? e.data : new Uint8Array(e.data));
      ws.onclose = () => { term.write('\r\n[disconnected]\r\n'); connect.disabled = false; disconnect.disabled = true; };
      term.onData((d) => ws.readyState === 1 && ws.send(d));
      const ro = new ResizeObserver(() => { if (!termEl.isConnected) { ro.disconnect(); ws.close(); } else if (ws.readyState === 1) resize(); });
      ro.observe(termEl);
      window.addEventListener('hashchange', () => ws.close(), { once: true });
    } catch (e) { toast(e.message, 'err'); }
  };
}

async function containerNew(el, { query, ctx }) {
  if (needEnv(el, ctx)) return;
  const regs = await get('/api/registries').catch(() => []);
  const i = {
    image: h('input', { required: true, value: query.image || '', placeholder: 'nginx:latest' }),
    reg: h('select', {}, h('option', { value: '' }, 'Docker Hub (anonymous)'), regs.map((r) => h('option', { value: r.Id }, `${r.Name} (${r.URL})`))),
    pull: h('input', { type: 'checkbox', checked: true }),
    name: h('input', { value: query.name || '' }),
    ports: h('textarea', { rows: '3', class: 'mono', placeholder: '8080:80\n8443:443/tcp' }, query.ports || ''),
    env: h('textarea', { rows: '4', class: 'mono', placeholder: 'KEY=value' }),
    vols: h('textarea', { rows: '3', class: 'mono', placeholder: 'myvolume:/data\n/host/path:/container/path:ro' }),
    restart: h('select', {}, ['no', 'always', 'unless-stopped', 'on-failure'].map((r) => h('option', { value: r }, r))),
    cmd: h('input', { placeholder: 'optional, e.g. sleep infinity' }),
  };
  const lines = (t) => t.value.split('\n').map((s) => s.trim()).filter(Boolean);
  el.append(h('h1', {}, 'Create container'), h('form', { class: 'card form-grid', onsubmit: async (e) => {
    e.preventDefault();
    const image = i.image.value.trim();
    try {
      if (i.pull.checked) await pullImage(ctx, image, i.reg.value);
      const ExposedPorts = {}; const PortBindings = {};
      for (const p of lines(i.ports)) {
        const [hostPart, cont] = p.includes(':') ? [p.slice(0, p.lastIndexOf(':')), p.slice(p.lastIndexOf(':') + 1)] : ['', p];
        const key = cont.includes('/') ? cont : `${cont}/tcp`;
        ExposedPorts[key] = {};
        PortBindings[key] = [{ HostPort: hostPart }];
      }
      const body = { Image: image, Env: lines(i.env), ExposedPorts, HostConfig: { PortBindings, Binds: lines(i.vols), RestartPolicy: { Name: i.restart.value } } };
      if (i.cmd.value.trim()) body.Cmd = i.cmd.value.trim().split(/\s+/);
      const name = i.name.value.trim();
      const res = await post(D(ctx, `/containers/create${name ? `?name=${encodeURIComponent(name)}` : ''}`), body);
      await post(D(ctx, `/containers/${res.Id}/start`));
      toast('Container started');
      go(`#/containers/${res.Id}`);
    } catch (err) { toast(err.message, 'err'); }
  } },
  field('Image', i.image), field('Registry', i.reg), h('label', { class: 'chk' }, i.pull, 'Always pull the image'),
  field('Name', i.name), field('Published ports (host:container)', i.ports), field('Environment variables', i.env),
  field('Volumes / binds', i.vols), field('Restart policy', i.restart), field('Command', i.cmd),
  h('div', { class: 'actions' }, h('button', { type: 'submit', class: 'btn btn-primary' }, 'Deploy the container'), h('a', { class: 'btn', href: '#/containers' }, 'Cancel'))));
}

/** Pulls an image; registryId goes in X-Registry-Auth. Waits for the stream to end. */
async function pullImage(ctx, image, registryId) {
  const at = image.lastIndexOf(':');
  const [name, tag] = at > image.lastIndexOf('/') ? [image.slice(0, at), image.slice(at + 1)] : [image, 'latest'];
  const headers = registryId ? { 'X-Registry-Auth': btoa(JSON.stringify({ registryId: Number(registryId) })) } : {};
  const res = await api('POST', D(ctx, `/images/create?fromImage=${encodeURIComponent(name)}&tag=${encodeURIComponent(tag)}`), undefined, { headers, raw: true });
  const text = await res.text();
  const errLine = text.split('\n').map((l) => { try { return JSON.parse(l); } catch { return {}; } }).find((l) => l.error);
  if (errLine) throw new Error(errLine.error);
}

// ---------- Images / volumes / networks ----------
function images(el, { ctx }) {
  if (needEnv(el, ctx)) return;
  listPage(el, {
    title: 'Images',
    load: async () => {
      const [ims, cs] = await Promise.all([get(D(ctx, '/images/json')), get(D(ctx, '/containers/json?all=1'))]);
      return ims.map((m, i) => ({ ...m, _ref: i + 1, _tag: (m.RepoTags || [])[0] || '<none>', _used: cs.some((c) => c.ImageID === m.Id) }));
    },
    rowId: (r) => r.Id,
    columns: [
      { key: '_used', label: 'Used', render: (r) => stateCell(r._used ? 'running' : 'stopped', r._used ? 'used' : 'unused'), text: (r) => (r._used ? 'used' : 'unused') },
      { key: '_tag', label: 'Tags', render: (r) => h('span', {}, h('strong', {}, r._tag), ' ', pills((r.RepoTags || []).slice(1), 'grey')), text: (r) => (r.RepoTags || []).join(' ') },
      { key: 'Id', label: 'ID', render: (r) => h('code', {}, shortId(r.Id)) },
      { key: 'Size', label: 'Size', num: true, render: (r) => formatBytes(r.Size), text: (r) => formatBytes(r.Size) },
      { key: 'Created', label: 'Created', render: (r) => ago(r.Created), text: (r) => ago(r.Created) },
      { key: '_ref', label: 'Ref.', num: true },
    ],
    views: [{ label: 'By Usage', group: (r) => (r._used ? 'In use' : 'Unused') }, { label: 'By Size', sort: (a, b) => b.Size - a.Size },
      { label: 'Alphabetically', sort: (a, b) => a._tag.localeCompare(b._tag) }],
    create: { label: 'Pull image', onClick: () => pullModal(ctx) },
    remove: (rows) => Promise.all(rows.map((r) => del(D(ctx, `/images/${r.Id}?force=false`)))),
    actions: [{ label: 'Run', icon: 'play', run: ([r]) => go(`#/containers/new?image=${encodeURIComponent(r._tag)}`) }],
  });
}

async function pullModal(ctx) {
  const regs = await get('/api/registries').catch(() => []);
  formModal('Pull image', [
    { name: 'image', label: 'Image', required: true, hint: 'e.g. nginx:alpine' },
    { name: 'reg', label: 'Registry', options: [['', 'Docker Hub (anonymous)'], ...regs.map((r) => [r.Id, `${r.Name} (${r.URL})`])] },
  ], async (v) => { toast(`Pulling ${v.image}…`); await pullImage(ctx, v.image.trim(), v.reg); }, 'Pull');
}

function volumes(el, { ctx }) {
  if (needEnv(el, ctx)) return;
  listPage(el, {
    title: 'Volumes',
    load: async () => (await get(D(ctx, '/volumes'))).Volumes.map((v, i) => ({ ...v, _ref: i + 1 })) ,
    rowId: (r) => r.Name,
    columns: [
      { key: 'Name', label: 'Name', render: (r) => nameCell(r.Name.length > 40 ? `${r.Name.slice(0, 24)}…` : r.Name, `#/volumes/${encodeURIComponent(r.Name)}`), text: (r) => r.Name },
      { key: 'Driver', label: 'Driver', render: (r) => pill(r.Driver, 'grey') },
      { key: 'stack', label: 'Stack', render: (r) => (stackOf(r) ? stackCell(stackOf(r)) : ''), text: stackOf },
      { key: 'Mountpoint', label: 'Mount point', render: (r) => h('code', {}, r.Mountpoint) },
      { key: '_ref', label: 'Ref.', num: true },
    ],
    views: [{ label: 'By Stack', group: stackOf, none: 'No stack' }, { label: 'Alphabetically', sort: (a, b) => a.Name.localeCompare(b.Name) }],
    create: { onClick: () => formModal('Create volume', [{ name: 'Name', label: 'Name', required: true }, { name: 'Driver', label: 'Driver', value: 'local' }],
      (v) => post(D(ctx, '/volumes/create'), v).then(() => go(`#/volumes?r=${Date.now()}`))) },
    remove: (rows) => Promise.all(rows.map((r) => del(D(ctx, `/volumes/${encodeURIComponent(r.Name)}`)))),
    open: (r) => go(`#/volumes/${encodeURIComponent(r.Name)}`),
  });
}

function networks(el, { ctx }) {
  if (needEnv(el, ctx)) return;
  const builtin = ['bridge', 'host', 'none', 'ingress', 'docker_gwbridge'];
  listPage(el, {
    title: 'Networks',
    load: async () => (await get(D(ctx, '/networks'))).map((n, i) => ({ ...n, _ref: i + 1 })),
    rowId: (r) => r.Id,
    columns: [
      { key: 'Name', label: 'Name', render: (r) => nameCell(r.Name, `#/networks/${r.Id}`) },
      { key: 'Driver', label: 'Driver', render: (r) => pill(r.Driver, 'grey') },
      { key: 'Scope', label: 'Scope' },
      { key: 'subnet', label: 'Subnet', render: (r) => pills((r.IPAM?.Config || []).map((c) => c.Subnet).filter(Boolean), 'blue'), text: (r) => (r.IPAM?.Config || []).map((c) => c.Subnet).join(' ') },
      { key: 'stack', label: 'Stack', render: (r) => (stackOf(r) ? stackCell(stackOf(r)) : ''), text: stackOf },
      { key: '_ref', label: 'Ref.', num: true },
    ],
    views: [{ label: 'By Driver', group: (r) => r.Driver }, { label: 'By Stack', group: stackOf, none: 'No stack' }, { label: 'Alphabetically', sort: (a, b) => a.Name.localeCompare(b.Name) }],
    create: { onClick: () => formModal('Create network', [{ name: 'Name', label: 'Name', required: true },
      { name: 'Driver', label: 'Driver', options: [['bridge', 'bridge'], ['overlay', 'overlay'], ['macvlan', 'macvlan']] }],
    (v) => post(D(ctx, '/networks/create'), { ...v, CheckDuplicate: true }).then(() => go(`#/networks?r=${Date.now()}`))) },
    remove: (rows) => Promise.all(rows.filter((r) => !builtin.includes(r.Name)).map((r) => del(D(ctx, `/networks/${r.Id}`)))),
    open: (r) => go(`#/networks/${r.Id}`),
  });
}

/** Detail page of a volume, network, secret or config: summary, access control, raw JSON. */
function dockerDetail(kind) {
  return async (el, { id, ctx }) => {
    if (needEnv(el, ctx)) return;
    // Secrets and configs carry their control only in the list (the engine's inspect is not decorated).
    const obj = ['secrets', 'configs'].includes(kind)
      ? (await get(D(ctx, `/${kind}`))).find((x) => x.ID === id)
      : await get(D(ctx, `/${kind}/${encodeURIComponent(id)}`));
    if (!obj) throw new Error(`No such ${kind.slice(0, -1)}: ${id}`);
    const name = obj.Name || obj.Spec?.Name || id;
    const rid = { volumes: obj.ResourceID, networks: obj.Id }[kind] || obj.ID;
    const type = { volumes: RC.volume, networks: RC.network, secrets: RC.secret, configs: RC.config }[kind];
    const kv = kind === 'volumes' ? [['Driver', obj.Driver], ['Mount point', obj.Mountpoint], ['Created', obj.CreatedAt], ['Stack', stackOf(obj)]]
      : kind === 'networks' ? [['ID', shortId(obj.Id)], ['Driver', obj.Driver], ['Scope', obj.Scope], ['Subnet', (obj.IPAM?.Config || []).map((c) => c.Subnet).join(', ')], ['Containers', Object.keys(obj.Containers || {}).length]]
        : [['ID', shortId(obj.ID)], ['Created', new Date(obj.CreatedAt).toLocaleString()], ['Updated', new Date(obj.UpdatedAt).toLocaleString()]];
    el.append(h('div', { class: 'detail-head' }, h('h1', {}, name), pill(kind.slice(0, -1), 'grey'), h('span', { class: 'grow' }), h('a', { class: 'btn', href: `#/${kind}` }, 'Back to list')),
      h('div', { class: 'cols' },
        h('section', { class: 'widget' }, h('h2', {}, 'Summary'), h('dl', { class: 'kv' }, kv.flatMap(([k, v]) => [h('dt', {}, k), h('dd', {}, String(v || '—'))]))),
        await accessSection(obj.Rdockr?.ResourceControl, rid, type, () => go(`#/${kind}/${encodeURIComponent(id)}?r=${Date.now()}`))),
      h('details', {}, h('summary', {}, 'Raw JSON'), json(obj)));
  };
}

// ---------- Stacks ----------
function stacks(el, { ctx }) {
  if (needEnv(el, ctx)) return;
  const q = `endpointId=${ctx.env.Id}`;
  listPage(el, {
    title: 'Stacks',
    load: async () => (await get('/api/stacks')).filter((s) => s.EndpointId === ctx.env.Id),
    rowId: (r) => String(r.Id),
    columns: [
      { key: 'Status', label: 'Status', render: (r) => stateCell(r.Status === 1 ? 'running' : 'stopped', r.Status === 1 ? 'active' : 'inactive'), text: (r) => (r.Status === 1 ? 'active' : 'inactive') },
      { key: 'Name', label: 'Name', render: (r) => nameCell(r.Name, `#/stacks/${r.Id}`) },
      { key: 'Type', label: 'Type', render: (r) => pill(r.Type === 1 ? 'swarm' : 'compose', r.Type === 1 ? 'violet' : 'blue'), text: (r) => (r.Type === 1 ? 'swarm' : 'compose') },
      { key: 'git', label: 'Source', render: (r) => pill(r.GitConfig ? 'git' : 'editor', 'grey'), text: (r) => (r.GitConfig ? 'git' : 'editor') },
      { key: 'Id', label: 'Ref.', num: true },
    ],
    views: [{ label: 'By Type', group: (r) => (r.Type === 1 ? 'Swarm' : 'Compose') }, { label: 'Alphabetically', sort: (a, b) => a.Name.localeCompare(b.Name) }],
    create: { onClick: () => go('#/stacks/new') },
    edit: (r) => go(`#/stacks/${r.Id}`),
    open: (r) => go(`#/stacks/${r.Id}`),
    remove: (rows) => Promise.all(rows.map((r) => del(`/api/stacks/${r.Id}?${q}`))),
    actions: [{ label: 'Start', icon: 'play', run: ([r]) => post(`/api/stacks/${r.Id}/start?${q}`) }, { label: 'Stop', icon: 'stop', run: ([r]) => post(`/api/stacks/${r.Id}/stop?${q}`) }],
  });
}

const SAMPLE = 'services:\n  web:\n    image: nginx:alpine\n    ports:\n      - "8080:80"\n';

async function stackEditor(el, { id, query, ctx }) {
  if (needEnv(el, ctx)) return;
  const isNew = id === undefined;
  let stack = null; let content = SAMPLE;
  if (!isNew) {
    stack = await get(`/api/stacks/${id}`);
    content = (await get(`/api/stacks/${id}/file`)).StackFileContent;
  } else if (query.template) {
    content = (await get(`/api/custom_templates/${query.template}/file`)).FileContent;
  }
  const name = h('input', { required: true, value: stack?.Name || '', disabled: !isNew, pattern: '[a-z0-9][a-z0-9_\\-]*', title: 'lowercase letters, digits, - and _' });
  const editor = h('textarea', { class: 'mono editor', rows: '24', spellcheck: 'false', 'aria-label': 'Compose file' }, content);
  editor.addEventListener('keydown', (e) => {
    if (e.key === 'Tab') { e.preventDefault(); editor.setRangeText('  ', editor.selectionStart, editor.selectionEnd, 'end'); }
  });
  const env = h('textarea', { class: 'mono', rows: '3', placeholder: 'KEY=value' }, (stack?.Env || []).map((e) => `${e.name}=${e.value}`).join('\n'));
  const envList = () => env.value.split('\n').filter((l) => l.includes('=')).map((l) => ({ name: l.slice(0, l.indexOf('=')).trim(), value: l.slice(l.indexOf('=') + 1) }));
  const swarm = ctx.info?.Swarm?.LocalNodeState === 'active';
  el.append(h('h1', {}, isNew ? 'Create stack' : `Stack ${stack.Name}`), h('form', { class: 'card', onsubmit: async (e) => {
    e.preventDefault();
    try {
      if (isNew) {
        const kind = swarm ? 'swarm' : 'standalone';
        const body = { Name: name.value, StackFileContent: editor.value, Env: envList() };
        if (swarm) body.SwarmID = ctx.info.Swarm.Cluster?.ID;
        const s = await post(`/api/stacks/create/${kind}/string?endpointId=${ctx.env.Id}`, body);
        toast('Stack deployed');
        go(`#/stacks/${s.Id}`);
      } else {
        await put(`/api/stacks/${id}?endpointId=${ctx.env.Id}`, { StackFileContent: editor.value, Env: envList(), Prune: false });
        toast('Stack updated');
      }
    } catch (err) { toast(err.message, 'err'); }
  } }, field('Name', name), field('Compose file', editor, 'Tab inserts two spaces.'), field('Environment variables', env),
  h('div', { class: 'actions' }, h('button', { type: 'submit', class: 'btn btn-primary' }, isNew ? 'Deploy the stack' : 'Update the stack'), h('a', { class: 'btn', href: '#/stacks' }, 'Cancel'))));
  if (!isNew) {
    const cs = (await get(D(ctx, '/containers/json?all=1'))).filter((c) => stackOf(c) === stack.Name);
    el.append(await accessSection(stack.ResourceControl, `${stack.EndpointId}_${stack.Name}`, RC.stack, () => go(`#/stacks/${id}?r=${Date.now()}`)));
    el.append(h('section', { class: 'card', 'aria-label': 'Stack containers' }, h('h2', {}, 'Containers'),
      cs.length ? h('ul', { class: 'envlist' }, cs.map((c) => h('li', {}, stateCell(containerState(c)), h('a', { class: 'rname', href: `#/containers/${c.Id}` }, containerName(c)))))
        : h('p', { class: 'muted' }, 'No containers.')));
  }
}

// ---------- Events / log ----------
function events(el, { ctx }) {
  if (needEnv(el, ctx)) return;
  listPage(el, {
    title: 'Events',
    load: async () => {
      const now = Math.floor(Date.now() / 1000);
      return parseEvents(await get(D(ctx, `/events?since=${now - 86400}&until=${now}`))).reverse().map((e, i) => ({ ...e, _k: `${e.timeNano}-${i}`, _ref: i + 1 }));
    },
    rowId: (r) => r._k,
    columns: [
      { key: 'time', label: 'Time', render: (r) => new Date(r.time * 1000).toLocaleString(), text: (r) => new Date(r.time * 1000).toLocaleString() },
      { key: 'Type', label: 'Type', render: (r) => pill(r.Type, 'grey') },
      { key: 'Action', label: 'Action', render: (r) => h('strong', {}, r.Action) },
      { key: 'actor', label: 'Object', render: (r) => r.Actor?.Attributes?.name || shortId(r.Actor?.ID), text: (r) => r.Actor?.Attributes?.name || r.Actor?.ID },
      { key: '_ref', label: 'Ref.', num: true },
    ],
    views: [{ label: 'Newest first' }, { label: 'By Type', group: (r) => r.Type }],
  });
}

function activity(el) {
  listPage(el, {
    title: 'Activity log',
    load: async () => (await get('/api/rdockr/activity')).map((e) => ({ ...e, _t: new Date(e.Timestamp * 1000).toLocaleString() })),
    rowId: (r) => String(r.Id),
    columns: [
      { key: '_t', label: 'Time' },
      { key: 'Username', label: 'User', render: (r) => h('strong', {}, r.Username || '—') },
      { key: 'Action', label: 'Action', render: (r) => pill(r.Action, /fail/.test(r.Action) ? 'red' : /^log/.test(r.Action) ? 'violet' : 'grey') },
      { key: 'Path', label: 'Path', render: (r) => h('code', {}, r.Path) },
      { key: 'Status', label: 'Status', num: true, render: (r) => pill(String(r.Status), r.Status >= 400 ? 'red' : 'green'), text: (r) => String(r.Status) },
      { key: 'Id', label: 'Ref.', num: true },
    ],
    views: [{ label: 'Newest first' }, { label: 'By User', group: (r) => r.Username }, { label: 'By Action', group: (r) => r.Action }],
  });
}

// ---------- Swarm ----------
function swarmList(kind) {
  return (el, { ctx }) => {
    if (needEnv(el, ctx)) return;
    const cfg = {
      services: { columns: [
        { key: 'name', label: 'Name', render: (r) => h('strong', {}, r.Spec.Name), text: (r) => r.Spec.Name },
        { key: 'image', label: 'Image', text: (r) => r.Spec.TaskTemplate?.ContainerSpec?.Image?.split('@')[0], render: (r) => r.Spec.TaskTemplate?.ContainerSpec?.Image?.split('@')[0] },
        { key: 'mode', label: 'Mode', text: (r) => (r.Spec.Mode?.Replicated ? `replicated ${r.Spec.Mode.Replicated.Replicas}` : 'global'), render: (r) => pill(r.Spec.Mode?.Replicated ? `replicated × ${r.Spec.Mode.Replicated.Replicas}` : 'global', 'blue') },
        { key: 'ports', label: 'Ports', text: (r) => (r.Endpoint?.Ports || []).map((p) => `${p.PublishedPort}:${p.TargetPort}`).join(' '), render: (r) => pills((r.Endpoint?.Ports || []).map((p) => `${p.PublishedPort}:${p.TargetPort}`), 'blue') },
        { key: 'stack', label: 'Stack', text: (r) => r.Spec.Labels?.['com.docker.stack.namespace'] || '', render: (r) => stackCell(r.Spec.Labels?.['com.docker.stack.namespace']) }],
      views: [{ label: 'By Stack', group: (r) => r.Spec.Labels?.['com.docker.stack.namespace'] || '', none: 'No stack' }, { label: 'Alphabetically', sort: (a, b) => a.Spec.Name.localeCompare(b.Spec.Name) }] },
      nodes: { columns: [
        { key: 'st', label: 'Status', render: (r) => stateCell(r.Status.State === 'ready' ? 'running' : 'failed', r.Status.State), text: (r) => r.Status.State },
        { key: 'host', label: 'Hostname', render: (r) => h('strong', {}, r.Description.Hostname), text: (r) => r.Description.Hostname },
        { key: 'role', label: 'Role', render: (r) => pill(r.Spec.Role, r.Spec.Role === 'manager' ? 'violet' : 'grey'), text: (r) => r.Spec.Role },
        { key: 'av', label: 'Availability', text: (r) => r.Spec.Availability, render: (r) => r.Spec.Availability },
        { key: 'eng', label: 'Engine', text: (r) => r.Description.Engine?.EngineVersion, render: (r) => r.Description.Engine?.EngineVersion }] },
      configs: { columns: [{ key: 'name', label: 'Name', render: (r) => nameCell(r.Spec.Name, `#/configs/${r.ID}`), text: (r) => r.Spec.Name },
        { key: 'CreatedAt', label: 'Created', render: (r) => new Date(r.CreatedAt).toLocaleString() }] },
      secrets: { columns: [{ key: 'name', label: 'Name', render: (r) => nameCell(r.Spec.Name, `#/secrets/${r.ID}`), text: (r) => r.Spec.Name },
        { key: 'CreatedAt', label: 'Created', render: (r) => new Date(r.CreatedAt).toLocaleString() }] },
    }[kind];
    listPage(el, {
      title: kind,
      load: () => get(D(ctx, `/${kind}`)),
      rowId: (r) => r.ID,
      ...cfg,
      create: kind === 'configs' || kind === 'secrets' ? { onClick: () => formModal(`Create ${kind.slice(0, -1)}`, [{ name: 'Name', label: 'Name', required: true }, { name: 'Data', label: 'Content', type: 'textarea' }],
        (v) => post(D(ctx, `/${kind}/create`), { Name: v.Name, Data: btoa(unescape(encodeURIComponent(v.Data))) }).then(() => go(`#/${kind}?r=${Date.now()}`))) } : undefined,
      remove: kind === 'nodes' ? undefined : (rows) => Promise.all(rows.map((r) => del(D(ctx, `/${kind}/${r.ID}`)))),
      open: kind === 'configs' || kind === 'secrets' ? (r) => go(`#/${kind}/${r.ID}`) : undefined,
    });
  };
}

// ---------- Kubernetes ----------
function k8sList(kind) {
  return (el, { ctx }) => {
    if (needEnv(el, ctx, 'kubernetes')) return;
    const K = (p) => `/api/endpoints/${ctx.env.Id}/kubernetes${p}`;
    const meta = (r) => r.metadata || {};
    listPage(el, kind === 'namespaces' ? {
      title: 'Namespaces',
      load: async () => (await get(K('/api/v1/namespaces'))).items,
      rowId: (r) => meta(r).uid,
      columns: [
        { key: 'st', label: 'Status', render: (r) => stateCell(r.status?.phase === 'Active' ? 'running' : 'stopped', r.status?.phase || ''), text: (r) => r.status?.phase },
        { key: 'name', label: 'Name', render: (r) => h('strong', {}, meta(r).name), text: (r) => meta(r).name },
        { key: 'sys', label: 'System', render: (r) => (/^kube-/.test(meta(r).name) ? pill('system', 'grey') : ''), text: (r) => (/^kube-/.test(meta(r).name) ? 'system' : '') },
        { key: 'created', label: 'Created', text: (r) => meta(r).creationTimestamp, render: (r) => new Date(meta(r).creationTimestamp).toLocaleString() }],
    } : {
      title: 'Applications',
      load: async () => (await get(K('/apis/apps/v1/deployments'))).items,
      rowId: (r) => meta(r).uid,
      columns: [
        { key: 'st', label: 'Status', render: (r) => stateCell((r.status?.readyReplicas || 0) >= (r.spec?.replicas || 0) ? 'running' : 'failed'), text: (r) => `${r.status?.readyReplicas || 0}/${r.spec?.replicas}` },
        { key: 'name', label: 'Name', render: (r) => nameCell(meta(r).name, `#/k8s/applications/${encodeURIComponent(meta(r).namespace)}/${encodeURIComponent(meta(r).name)}`), text: (r) => meta(r).name },
        { key: 'ns', label: 'Namespace', render: (r) => pill(meta(r).namespace, 'grey'), text: (r) => meta(r).namespace },
        { key: 'img', label: 'Image', text: (r) => (r.spec?.template?.spec?.containers || []).map((c) => c.image).join(' '), render: (r) => (r.spec?.template?.spec?.containers || []).map((c) => c.image).join(', ') },
        { key: 'rep', label: 'Replicas', num: true, text: (r) => `${r.status?.readyReplicas || 0}/${r.spec?.replicas}`, render: (r) => `${r.status?.readyReplicas || 0}/${r.spec?.replicas}` }],
      views: [{ label: 'By Namespace', group: (r) => meta(r).namespace }, { label: 'Alphabetically', sort: (a, b) => meta(a).name.localeCompare(meta(b).name) }],
      open: (r) => go(`#/k8s/applications/${encodeURIComponent(meta(r).namespace)}/${encodeURIComponent(meta(r).name)}`),
    });
  };
}

/** Kubernetes application (Deployment): summary, containers, pods, raw object. */
async function k8sAppDetail(el, { ns, name, ctx }) {
  if (needEnv(el, ctx, 'kubernetes')) return;
  const K = (p) => `/api/endpoints/${ctx.env.Id}/kubernetes${p}`;
  const nsp = `/namespaces/${encodeURIComponent(ns)}`;
  const d = await get(K(`/apis/apps/v1${nsp}/deployments/${encodeURIComponent(name)}`));
  const sel = Object.entries(d.spec?.selector?.matchLabels || {}).map(([k, v]) => `${k}=${v}`).join(',');
  const pods = sel ? (await get(K(`/api/v1${nsp}/pods?labelSelector=${encodeURIComponent(sel)}`))).items : [];
  const ready = d.status?.readyReplicas || 0;
  const want = d.spec?.replicas ?? 0;
  const conts = d.spec?.template?.spec?.containers || [];
  const table = (head, rows) => h('table', { class: 'grid' }, h('thead', {}, h('tr', {}, head.map((t) => h('th', {}, t)))),
    h('tbody', {}, rows.map((r) => h('tr', {}, r.map((c) => h('td', {}, c))))));
  el.append(h('div', { class: 'detail-head' }, stateCell(ready >= want ? 'running' : 'failed'), h('h1', {}, name), pill(ns, 'grey'), pill('Deployment', 'violet'),
    h('span', { class: 'grow' }), h('a', { class: 'btn', href: '#/k8s/applications' }, 'Back to list')),
  h('div', { class: 'cols' },
    h('section', { class: 'widget' }, h('h2', {}, 'Summary'), h('dl', { class: 'kv' }, [
      ['Replicas', `${ready} ready / ${want} desired`], ['Strategy', d.spec?.strategy?.type], ['Selector', sel],
      ['Created', new Date(d.metadata.creationTimestamp).toLocaleString()], ['Revision', d.metadata.annotations?.['deployment.kubernetes.io/revision']],
    ].flatMap(([k, v]) => [h('dt', {}, k), h('dd', {}, String(v ?? '—'))]))),
    h('section', { class: 'widget' }, h('h2', {}, 'Containers'), table(['Name', 'Image', 'Ports', 'Env'],
      conts.map((c) => [h('strong', {}, c.name), c.image, pills((c.ports || []).map((p) => `${p.containerPort}/${p.protocol || 'TCP'}`), 'blue'), String((c.env || []).length)])))),
  h('section', { class: 'widget' }, h('h2', {}, `Pods (${pods.length})`), pods.length ? table(['Status', 'Name', 'Node', 'IP', 'Restarts', 'Started'],
    pods.map((p) => [stateCell(p.status?.phase === 'Running' ? 'running' : p.status?.phase === 'Succeeded' ? 'stopped' : 'failed'), h('strong', {}, p.metadata.name),
      p.spec?.nodeName || '', p.status?.podIP || '', String((p.status?.containerStatuses || []).reduce((a, c) => a + c.restartCount, 0)),
      p.status?.startTime ? new Date(p.status.startTime).toLocaleString() : ''])) : h('p', { class: 'muted' }, 'No pods.')),
  h('details', {}, h('summary', {}, 'Raw Deployment JSON'), json(d)));
}

// ---------- Environments, groups, tags ----------
// Edge environments (types 4 and 7) are trusted only once explicitly accepted.
const untrusted = (r) => ([4, 7].includes(r.Type) ? r.UserTrusted !== true : r.UserTrusted === false);
function environments(el, { ctx }) {
  let groups = []; let tags = [];
  listPage(el, {
    title: 'Environments',
    load: async () => {
      [groups, tags] = await Promise.all([get('/api/endpoint_groups').catch(() => []), get('/api/tags').catch(() => [])]);
      return get('/api/endpoints');
    },
    rowId: (r) => String(r.Id),
    columns: [
      { key: 'Status', label: 'Status', render: (r) => stateCell(r.Status === 1 ? 'running' : 'failed', r.Status === 1 ? 'up' : 'down'), text: (r) => (r.Status === 1 ? 'up' : 'down') },
      { key: 'Name', label: 'Name', render: (r) => h('strong', {}, r.Name) },
      { key: 'Type', label: 'Type', render: (r) => pill(envKind(r.Type), envKind(r.Type) === 'kubernetes' ? 'violet' : 'blue'), text: (r) => envKind(r.Type) },
      { key: 'URL', label: 'URL', render: (r) => h('code', {}, r.URL) },
      { key: 'grp', label: 'Group', text: (r) => groups.find((g) => g.Id === r.GroupId)?.Name || '', render: (r) => groups.find((g) => g.Id === r.GroupId)?.Name || '' },
      { key: 'tags', label: 'Tags', text: (r) => (r.TagIds || []).map((t) => tags.find((x) => x.ID === t)?.Name).join(' '), render: (r) => pills((r.TagIds || []).map((t) => tags.find((x) => x.ID === t)?.Name || t), 'green') },
      { key: 'trust', label: 'Trusted', text: (r) => (untrusted(r) ? 'no' : 'yes'), render: (r) => (untrusted(r) ? pill('untrusted', 'red') : '') },
      { key: 'Id', label: 'Ref.', num: true },
    ],
    views: [{ label: 'By Group', group: (r) => groups.find((g) => g.Id === r.GroupId)?.Name || '' }, { label: 'Alphabetically', sort: (a, b) => a.Name.localeCompare(b.Name) }],
    create: { onClick: () => formModal('Add Docker environment', [
      { name: 'Name', label: 'Name', required: true },
      { name: 'URL', label: 'URL', required: true, value: 'tcp://', hint: 'tcp://host:2375, or unix:///var/run/docker.sock' },
      { name: 'GroupID', label: 'Group', options: groups.map((g) => [g.Id, g.Name]) }],
    (v) => { const f = new FormData(); f.set('Name', v.Name); f.set('URL', v.URL); f.set('EndpointCreationType', '1'); f.set('GroupID', v.GroupID || '1'); return post('/api/endpoints', f).then(() => go(`#/environments?r=${Date.now()}`)); }) },
    edit: (r) => formModal(`Edit ${r.Name}`, [{ name: 'Name', label: 'Name', value: r.Name, required: true }, { name: 'URL', label: 'URL', value: r.URL },
      { name: 'GroupID', label: 'Group', value: r.GroupId, options: groups.map((g) => [g.Id, g.Name]) }],
    (v) => put(`/api/endpoints/${r.Id}`, { Name: v.Name, URL: v.URL, GroupID: Number(v.GroupID) }).then(() => go(`#/environments?r=${Date.now()}`)), 'Save'),
    remove: (rows) => Promise.all(rows.map((r) => del(`/api/endpoints/${r.Id}`))),
    actions: [{ label: 'Use', icon: 'play', run: ([r]) => { localStorage.setItem('rdockr.env', r.Id); go('#/dashboard'); } },
      { label: 'Access', icon: 'key', run: ([r]) => policyModal('/api/endpoints', r, () => go(`#/environments?r=${Date.now()}`)) },
      // Edge environments start untrusted: no tunnel until an admin trusts the bound agent.
      { label: 'Trust', icon: 'check', run: ([r]) => put(`/api/endpoints/${r.Id}`, { UserTrusted: true }).then(() => go(`#/environments?r=${Date.now()}`)) }],
  });
}

const simpleCrud = (title, url, idKey, cols, createFields, toBody = (v) => v, extra = {}) => (el) => listPage(el, {
  title,
  load: () => get(url),
  rowId: (r) => String(r[idKey]),
  columns: [...cols, { key: idKey, label: 'Ref.', num: true }],
  create: createFields && { onClick: () => formModal(`Create ${title.toLowerCase().replace(/s$/, '')}`, createFields, (v) => post(url, toBody(v)).then(() => go(`${location.hash.split('?')[0]}?r=${Date.now()}`))) },
  remove: (rows) => Promise.all(rows.map((r) => del(`${url}/${r[idKey]}`))),
  ...extra,
});

const groupsPage = simpleCrud('Groups', '/api/endpoint_groups', 'Id', [{ key: 'Name', label: 'Name', render: (r) => h('strong', {}, r.Name) }, { key: 'Description', label: 'Description' }],
  [{ name: 'Name', label: 'Name', required: true }, { name: 'Description', label: 'Description' }], undefined,
  { actions: [{ label: 'Access', icon: 'key', run: ([r]) => policyModal('/api/endpoint_groups', r, () => go(`#/groups?r=${Date.now()}`)) }] });
const tagsPage = simpleCrud('Tags', '/api/tags', 'ID', [{ key: 'Name', label: 'Name', render: (r) => pill(r.Name, 'green') }], [{ name: 'Name', label: 'Name', required: true }]);
const ROLE = { 1: 'administrator', 2: 'standard user' };
const usersPage = simpleCrud('Users', '/api/users', 'Id', [
  { key: 'Username', label: 'Username', render: (r) => h('strong', {}, r.Username) },
  { key: 'Role', label: 'Role', render: (r) => pill(ROLE[r.Role] || r.Role, r.Role === 1 ? 'violet' : 'grey'), text: (r) => ROLE[r.Role] }],
[{ name: 'Username', label: 'Username', required: true }, { name: 'Password', label: 'Password', type: 'password', required: true, hint: 'At least 12 characters.' },
  { name: 'Role', label: 'Role', options: [[2, 'Standard user'], [1, 'Administrator']] }], (v) => ({ ...v, Role: Number(v.Role) }));
const teamsPage = simpleCrud('Teams', '/api/teams', 'Id', [{ key: 'Name', label: 'Name', render: (r) => nameCell(r.Name, `#/teams/${r.Id}`) }], [{ name: 'Name', label: 'Name', required: true }],
  undefined, { open: (r) => go(`#/teams/${r.Id}`), edit: (r) => go(`#/teams/${r.Id}`) });
const registriesPage = simpleCrud('Registries', '/api/registries', 'Id', [
  { key: 'Name', label: 'Name', render: (r) => h('strong', {}, r.Name) }, { key: 'URL', label: 'URL', render: (r) => h('code', {}, r.URL) },
  { key: 'Authentication', label: 'Auth', render: (r) => pill(r.Authentication ? `user ${r.Username}` : 'anonymous', r.Authentication ? 'blue' : 'grey'), text: (r) => (r.Authentication ? r.Username : 'anonymous') }],
[{ name: 'Name', label: 'Name', required: true }, { name: 'URL', label: 'URL', required: true, hint: 'e.g. registry.example.com:5000' },
  { name: 'Authentication', label: 'Authentication', type: 'checkbox' }, { name: 'Username', label: 'Username' }, { name: 'Password', label: 'Password', type: 'password' }],
(v) => ({ ...v, Type: 3 }));

function accessPage(el) {
  el.append(h('section', { class: 'widget' }, h('h2', {}, 'Roles'), h('dl', { class: 'kv' },
    h('dt', {}, pill('administrator', 'violet')), h('dd', {}, 'Full access to every environment and the settings.'),
    h('dt', {}, pill('standard user', 'grey')), h('dd', {}, 'Access to the environments and resources granted to the user or their teams.'))));
  el.append(h('p', { class: 'muted' }, 'Team members: open a team. Environment and group access: the Access action on Environments / Groups. Per-resource access: the Access section on a container, volume, network, stack, secret or config page.'));
}

// ---------- Templates ----------
function appTemplates(el) {
  const TT = { 1: 'container', 2: 'swarm stack', 3: 'compose stack' };
  listPage(el, {
    title: 'App templates',
    load: async () => ((await get('/api/templates')).templates || []).map((t, i) => ({ ...t, _k: String(i), _ref: i + 1 })),
    rowId: (r) => r._k,
    columns: [
      { key: 'title', label: 'Title', render: (r) => h('strong', {}, r.title) },
      { key: 'type', label: 'Type', render: (r) => pill(TT[r.type] || r.type, r.type === 1 ? 'blue' : 'green'), text: (r) => TT[r.type] },
      { key: 'categories', label: 'Categories', render: (r) => pills(r.categories || [], 'grey'), text: (r) => (r.categories || []).join(' ') },
      { key: 'description', label: 'Description', render: (r) => h('span', { class: 'clip' }, r.description || '') },
      { key: '_ref', label: 'Ref.', num: true }],
    views: [{ label: 'By Type', group: (r) => TT[r.type] }, { label: 'Alphabetically', sort: (a, b) => a.title.localeCompare(b.title) }],
    actions: [{ label: 'Deploy', icon: 'play', run: ([t]) => {
      if (t.type === 1) go(`#/containers/new?image=${encodeURIComponent(t.image)}&name=${encodeURIComponent(t.name || '')}&ports=${encodeURIComponent((t.ports || []).join('\n'))}`);
      else toast('Stack templates from git repositories: create a stack and paste the compose file.', 'err');
    } }],
    open: (t) => t.type === 1 && go(`#/containers/new?image=${encodeURIComponent(t.image)}`),
  });

}

const customTemplates = (el) => listPage(el, {
  title: 'Custom templates',
  load: () => get('/api/custom_templates'),
  rowId: (r) => String(r.Id),
  columns: [{ key: 'Title', label: 'Title', render: (r) => h('strong', {}, r.Title) }, { key: 'Description', label: 'Description' },
    { key: 'Type', label: 'Type', render: (r) => pill(r.Type === 1 ? 'swarm' : 'compose', 'green'), text: (r) => (r.Type === 1 ? 'swarm' : 'compose') }, { key: 'Id', label: 'Ref.', num: true }],
  create: { onClick: () => formModal('Create custom template', [{ name: 'Title', label: 'Title', required: true }, { name: 'Description', label: 'Description', required: true },
    { name: 'FileContent', label: 'Compose file', type: 'textarea', value: SAMPLE }],
  (v) => post('/api/custom_templates/create/string', { ...v, Note: '', Logo: '', Platform: 1, Type: 2 }).then(() => go(`#/custom-templates?r=${Date.now()}`))) },
  remove: (rows) => Promise.all(rows.map((r) => del(`/api/custom_templates/${r.Id}`))),
  actions: [{ label: 'Deploy', icon: 'play', run: ([r]) => go(`#/stacks/new?template=${r.Id}`) }],
  open: (r) => go(`#/stacks/new?template=${r.Id}`),

});

// ---------- Settings ----------
async function settingsGeneral(el) {
  const s = await get('/api/settings');
  const inputs = {
    SnapshotInterval: h('input', { value: s.SnapshotInterval || '' }),
    UserSessionTimeout: h('input', { value: s.UserSessionTimeout || '' }),
    TemplatesURL: h('input', { type: 'url', value: s.TemplatesURL || '' }),
    LogoURL: h('input', { value: s.LogoURL || '' }),
    EnableTelemetry: h('input', { type: 'checkbox', checked: !!s.EnableTelemetry }),
  };
  el.append(h('h1', {}, 'Settings'), h('form', { class: 'card form-grid', onsubmit: async (e) => {
    e.preventDefault();
    const body = Object.fromEntries(Object.entries(inputs).map(([k, i]) => [k, i.type === 'checkbox' ? i.checked : i.value]));
    try { await put('/api/settings', body); toast('Settings saved'); } catch (err) { toast(err.message, 'err'); }
  } }, field('Snapshot interval', inputs.SnapshotInterval, 'e.g. 5m'), field('Session lifetime', inputs.UserSessionTimeout, 'e.g. 8h'),
  field('App templates URL', inputs.TemplatesURL), field('Logo URL', inputs.LogoURL), h('label', { class: 'chk' }, inputs.EnableTelemetry, 'Allow anonymous statistics'),
  h('div', { class: 'actions' }, h('button', { type: 'submit', class: 'btn btn-primary' }, 'Save settings'))));
}

// Settings model fields: [path inside LDAPSettings / OAuthSettings, label, type, hint].
const LDAP_FIELDS = [
  ['URL', 'Server', 'text', 'host:port, e.g. ldap.example.com:389'], ['AnonymousMode', 'Anonymous mode', 'checkbox'],
  ['ReaderDN', 'Reader DN', 'text', 'Account used to search for users'], ['Password', 'Reader password', 'secret'],
  ['StartTLS', 'Use StartTLS', 'checkbox'], ['TLSConfig.TLS', 'Use TLS (ldaps)', 'checkbox'], ['TLSConfig.TLSSkipVerify', 'Skip TLS certificate verification', 'checkbox'],
  ['SearchSettings.0.BaseDN', 'User search base DN', 'text', 'e.g. dc=example,dc=com'], ['SearchSettings.0.Filter', 'User search filter', 'text', 'e.g. (objectClass=inetOrgPerson)'],
  ['SearchSettings.0.UserNameAttribute', 'Username attribute', 'text', 'e.g. uid'],
  ['GroupSearchSettings.0.GroupBaseDN', 'Group search base DN', 'text'], ['GroupSearchSettings.0.GroupFilter', 'Group filter', 'text'],
  ['GroupSearchSettings.0.GroupAttribute', 'Group membership attribute', 'text', 'e.g. member'], ['AutoCreateUsers', 'Create users on first login', 'checkbox'],
];
const OAUTH_FIELDS = [
  ['ClientID', 'Client ID', 'text'], ['ClientSecret', 'Client secret', 'secret'], ['AuthorizationURI', 'Authorization URL', 'url'],
  ['AccessTokenURI', 'Access token URL', 'url'], ['ResourceURI', 'Resource (user info) URL', 'url'], ['RedirectURI', 'Redirect URL', 'url', 'This rdockr URL, e.g. https://rdockr.example.com/'],
  ['LogoutURI', 'Logout URL', 'url'], ['UserIdentifier', 'User identifier', 'text', 'Claim holding the username, e.g. email or preferred_username'],
  ['Scopes', 'Scopes', 'text', 'Space separated, e.g. openid email'], ['AuthStyle', 'Auth style', [[0, 'Auto detect'], [1, 'In params'], [2, 'In header']]],
  ['SSO', 'Use SSO', 'checkbox'], ['OAuthAutoCreateUsers', 'Create users on first login', 'checkbox'], ['DefaultTeamID', 'Default team', 'team'],
];

const getPath = (o, p) => p.split('.').reduce((a, k) => a?.[k], o);
function setPath(o, p, v) {
  const ks = p.split('.');
  let cur = o;
  ks.slice(0, -1).forEach((k, i) => { cur[k] ??= /^\d+$/.test(ks[i + 1]) ? [] : {}; cur = cur[k]; });
  cur[ks.at(-1)] = v;
}

/** Inputs for a settings object; secrets are write-only (never filled, empty keeps the stored one). */
function settingsFields(src, specs, teams) {
  const inputs = specs.map(([path, label, type, hint]) => {
    const v = getPath(src, path);
    let i;
    if (type === 'checkbox') i = h('input', { type: 'checkbox', checked: !!v });
    else if (type === 'secret') i = h('input', { type: 'password', autocomplete: 'new-password', placeholder: 'unchanged' });
    else if (type === 'team') i = h('select', {}, h('option', { value: 0 }, 'None'), teams.map((t) => h('option', { value: t.Id, selected: t.Id === v }, t.Name)));
    else if (Array.isArray(type)) i = h('select', {}, type.map(([val, l]) => h('option', { value: val, selected: val === v }, l)));
    else i = h('input', { type, value: v ?? '' });
    return { path, type, i, node: type === 'checkbox' ? h('label', { class: 'chk field' }, i, label) : field(label, i, type === 'secret' ? 'Write-only: leave empty to keep the stored value.' : hint) };
  });
  const read = () => {
    const out = structuredClone(src || {});
    for (const { path, type, i } of inputs) setPath(out, path, type === 'checkbox' ? i.checked : type === 'team' || Array.isArray(type) ? Number(i.value) : i.value);
    return out;
  };
  return { nodes: inputs.map((x) => x.node), read };
}

async function settingsAuth(el) {
  const [s, teams] = await Promise.all([get('/api/settings'), get('/api/teams').catch(() => [])]);
  const method = h('select', {}, [[1, 'Internal'], [2, 'LDAP'], [3, 'OAuth']].map(([v, l]) => h('option', { value: v, selected: s.AuthenticationMethod === v }, l)));
  const len = h('input', { type: 'number', min: '1', value: s.InternalAuthSettings?.RequiredPasswordLength || 12 });
  const ldap = settingsFields(s.LDAPSettings, LDAP_FIELDS, teams);
  const oauth = settingsFields(s.OAuthSettings, OAUTH_FIELDS, teams);
  const ldapBox = h('fieldset', { class: 'picker' }, h('legend', {}, 'LDAP'), ldap.nodes,
    h('button', { type: 'button', class: 'btn', onclick: async () => {
      try { await post('/api/ldap/check', { LDAPSettings: ldap.read() }); toast('LDAP connection OK'); } catch (e) { toast(e.message, 'err'); }
    } }, 'Test connectivity'));
  const oauthBox = h('fieldset', { class: 'picker' }, h('legend', {}, 'OAuth'), oauth.nodes);
  const show = () => { ldapBox.hidden = method.value !== '2'; oauthBox.hidden = method.value !== '3'; };
  method.onchange = show;
  show();
  el.append(h('h1', {}, 'Authentication'), h('form', { class: 'card form-grid', onsubmit: async (e) => {
    e.preventDefault();
    const body = { AuthenticationMethod: Number(method.value), InternalAuthSettings: { RequiredPasswordLength: Number(len.value) } };
    if (method.value === '2') body.LDAPSettings = ldap.read();
    if (method.value === '3') body.OAuthSettings = oauth.read();
    try { await put('/api/settings', body); toast('Authentication settings saved'); go(`#/settings/auth?r=${Date.now()}`); } catch (err) { toast(err.message, 'err'); }
  } }, field('Authentication method', method, 'The initial administrator can always log in with the internal password.'), field('Minimum password length', len),
  ldapBox, oauthBox,
  h('div', { class: 'actions' }, h('button', { type: 'submit', class: 'btn btn-primary' }, 'Save settings'))));
}

function settingsBackup(el) {
  el.append(h('h1', {}, 'Backup & restore'), h('section', { class: 'card' },
    h('p', {}, 'Download a tar.gz of the rdockr data directory (database and TLS files).'),
    h('button', { type: 'button', class: 'btn btn-primary', onclick: async () => {
      try {
        const res = await api('POST', '/api/backup', { Password: '' }, { raw: true });
        const a = h('a', { href: URL.createObjectURL(await res.blob()), download: `rdockr-backup-${new Date().toISOString().slice(0, 10)}.tar.gz` });
        a.click(); URL.revokeObjectURL(a.href);
      } catch (e) { toast(e.message, 'err'); }
    } }, icon('pull'), 'Download backup'),
    h('p', { class: 'muted' }, 'Restore is only possible on a fresh instance, before the first administrator exists: POST the archive to /api/restore with the setup token, then restart rdockr.')));
}

export const routes = [
  { path: '/dashboard', title: 'Dashboard', render: dashboard },
  { path: '/environments', title: 'Environments › Environments', render: environments },
  { path: '/groups', title: 'Environments › Groups', render: groupsPage },
  { path: '/tags', title: 'Environments › Tags', render: tagsPage },
  { path: '/containers', title: 'Docker › Containers', render: containers },
  { path: '/containers/new', title: 'Docker › Containers › Create', render: containerNew },
  { path: '/containers/:id', title: 'Docker › Containers › Details', render: containerDetail },
  { path: '/images', title: 'Docker › Images', render: images },
  { path: '/volumes', title: 'Docker › Volumes', render: volumes },
  { path: '/volumes/:id', title: 'Docker › Volumes › Details', render: dockerDetail('volumes') },
  { path: '/networks', title: 'Docker › Networks', render: networks },
  { path: '/networks/:id', title: 'Docker › Networks › Details', render: dockerDetail('networks') },
  { path: '/stacks', title: 'Docker › Stacks', render: stacks },
  { path: '/stacks/new', title: 'Docker › Stacks › Create', render: stackEditor },
  { path: '/stacks/:id', title: 'Docker › Stacks › Editor', render: stackEditor },
  { path: '/events', title: 'Docker › Events', render: events },
  { path: '/services', title: 'Swarm › Services', render: swarmList('services') },
  { path: '/nodes', title: 'Swarm › Nodes', render: swarmList('nodes') },
  { path: '/configs', title: 'Swarm › Configs', render: swarmList('configs') },
  { path: '/configs/:id', title: 'Swarm › Configs › Details', render: dockerDetail('configs') },
  { path: '/secrets', title: 'Swarm › Secrets', render: swarmList('secrets') },
  { path: '/secrets/:id', title: 'Swarm › Secrets › Details', render: dockerDetail('secrets') },
  { path: '/k8s/namespaces', title: 'Kubernetes › Namespaces', render: k8sList('namespaces') },
  { path: '/k8s/applications', title: 'Kubernetes › Applications', render: k8sList('applications') },
  { path: '/k8s/applications/:ns/:name', title: 'Kubernetes › Applications › Details', render: k8sAppDetail },
  { path: '/templates', title: 'Templates › App templates', render: appTemplates },
  { path: '/custom-templates', title: 'Templates › Custom templates', render: customTemplates },
  { path: '/registries', title: 'Registries', render: registriesPage },
  { path: '/users', title: 'Users & Teams › Users', render: usersPage },
  { path: '/teams', title: 'Users & Teams › Teams', render: teamsPage },
  { path: '/teams/:id', title: 'Users & Teams › Teams › Members', render: teamDetail },
  { path: '/access', title: 'Users & Teams › Roles & access', render: accessPage },
  { path: '/settings', title: 'Settings › General', render: settingsGeneral },
  { path: '/settings/auth', title: 'Settings › Authentication', render: settingsAuth },
  { path: '/settings/backup', title: 'Settings › Backup & restore', render: settingsBackup },
  { path: '/log', title: 'Log & Report › Docker events', render: events },
  { path: '/log/activity', title: 'Log & Report › Activity log', render: activity },
];
