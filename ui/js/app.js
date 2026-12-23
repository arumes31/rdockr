// rdockr web UI: shell (sidebar + top header), hash router, setup/login.
import { h, clear, icon, iconBtn, modal, field, toast, dropdown } from './dom.js';
import { get, post, put, docker, setUnauthorizedHandler } from './api.js';
import { parseHash, matchRoute, envKind } from './lib.js';
import { routes } from './pages.js';

const app = document.getElementById('app');

// theme.css declares --theme-<name> keywords; mirror them as data-<name> on <html> for app.css selectors.
const themeCss = getComputedStyle(document.documentElement);
for (const k of ['surface', 'sidebar', 'bar', 'density', 'table', 'login-layout', 'field', 'bg', 'button']) {
  const v = themeCss.getPropertyValue(`--theme-${k}`).trim();
  if (v) document.documentElement.setAttribute(`data-${k}`, v);
}

const safeJson = (key, fallback) => {
  try {
    const raw = localStorage.getItem(key);
    return raw ? JSON.parse(raw) : fallback;
  } catch { return fallback; }
};

export const ctx = { me: null, envs: [], env: null, info: null, version: '', passwordLen: 12, notes: [], unread: 0 };

const favs = () => { const v = safeJson('rdockr.favs', []); return Array.isArray(v) ? v : []; };
const openGroups = () => { const v = safeJson('rdockr.open', ['docker']); return Array.isArray(v) ? v : ['docker']; };

const cleanups = new Set();
/** Registers a teardown callback run on route change or environment switch. */
export function onCleanup(fn) {
  cleanups.add(fn);
  return () => cleanups.delete(fn);
}
function runCleanup() {
  for (const fn of [...cleanups]) {
    cleanups.delete(fn);
    try { fn(); } catch { /* ignore teardown error */ }
  }
}

// Every toast is also kept as a notification for the bell.
window.addEventListener('rdockr-note', (e) => { ctx.notes.unshift({ ...e.detail, at: new Date() }); ctx.notes.length = Math.min(ctx.notes.length, 50); ctx.unread++; renderBell(); });

function nav() {
  const kind = ctx.env ? envKind(ctx.env.Type) : '';
  const swarm = ctx.info?.Swarm?.LocalNodeState === 'active';
  const admin = ctx.me?.Role === 1;
  return [
    { id: 'dashboard', label: 'Dashboard', icon: 'dashboard', items: [{ path: '/dashboard', label: 'Overview' }] },
    { id: 'env', label: 'Environments', icon: 'server', items: [
      { path: '/environments', label: 'Environments' }, { path: '/groups', label: 'Groups', sep: true }, { path: '/tags', label: 'Tags' }] },
    kind === 'docker' && { id: 'docker', label: 'Docker', icon: 'box', items: [
      { path: '/containers', label: 'Containers' }, { path: '/images', label: 'Images' }, { path: '/volumes', label: 'Volumes' },
      { path: '/networks', label: 'Networks' }, { path: '/stacks', label: 'Stacks', sep: true }, { path: '/events', label: 'Events' }] },
    kind === 'docker' && swarm && { id: 'swarm', label: 'Swarm', icon: 'swarm', items: [
      { path: '/services', label: 'Services' }, { path: '/nodes', label: 'Nodes' }, { path: '/configs', label: 'Configs', sep: true }, { path: '/secrets', label: 'Secrets' }] },
    kind === 'kubernetes' && { id: 'k8s', label: 'Kubernetes', icon: 'k8s', items: [
      { path: '/k8s/namespaces', label: 'Namespaces' }, { path: '/k8s/applications', label: 'Applications' }] },
    { id: 'templates', label: 'Templates', icon: 'template', items: [{ path: '/templates', label: 'App templates' }, { path: '/custom-templates', label: 'Custom templates' }] },
    { id: 'registries', label: 'Registries', icon: 'registry', items: [{ path: '/registries', label: 'Registries' }] },
    { id: 'users', label: 'Users & Teams', icon: 'users', items: [{ path: '/users', label: 'Users' }, { path: '/teams', label: 'Teams' }, { path: '/access', label: 'Roles & access', sep: true }] },
    admin && { id: 'settings', label: 'Settings', icon: 'settings', items: [{ path: '/settings', label: 'General' }, { path: '/settings/auth', label: 'Authentication' }, { path: '/settings/backup', label: 'Backup & restore', sep: true }] },
    { id: 'log', label: 'Log & Report', icon: 'log', items: [{ path: '/log', label: 'Docker events' }, ...(admin ? [{ path: '/log/activity', label: 'Activity log' }] : [])] },
  ].filter(Boolean);
}

let bellBtn;
function renderBell() {
  if (!bellBtn) return;
  bellBtn.querySelector('.badge')?.remove();
  if (ctx.unread) bellBtn.append(h('span', { class: 'badge' }, String(Math.min(ctx.unread, 99))));
}

const ENV_TYPES = { 1: 'Docker', 2: 'Docker agent', 3: 'Azure', 4: 'Docker Edge', 5: 'Kubernetes', 6: 'Kubernetes agent', 7: 'Kubernetes Edge' };

function envPicker(up) {
  const cur = ctx.env;
  const btn = h('button', { type: 'button', class: 'envpill', 'aria-label': `Environment: ${cur ? cur.Name : 'none'}` },
    h('span', { class: `dot ${up ? 'st-up' : 'st-down'}`, 'aria-hidden': 'true' }),
    h('span', { class: 'env-name' }, cur ? cur.Name : 'No environment'),
    ctx.info ? h('span', { class: 'muted' }, `docker ${ctx.info.ServerVersion}`) : null,
    icon('down', 'sm'));
  const items = ctx.envs.map((e) => h('button', { type: 'button', role: 'menuitemradio', 'aria-checked': String(!!cur && e.Id === cur.Id), class: 'env-item',
    onclick: () => switchEnv(e.Id) },
    h('span', { class: `dot ${e.Status === 1 ? 'st-up' : 'st-down'}`, 'aria-hidden': 'true' }),
    h('span', { class: 'env-text' }, h('strong', {}, e.Name), h('span', { class: 'muted' }, [ENV_TYPES[e.Type] || 'Environment', e.URL].filter(Boolean).join(' · '))),
    cur && e.Id === cur.Id ? icon('check', 'sm') : h('span', { class: 'env-check' })));
  return dropdown(btn, [h('div', { class: 'menu-info' }, h('strong', {}, 'Environments'), h('span', {}, `${ctx.envs.length} available`)), ...items,
    h('button', { type: 'button', role: 'menuitem', onclick: () => { location.hash = '#/environments'; } }, icon('settings'), 'Manage environments')], { cls: 'env-menu' });
}

function buildTopbar() {
  bellBtn = iconBtn('bell', 'Notifications', () => {
    ctx.unread = 0; renderBell();
    modal('Notifications', ctx.notes.length
      ? h('ul', { class: 'notes' }, ctx.notes.map((n) => h('li', { class: `note-${n.kind}` }, h('time', {}, n.at.toLocaleTimeString()), n.msg)))
      : h('p', { class: 'muted' }, 'No notifications.'));
  });
  renderBell();
  const user = ctx.me?.Username || '';
  const up = ctx.env?.Status === 1;
  return h('header', { class: 'topbar' },
    envPicker(up),
    h('label', { class: 'search' }, icon('filter', 'sm'), h('input', { type: 'search', 'aria-label': 'Search', placeholder: 'Search this list',
      oninput: (e) => window.dispatchEvent(new CustomEvent('rdockr-search', { detail: e.target.value })) })),
    h('span', { class: 'grow' }),
    h('div', { class: 'tb-actions' },
      iconBtn('term', 'Container console', quickConsole),
      iconBtn('full', 'Toggle fullscreen', () => (document.fullscreenElement ? document.exitFullscreen() : document.documentElement.requestFullscreen()).catch(() => {})),
      bellBtn,
      iconBtn('help', 'Help', help),
      dropdown(h('button', { type: 'button', class: 'tbtn user' }, icon('user'), user, icon('down', 'sm')), [
        h('div', { class: 'menu-info' }, h('strong', {}, 'rdockr'), h('span', {}, `API ${ctx.version}`),
          ctx.info ? h('span', {}, `Docker ${ctx.info.ServerVersion} · ${ctx.info.OperatingSystem}`) : null),
        h('button', { type: 'button', role: 'menuitem', onclick: changePassword }, icon('key'), 'Change password'),
        h('button', { type: 'button', role: 'menuitem', onclick: logout }, icon('x'), 'Logout')], { right: true })));
}

function help() {
  modal('Help', h('div', {},
    h('p', {}, 'rdockr manages Docker, Swarm and Kubernetes environments through its own API.'),
    h('ul', {}, h('li', {}, 'Click a row to select it, Ctrl+click or Space to add to the selection, Enter or double-click to open.'),
      h('li', {}, 'Funnel icons in column headers filter that column; Esc closes the filter.'),
      h('li', {}, 'The search field in the header filters the current list. Status dots: green running, grey stopped, red failed or unhealthy.'),
      h('li', {}, 'The star next to the current page pins it to Favorites.'))));
}

async function quickConsole() {
  if (!ctx.env || envKind(ctx.env.Type) !== 'docker') { toast('Select a Docker environment first.', 'err'); return; }
  try {
    const list = (await get(docker(ctx.env.Id, '/containers/json'))).map((c) => [c.Id, ((c.Names && c.Names[0]) || c.Id || '').replace(/^\//, '')]);
    const sel = h('select', {}, list.map(([id, n]) => h('option', { value: id }, n)));
    const m = modal('Open console', list.length ? field('Running container', sel) : h('p', {}, 'No running containers.'), list.length ? [
      h('button', { type: 'button', class: 'btn btn-primary', onclick: () => { m.close(); location.hash = `#/containers/${sel.value}?tab=console`; } }, 'Connect')] : []);
  } catch (e) { toast(e.message, 'err'); }
}

function changePassword() {
  const min = ctx.passwordLen || 12;
  const cur = h('input', { type: 'password', autocomplete: 'current-password', required: true });
  const nw = h('input', { type: 'password', autocomplete: 'new-password', required: true, minlength: String(min), maxlength: '72' });
  const btn = h('button', { type: 'submit', class: 'btn btn-primary', form: 'pwf' }, 'Save');
  const m = modal('Change password', h('form', { id: 'pwf', onsubmit: async (e) => {
    e.preventDefault();
    btn.disabled = true;
    try {
      await put(`/api/users/${ctx.me.Id}/passwd`, { Password: cur.value, NewPassword: nw.value });
      m.close();
      ctx.me = null;
      shellEl = null;
      location.hash = '#/login';
      toast('Password changed — sign in again');
    } catch (err) { toast(err.message, 'err'); btn.disabled = false; }
  } }, field('Current password', cur), field('New password', nw, `At least ${min} characters.`)), [btn]);
}

async function logout() {
  try { await post('/api/auth/logout'); } catch { /* cookie may already be gone */ }
  ctx.me = null;
  shellEl = null;
  runCleanup();
  location.hash = '#/login';
}

function renderSidebar(path) {
  const open = new Set(openGroups());
  const fav = favs();
  const groups = nav();
  const all = groups.flatMap((g) => g.items);
  const redraw = () => {
    if (!sidebarEl) return;
    const next = renderSidebar(parseHash(location.hash).path);
    sidebarEl.replaceWith(next);
    sidebarEl = next;
  };
  const item = (it) => {
    const active = path === it.path || (path.startsWith(it.path + '/') && !all.some((o) => o.path !== it.path && path.startsWith(o.path) && o.path.length > it.path.length));
    const starred = fav.includes(it.path);
    return h('li', { class: `${active ? 'active' : ''}${it.sep ? ' sep' : ''}` },
      h('a', { href: `#${it.path}`, 'aria-current': active ? 'page' : null }, it.label),
      active || starred ? h('button', { type: 'button', class: `star${starred ? ' on' : ''}`, title: starred ? 'Remove from favorites' : 'Add to favorites',
        'aria-label': starred ? 'Remove from favorites' : 'Add to favorites', 'aria-pressed': String(starred), onclick: () => {
          const f = favs();
          localStorage.setItem('rdockr.favs', JSON.stringify(starred ? f.filter((p) => p !== it.path) : [...f, it.path]));
          redraw();
        } }, icon('star')) : null);
  };
  const favItems = all.filter((it) => fav.includes(it.path));
  const group = (g) => {
    if (g.items.length === 1 && g.id !== 'favs') {
      const it = g.items[0];
      const active = path === it.path || path.startsWith(it.path + '/');
      return h('li', { class: `grp solo${active ? ' active' : ''}` },
        h('a', { class: 'grp-btn', href: `#${it.path}`, 'aria-current': active ? 'page' : null }, icon(g.icon), h('span', {}, g.label)));
    }
    const isOpen = open.has(g.id) || g.items.some((it) => path === it.path || path.startsWith(it.path + '/'));
    const id = `nav-${g.id}`;
    return h('li', { class: `grp${isOpen ? ' open' : ''}` },
      h('button', { type: 'button', class: 'grp-btn', 'aria-expanded': String(isOpen), 'aria-controls': id, onclick: () => {
        const o = new Set(openGroups());
        if (o.has(g.id) || isOpen) o.delete(g.id); else o.add(g.id);
        localStorage.setItem('rdockr.open', JSON.stringify([...o]));
        redraw();
      } }, icon(g.icon), h('span', {}, g.label), icon('chevron', 'chev')),
      h('ul', { id, hidden: !isOpen }, g.items.map(item)));
  };
  // Section headings: the current environment's pages first, then shared and admin pages.
  const SECTION = { env: 'Environments', registries: 'Environments', users: 'Administration', settings: 'Administration', log: 'Administration' };
  let last = null;
  const RANK = { Environments: 1, Administration: 2 };
  const secOf = (g) => SECTION[g.id] || ctx.env?.Name || 'Environment';
  const sectioned = [...groups].sort((x, y) => (RANK[SECTION[x.id]] || 0) - (RANK[SECTION[y.id]] || 0)).flatMap((g) => {
    const sec = secOf(g);
    const out = sec === last ? [] : [h('li', { class: 'sec', role: 'presentation' }, sec)];
    last = sec;
    return [...out, group(g)];
  });
  return h('nav', { class: 'sidebar', 'aria-label': 'Main' },
    h('a', { class: 'brand', href: '#/dashboard' }, h('img', { class: 'mark', src: 'favicon.svg', alt: '' }), h('span', {}, 'rdockr')),
    h('ul', { class: 'groups' },
      favItems.length ? group({ id: 'favs', label: 'Favorites', icon: 'star', items: favItems }) : null,
      sectioned));
}

const main = h('main', { class: 'content', id: 'content', tabindex: '-1' });
let shellEl = null;
let sidebarEl = null;
let topbarEl = null;
let navSeq = 0;

function ensureShell(path) {
  if (!shellEl) {
    sidebarEl = renderSidebar(path);
    topbarEl = buildTopbar();
    shellEl = h('div', { class: 'body' }, topbarEl, main);
    clear(app, sidebarEl, shellEl);
  } else {
    const next = renderSidebar(path);
    sidebarEl.replaceWith(next);
    sidebarEl = next;
  }
}

function updateTopbar() {
  if (!topbarEl) return;
  const prevSearch = topbarEl.querySelector('.search input')?.value || '';
  const next = buildTopbar();
  if (prevSearch) {
    const inp = next.querySelector('.search input');
    if (inp) inp.value = prevSearch;
  }
  topbarEl.replaceWith(next);
  topbarEl = next;
}

async function loadPublicSettings() {
  const pub = await get('/api/settings/public').catch(() => ({}));
  const n = Number(pub.RequiredPasswordLength);
  ctx.passwordLen = n >= 1 && n <= 72 ? n : 12;
  return pub;
}

async function loadEnv() {
  ctx.envs = await get('/api/endpoints').catch(() => []);
  const want = Number(localStorage.getItem('rdockr.env'));
  ctx.env = ctx.envs.find((e) => e.Id === want) || ctx.envs[0] || null;
  ctx.info = null;
  if (ctx.env && envKind(ctx.env.Type) === 'docker') ctx.info = await get(docker(ctx.env.Id, '/info')).catch(() => null);
}

/** Refreshes environment list/info and updates shell chrome without tearing down main. */
export async function refreshEnv() {
  await loadEnv();
  if (shellEl) {
    updateTopbar();
    const next = renderSidebar(parseHash(location.hash).path);
    sidebarEl.replaceWith(next);
    sidebarEl = next;
  }
}

/** Switches active environment, tears down the current page, reloads env info, and opens Dashboard. */
export async function switchEnv(id) {
  localStorage.setItem('rdockr.env', String(id));
  runCleanup();
  await loadEnv();
  if (shellEl) {
    updateTopbar();
    const next = renderSidebar('/dashboard');
    sidebarEl.replaceWith(next);
    sidebarEl = next;
  }
  if (parseHash(location.hash).path === '/dashboard') route();
  else location.hash = '#/dashboard';
}

const authLogo = () => h('h1', { class: 'auth-head' }, h('img', { class: 'logo', src: 'logo.svg', alt: 'rdockr' }));

function renderRetry(errMsg) {
  clear(app, h('div', { class: 'auth' }, h('div', { class: 'auth-band' }),
    h('div', { class: 'auth-card' },
      authLogo(),
      h('p', { class: 'error', role: 'alert' }, errMsg || 'Failed to load.'),
      h('button', { type: 'button', class: 'btn btn-primary wide', onclick: () => route() }, 'Retry'))));
}

async function route() {
  const seq = ++navSeq;
  const { path, query } = parseHash(location.hash);
  if (path === '/login' || path === '/setup') { runCleanup(); shellEl = null; return authPage(path); }
  if (!ctx.me) {
    try {
      ctx.me = await get('/api/users/me');
    } catch (e) {
      if (seq !== navSeq) return;
      if (e.status === 401) return authGate();
      return renderRetry(e.message);
    }
    if (seq !== navSeq) return;
    const [st] = await Promise.all([get('/api/status').catch(() => ({})), loadPublicSettings(), loadEnv()]);
    if (seq !== navSeq) return;
    ctx.version = st.Version || '';
  }
  if (path === '/') { location.hash = '#/dashboard'; return; }
  runCleanup();
  ensureShell(path);
  for (const r of routes) {
    const params = matchRoute(r.path, path);
    if (!params) continue;
    const page = h('div', { class: 'page' });
    clear(main, page);
    try {
      await r.render(page, { ...params, query, ctx });
    } catch (e) {
      if (seq !== navSeq) return;
      toast(e.message, 'err');
      page.append(h('p', { class: 'error' }, e.message));
    }
    if (seq !== navSeq) return;
    if (!page.querySelector('h1')) page.prepend(h('h1', {}, r.title || ''));
    const trail = (r.title || '').split(' › ').slice(0, -1);
    if (ctx.env && !['/environments', '/groups', '/tags', '/registries'].includes(r.path) && !/^\/(users|teams|access|settings|log)/.test(r.path)) trail.unshift(ctx.env.Name);
    if (trail.length) page.prepend(h('nav', { class: 'crumbs', 'aria-label': 'Breadcrumb' }, trail.map((t) => h('span', {}, t))));
    return;
  }
  clear(main, h('div', { class: 'page' }, h('h1', {}, 'Not found'), h('p', {}, path)));
}

async function authGate() {
  try {
    const r = await fetch('/api/users/admin/check');
    location.hash = r.status === 404 ? '#/setup' : '#/login';
  } catch (e) {
    renderRetry(e.message);
  }
}

async function authPage(path) {
  const setup = path === '/setup';
  const pub = await loadPublicSettings();
  const min = ctx.passwordLen || 12;
  const user = h('input', { autocomplete: 'username', required: true, value: setup ? 'admin' : '' });
  const pass = h('input', { type: 'password', autocomplete: setup ? 'new-password' : 'current-password', required: true, minlength: setup ? String(min) : null, maxlength: setup ? '72' : null });
  const pass2 = h('input', { type: 'password', autocomplete: 'new-password', required: true });
  const token = h('input', { autocomplete: 'off', placeholder: 'from the server log: setup_token=…' });
  const err = h('p', { class: 'error', role: 'alert' });
  const submit = h('button', { type: 'submit', class: 'btn btn-primary wide' }, setup ? 'Create administrator' : 'Login');
  const form = h('form', { class: 'auth-card', onsubmit: async (e) => {
    e.preventDefault();
    err.textContent = '';
    submit.disabled = true;
    try {
      if (setup) {
        if (pass.value !== pass2.value) throw new Error('Passwords do not match');
        await post('/api/users/admin/init', { Username: user.value, Password: pass.value }, token.value ? { headers: { 'X-Setup-Token': token.value.trim() } } : {});
      }
      await post('/api/auth', { Username: user.value, Password: pass.value });
      ctx.me = null;
      location.hash = '#/dashboard';
    } catch (ex) { err.textContent = ex.message; submit.disabled = false; }
  } },
  authLogo(),
  h('p', { class: 'muted' }, setup ? 'Create the first administrator.' : 'Sign in to continue.'),
  field('Username', user), field('Password', pass, setup ? `At least ${min} characters.` : null),
  setup ? field('Confirm password', pass2) : null,
  setup ? field('Setup token', token, 'Printed in the rdockr container log on first start.') : null,
  err, submit);
  clear(app, h('div', { class: 'auth' }, h('div', { class: 'auth-band' }), form));
  user.focus();
  if (!setup && pub.OAuthLoginURI) form.append(h('a', { class: 'btn wide', href: pub.OAuthLoginURI }, 'Login with OAuth'));
}

// The OAuth provider redirects back to /?code=…&state=…: trade the code for a session.
async function oauthReturn() {
  const q = new URLSearchParams(location.search);
  if (!q.get('code')) return false;
  history.replaceState(null, '', location.pathname + '#/dashboard');
  try {
    await post('/api/auth/oauth/validate', { code: q.get('code'), state: q.get('state') || '' });
    return false;
  } catch (e) {
    toast(e.message, 'err');
    location.hash = '#/login';
    return true;
  }
}

setUnauthorizedHandler(() => {
  ctx.me = null;
  shellEl = null;
  runCleanup();
  if (!location.hash.startsWith('#/login') && !location.hash.startsWith('#/setup')) location.hash = '#/login';
});
window.addEventListener('hashchange', () => route());
oauthReturn().then((redirected) => { if (!redirected) route(); });
