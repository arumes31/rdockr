// rdockr web UI: shell (sidebar + top header), hash router, setup/login.
import { h, clear, icon, iconBtn, modal, field, toast } from './dom.js';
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
export const ctx = { me: null, envs: [], env: null, info: null, version: '', notes: [], unread: 0 };

const favs = () => JSON.parse(localStorage.getItem('rdockr.favs') || '[]');
const openGroups = () => JSON.parse(localStorage.getItem('rdockr.open') || '["docker"]');

// Every toast is also kept as a notification for the bell.
export const notify = toast;
window.addEventListener('rdockr-note', (e) => { ctx.notes.unshift({ ...e.detail, at: new Date() }); ctx.notes.length = Math.min(ctx.notes.length, 50); ctx.unread++; renderBell(); });

function nav() {
  const kind = ctx.env ? envKind(ctx.env.Type) : '';
  const swarm = ctx.info?.Swarm?.LocalNodeState === 'active';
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
    { id: 'settings', label: 'Settings', icon: 'settings', items: [{ path: '/settings', label: 'General' }, { path: '/settings/auth', label: 'Authentication' }, { path: '/settings/backup', label: 'Backup & restore', sep: true }] },
    { id: 'log', label: 'Log & Report', icon: 'log', items: [{ path: '/log', label: 'Docker events' }, { path: '/log/activity', label: 'Activity log' }] },
  ].filter(Boolean);
}

let bellBtn;
function renderBell() {
  if (!bellBtn) return;
  bellBtn.querySelector('.badge')?.remove();
  if (ctx.unread) bellBtn.append(h('span', { class: 'badge' }, String(Math.min(ctx.unread, 99))));
}

function dropdown(btn, items) {
  const menu = h('div', { class: 'menu right', role: 'menu', hidden: true }, items);
  btn.setAttribute('aria-haspopup', 'menu');
  btn.setAttribute('aria-expanded', 'false');
  btn.addEventListener('click', (e) => { e.stopPropagation(); closeMenus(menu); menu.hidden = !menu.hidden; btn.setAttribute('aria-expanded', String(!menu.hidden)); });
  return h('div', { class: 'dropdown' }, btn, menu);
}
function closeMenus(except) {
  document.querySelectorAll('.menu').forEach((m) => { if (m !== except) { m.hidden = true; m.previousElementSibling?.setAttribute('aria-expanded', 'false'); } });
}
document.addEventListener('click', (e) => { if (!e.target.closest('.dropdown')) closeMenus(); });
document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeMenus(); });

const ENV_TYPES = { 1: 'Docker', 2: 'Docker agent', 3: 'Azure', 4: 'Docker Edge', 5: 'Kubernetes', 6: 'Kubernetes agent', 7: 'Kubernetes Edge' };

function envPicker(up) {
  const cur = ctx.env;
  const btn = h('button', { type: 'button', class: 'envpill', 'aria-label': 'Switch environment' },
    h('span', { class: `dot ${up ? 'st-up' : 'st-down'}`, 'aria-hidden': 'true' }),
    h('span', { class: 'env-name' }, cur ? cur.Name : 'No environment'),
    ctx.info ? h('span', { class: 'muted' }, `docker ${ctx.info.ServerVersion}`) : null,
    icon('down', 'sm'));
  const items = ctx.envs.map((e) => h('button', { type: 'button', role: 'menuitemradio', 'aria-checked': String(!!cur && e.Id === cur.Id), class: 'env-item',
    onclick: () => { localStorage.setItem('rdockr.env', e.Id); boot(); } },
    h('span', { class: `dot ${e.Status === 1 ? 'st-up' : 'st-down'}`, 'aria-hidden': 'true' }),
    h('span', { class: 'env-text' }, h('strong', {}, e.Name), h('span', { class: 'muted' }, [ENV_TYPES[e.Type] || 'Environment', e.URL].filter(Boolean).join(' · '))),
    cur && e.Id === cur.Id ? icon('check', 'sm') : h('span', { class: 'env-check' })));
  const dd = dropdown(btn, [h('div', { class: 'menu-info' }, h('strong', {}, 'Environments'), h('span', {}, `${ctx.envs.length} available`)), ...items,
    h('button', { type: 'button', role: 'menuitem', onclick: () => { location.hash = '#/environments'; } }, icon('settings'), 'Manage environments')]);
  dd.querySelector('.menu').classList.remove('right');
  dd.querySelector('.menu').classList.add('env-menu');
  return dd;
}

function topbar() {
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
      iconBtn('full', 'Toggle fullscreen', () => (document.fullscreenElement ? document.exitFullscreen() : document.documentElement.requestFullscreen())),
      bellBtn,
      iconBtn('help', 'Help', help),
      dropdown(h('button', { type: 'button', class: 'tbtn user' }, icon('user'), user, icon('down', 'sm')), [
        h('div', { class: 'menu-info' }, h('strong', {}, 'rdockr'), h('span', {}, `API ${ctx.version}`),
          ctx.info ? h('span', {}, `Docker ${ctx.info.ServerVersion} · ${ctx.info.OperatingSystem}`) : null),
        h('button', { type: 'button', role: 'menuitem', onclick: changePassword }, icon('key'), 'Change password'),
        h('button', { type: 'button', role: 'menuitem', onclick: logout }, icon('x'), 'Logout')])));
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
  if (!ctx.env) return;
  try {
    const list = (await get(docker(ctx.env.Id, '/containers/json'))).map((c) => [c.Id, c.Names[0].slice(1)]);
    const sel = h('select', {}, list.map(([id, n]) => h('option', { value: id }, n)));
    const m = modal('Open console', list.length ? field('Running container', sel) : h('p', {}, 'No running containers.'), list.length ? [
      h('button', { type: 'button', class: 'btn btn-primary', onclick: () => { m.close(); location.hash = `#/containers/${sel.value}?tab=console`; } }, 'Connect')] : []);
  } catch (e) { notify(e.message, 'err'); }
}

function changePassword() {
  const cur = h('input', { type: 'password', autocomplete: 'current-password', required: true });
  const nw = h('input', { type: 'password', autocomplete: 'new-password', required: true, minlength: '12' });
  const m = modal('Change password', h('form', { id: 'pwf', onsubmit: async (e) => {
    e.preventDefault();
    try { await put(`/api/users/${ctx.me.Id}/passwd`, { Password: cur.value, NewPassword: nw.value }); m.close(); notify('Password changed'); } catch (err) { notify(err.message, 'err'); }
  } }, field('Current password', cur), field('New password', nw, 'At least 12 characters.')),
  [h('button', { type: 'submit', class: 'btn btn-primary', form: 'pwf' }, 'Save')]);
}

async function logout() {
  try { await post('/api/auth/logout'); } catch { /* cookie may already be gone */ }
  ctx.me = null;
  location.hash = '#/login';
}

function sidebar(path) {
  const open = new Set(openGroups());
  const fav = favs();
  const groups = nav();
  const all = groups.flatMap((g) => g.items);
  const item = (it) => {
    const active = path === it.path || (path.startsWith(it.path + '/') && !all.some((o) => o.path !== it.path && path.startsWith(o.path) && o.path.length > it.path.length));
    const starred = fav.includes(it.path);
    return h('li', { class: `${active ? 'active' : ''}${it.sep ? ' sep' : ''}` },
      h('a', { href: `#${it.path}`, 'aria-current': active ? 'page' : null }, it.label),
      active || starred ? h('button', { type: 'button', class: `star${starred ? ' on' : ''}`, title: starred ? 'Remove from favorites' : 'Add to favorites',
        'aria-label': starred ? 'Remove from favorites' : 'Add to favorites', 'aria-pressed': String(starred), onclick: () => {
          const f = favs();
          localStorage.setItem('rdockr.favs', JSON.stringify(starred ? f.filter((p) => p !== it.path) : [...f, it.path]));
          route();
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
        route();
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
    h('a', { class: 'brand', href: '#/dashboard' }, h('span', { class: 'mark', 'aria-hidden': 'true' }, 'r'), h('span', {}, 'rdockr')),
    h('ul', { class: 'groups' },
      favItems.length ? group({ id: 'favs', label: 'Favorites', icon: 'star', items: favItems }) : null,
      sectioned));
}

const main = h('main', { class: 'content', id: 'content', tabindex: '-1' });
let shellBuilt = false;
let loadedEnv = null;

async function loadEnv() {
  ctx.envs = await get('/api/endpoints').catch(() => []);
  const want = Number(localStorage.getItem('rdockr.env'));
  ctx.env = ctx.envs.find((e) => e.Id === want) || ctx.envs[0] || null;
  ctx.info = null;
  if (ctx.env && envKind(ctx.env.Type) === 'docker') ctx.info = await get(docker(ctx.env.Id, '/info')).catch(() => null);
  loadedEnv = ctx.env?.Id;
}

async function boot() {
  shellBuilt = false;
  await loadEnv();
  route();
}

export async function route() {
  const { path, query } = parseHash(location.hash);
  if (path === '/login' || path === '/setup') return authPage(path);
  if (!ctx.me) {
    try { ctx.me = await get('/api/users/me'); } catch { return authGate(); }
    const st = await get('/api/status').catch(() => ({}));
    ctx.version = st.Version || '';
    await loadEnv();
  }
  if (path === '/') { location.hash = '#/dashboard'; return; }
  if (!shellBuilt) { shellBuilt = true; }
  clear(app, sidebar(path), h('div', { class: 'body' }, topbar(), main));
  for (const r of routes) {
    const params = matchRoute(r.path, path);
    if (!params) continue;
    const page = h('div', { class: 'page' });
    clear(main, page);
    try { await r.render(page, { ...params, query, ctx }); } catch (e) { notify(e.message, 'err'); page.append(h('p', { class: 'error' }, e.message)); }
    if (!page.querySelector('h1')) page.prepend(h('h1', {}, r.title || ''));
    const trail = (r.title || '').split(' › ').slice(0, -1);
    if (ctx.env && !['/environments', '/groups', '/tags', '/registries'].includes(r.path) && !/^\/(users|teams|access|settings|log)/.test(r.path)) trail.unshift(ctx.env.Name);
    if (trail.length) page.prepend(h('nav', { class: 'crumbs', 'aria-label': 'Breadcrumb' }, trail.map((t) => h('span', {}, t))));
    return;
  }
  clear(main, h('div', { class: 'page' }, h('h1', {}, 'Not found'), h('p', {}, path)));
}

async function authGate() {
  const r = await fetch('/api/users/admin/check');
  location.hash = r.status === 404 ? '#/setup' : '#/login';
}

function authPage(path) {
  const setup = path === '/setup';
  const user = h('input', { autocomplete: 'username', required: true, value: setup ? 'admin' : '' });
  const pass = h('input', { type: 'password', autocomplete: setup ? 'new-password' : 'current-password', required: true, minlength: setup ? '12' : null });
  const pass2 = h('input', { type: 'password', autocomplete: 'new-password', required: true });
  const token = h('input', { autocomplete: 'off', placeholder: 'from the server log: setup_token=…' });
  const err = h('p', { class: 'error', role: 'alert' });
  const form = h('form', { class: 'auth-card', onsubmit: async (e) => {
    e.preventDefault();
    err.textContent = '';
    try {
      if (setup) {
        if (pass.value !== pass2.value) throw new Error('Passwords do not match');
        await post('/api/users/admin/init', { Username: user.value, Password: pass.value }, token.value ? { headers: { 'X-Setup-Token': token.value.trim() } } : {});
      }
      await post('/api/auth', { Username: user.value, Password: pass.value });
      ctx.me = null;
      location.hash = '#/dashboard';
    } catch (ex) { err.textContent = ex.message; }
  } },
  h('div', { class: 'auth-head' }, h('span', { class: 'logo', 'aria-hidden': 'true' }, 'rd'), h('h1', {}, 'rdockr')),
  h('p', { class: 'muted' }, setup ? 'Create the first administrator.' : 'Sign in to continue.'),
  field('Username', user), field('Password', pass, setup ? 'At least 12 characters.' : null),
  setup ? field('Confirm password', pass2) : null,
  setup ? field('Setup token', token, 'Printed in the rdockr container log on first start.') : null,
  err, h('button', { type: 'submit', class: 'btn btn-primary wide' }, setup ? 'Create administrator' : 'Login'));
  clear(app, h('div', { class: 'auth' }, h('div', { class: 'auth-band' }), form));
  user.focus();
  if (!setup) {
    get('/api/settings/public').then((s) => {
      if (s.OAuthLoginURI) form.append(h('a', { class: 'btn wide', href: s.OAuthLoginURI }, 'Login with OAuth'));
    }).catch(() => {});
  }
}

// The OAuth provider redirects back to /?code=…&state=…: trade the code for a session.
async function oauthReturn() {
  const q = new URLSearchParams(location.search);
  if (!q.get('code')) return;
  history.replaceState(null, '', location.pathname + '#/dashboard');
  try {
    await post('/api/auth/oauth/validate', { code: q.get('code'), state: q.get('state') || '' });
  } catch (e) { location.hash = '#/login'; notify(e.message, 'err'); }
}

setUnauthorizedHandler(() => { ctx.me = null; if (!location.hash.startsWith('#/login')) location.hash = '#/login'; });
window.addEventListener('hashchange', () => { if (ctx.env && loadedEnv !== ctx.env.Id) boot(); else route(); });
export const refreshEnv = boot;
oauthReturn().then(route);
