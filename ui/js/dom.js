// Tiny DOM builder and inline SVG icons (drawn for rdockr, 24x24 stroke icons).
// API data only ever reaches the page through text nodes / attributes, never innerHTML.

export function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k.startsWith('on')) el.addEventListener(k.slice(2).toLowerCase(), v);
    else if (k === 'class') el.className = v;
    else if (k === 'style' && typeof v === 'object') Object.assign(el.style, v);
    else if (k === 'value') el.value = v;
    else if (k === 'checked' || k === 'disabled' || k === 'selected') el[k] = !!v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  append(el, children);
  return el;
}

function append(el, children) {
  for (const c of children.flat(Infinity)) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
}

export function clear(el, ...children) { el.replaceChildren(); append(el, children); return el; }

const P = {
  dashboard: 'M3 3h7v9H3zM14 3h7v5h-7zM14 12h7v9h-7zM3 16h7v5H3z',
  server: 'M3 4h18v6H3zM3 14h18v6H3zM7 7h.01M7 17h.01',
  box: 'M21 8l-9-5-9 5v8l9 5 9-5zM3 8l9 5 9-5M12 13v8',
  swarm: 'M12 2l9 5-9 5-9-5zM3 12l9 5 9-5M3 17l9 5 9-5',
  k8s: 'M12 2l8.5 4.5 2 9.5-6 7h-9l-6-7 2-9.5zM12 8v8M8 12h8',
  template: 'M6 2h9l5 5v15H6zM14 2v6h6M9 13h8M9 17h6',
  registry: 'M4 6c0-2 16-2 16 0v12c0 2-16 2-16 0zM4 6c0 2 16 2 16 0M4 12c0 2 16 2 16 0',
  users: 'M9 11a4 4 0 100-8 4 4 0 000 8zM1 21c0-4 4-6 8-6s8 2 8 6M17 3a4 4 0 010 8M19 15c2 1 4 3 4 6',
  settings: 'M12 15a3 3 0 100-6 3 3 0 000 6zM19.4 15a1.6 1.6 0 00.3 1.8l.1.1-2.8 2.8-.1-.1a1.6 1.6 0 00-1.8-.3 1.6 1.6 0 00-1 1.5V21h-4v-.2a1.6 1.6 0 00-1-1.5 1.6 1.6 0 00-1.8.3l-.1.1-2.8-2.8.1-.1a1.6 1.6 0 00.3-1.8 1.6 1.6 0 00-1.5-1H3v-4h.2a1.6 1.6 0 001.5-1 1.6 1.6 0 00-.3-1.8l-.1-.1 2.8-2.8.1.1a1.6 1.6 0 001.8.3H9a1.6 1.6 0 001-1.5V3h4v.2a1.6 1.6 0 001 1.5 1.6 1.6 0 001.8-.3l.1-.1 2.8 2.8-.1.1a1.6 1.6 0 00-.3 1.8V9a1.6 1.6 0 001.5 1h.2v4h-.2a1.6 1.6 0 00-1.5 1z',
  log: 'M4 4h16v16H4zM8 8h8M8 12h8M8 16h5',
  chevron: 'M9 6l6 6-6 6',
  down: 'M6 9l6 6 6-6',
  star: 'M12 3l2.8 5.7 6.2.9-4.5 4.4 1 6.2L12 17.3 6.5 20.2l1-6.2L3 9.6l6.2-.9z',
  plus: 'M12 5v14M5 12h14',
  edit: 'M4 20h4L19 9l-4-4L4 16zM13 7l4 4',
  trash: 'M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13',
  bell: 'M6 16V11a6 6 0 0112 0v5l2 2H4zM10 20a2 2 0 004 0',
  help: 'M12 22a10 10 0 100-20 10 10 0 000 20zM9.5 9a2.5 2.5 0 015 .5c0 1.5-2.5 2-2.5 3.5M12 17h.01',
  full: 'M4 9V4h5M15 4h5v5M20 15v5h-5M9 20H4v-5',
  term: 'M4 5h16v14H4zM7 9l3 3-3 3M12 15h5',
  user: 'M12 12a4 4 0 100-8 4 4 0 000 8zM4 21c0-4 4-6 8-6s8 2 8 6',
  refresh: 'M20 11a8 8 0 10-2 6M20 4v7h-7',
  filter: 'M3 4h18l-7 9v6l-4 2v-8z',
  play: 'M7 4l13 8-13 8z',
  stop: 'M6 6h12v12H6z',
  restart: 'M4 4v6h6M4.5 15a8 8 0 102-9L4 10',
  x: 'M6 6l12 12M18 6L6 18',
  logs: 'M4 6h16M4 10h16M4 14h10M4 18h12',
  stats: 'M4 20V10M10 20V4M16 20v-7M22 20H2',
  info: 'M12 22a10 10 0 100-20 10 10 0 000 20zM12 11v6M12 7h.01',
  pull: 'M12 3v12M7 10l5 5 5-5M4 20h16',
  key: 'M14 10a4 4 0 10-1 2.6L21 21M17 17l2-2',
  check: 'M5 12l5 5 9-10',
};

export function icon(name, cls = '') {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('class', `ic ${cls}`);
  svg.setAttribute('aria-hidden', 'true');
  const p = document.createElementNS(ns, 'path');
  p.setAttribute('d', P[name] || P.box);
  svg.append(p);
  return svg;
}

/** Icon-only button: always has a title tooltip and an aria-label. */
export const iconBtn = (name, label, onclick, extra = {}) =>
  h('button', { type: 'button', class: 'ibtn', title: label, 'aria-label': label, onclick, ...extra }, icon(name));

export function pill(text, tone = 'blue') { return h('span', { class: `pill pill-${tone}` }, text); }

let toastBox;
export function toast(msg, kind = 'ok') {
  window.dispatchEvent(new CustomEvent('rdockr-note', { detail: { msg, kind } }));
  toastBox ||= document.body.appendChild(h('div', { class: 'toasts', role: 'status', 'aria-live': 'polite' }));
  const t = h('div', { class: `toast toast-${kind}` }, msg);
  toastBox.append(t);
  setTimeout(() => t.remove(), kind === 'err' ? 7000 : 3500);
}

/** Modal dialog; body is a node, returns { close }. */
export function modal(title, body, actions = []) {
  const dlg = h('dialog', { class: 'modal', 'aria-label': title },
    h('header', {}, h('h2', {}, title), iconBtn('x', 'Close', () => dlg.close())),
    h('div', { class: 'modal-body' }, body),
    actions.length ? h('footer', {}, actions) : null);
  dlg.addEventListener('close', () => dlg.remove());
  document.body.append(dlg);
  dlg.showModal();
  return { close: () => dlg.close(), el: dlg };
}

export function confirmDialog(text) {
  return new Promise((resolve) => {
    let ok = false;
    const m = modal('Confirm', h('p', {}, text), [
      h('button', { type: 'button', class: 'btn', onclick: () => m.close() }, 'Cancel'),
      h('button', { type: 'button', class: 'btn btn-danger', onclick: () => { ok = true; m.close(); } }, 'OK'),
    ]);
    m.el.addEventListener('close', () => resolve(ok));
  });
}

/** Labelled form field. */
export function field(label, input, hint) {
  const id = input.id || `f${Math.random().toString(36).slice(2, 8)}`;
  input.id = id;
  return h('div', { class: 'field' }, h('label', { for: id }, label), input, hint ? h('small', {}, hint) : null);
}

/** Close open dropdown menus except an optional active menu element. */
export function closeMenus(except) {
  document.querySelectorAll('.menu').forEach((m) => {
    if (m !== except) {
      m.hidden = true;
      m.previousElementSibling?.setAttribute('aria-expanded', 'false');
    }
  });
}

let menusWired = false;
/** Dropdown button + menu with shared outside-click / Escape dismissal and aria-expanded sync. */
export function dropdown(btn, items, { right = false, cls = '' } = {}) {
  if (!menusWired) {
    menusWired = true;
    document.addEventListener('click', (e) => { if (!e.target.closest('.dropdown')) closeMenus(); });
    document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeMenus(); });
  }
  const menuCls = ['menu', right ? 'right' : '', cls].filter(Boolean).join(' ');
  const menu = h('div', { class: menuCls, role: 'menu', hidden: true }, items);
  menu.addEventListener('click', (e) => { if (e.target.closest('[role^="menuitem"]')) closeMenus(); });
  btn.setAttribute('aria-haspopup', 'menu');
  btn.setAttribute('aria-expanded', 'false');
  btn.addEventListener('click', (e) => {
    e.stopPropagation();
    closeMenus(menu);
    menu.hidden = !menu.hidden;
    btn.setAttribute('aria-expanded', String(!menu.hidden));
  });
  return h('div', { class: 'dropdown' }, btn, menu);
}
