// Generic resource list: page header, optional stat tiles, toolbar, dense grouped table with per-column filters.
import { h, clear, icon, iconBtn, toast, confirmDialog, dropdown } from './dom.js';
import { visibleRows, groupRows } from './lib.js';

/**
 * cfg: { title, load(), rowId(r), columns:[{key,label,render?,text?,num?}], views?:[{label,group?}],
 *        create?:{label,onClick?,menu?:[{label,onClick}]}, edit?(r), remove?(rows), actions?:[{label,icon,run(rows),multi?}],
 *        stats?(rows), open?(r) }
 */
export function listPage(root, cfg) {
  const st = { rows: [], filters: {}, selected: new Set(), view: 0, openFilter: null, q: '', chip: 0, busy: false };
  const head = h('div', { class: 'page-head' }, h('h1', {}, cfg.title));
  const plate = h('div');
  const bar = h('div', { class: 'toolbar' });
  const table = h('div', { class: 'tablewrap' });
  clear(root, head, plate, bar, table);

  const visible = () => visibleRows(st.rows, cfg.columns, { chip: cfg.chips?.[st.chip]?.test, filters: st.filters, q: st.q });

  const pruneSelected = (rows) => {
    const ids = new Set(rows.map(cfg.rowId));
    for (const id of st.selected) if (!ids.has(id)) st.selected.delete(id);
  };

  // Top-bar search filters the visible list; the listener drops itself once this page is gone.
  const onSearch = (e) => {
    if (!root.isConnected) { window.removeEventListener('rdockr-search', onSearch); return; }
    st.q = e.detail;
    const rows = visible();
    pruneSelected(rows);
    renderTable(true, rows);
  };
  window.addEventListener('rdockr-search', onSearch);

  // Close open column filter popover on outside click or Escape.
  const onDocClick = (e) => {
    if (!root.isConnected) { document.removeEventListener('click', onDocClick); return; }
    if (st.openFilter && !e.target.closest('.fpop,.fbtn')) { st.openFilter = null; render(); }
  };
  const onDocKey = (e) => {
    if (!root.isConnected) { document.removeEventListener('keydown', onDocKey); return; }
    if (e.key === 'Escape' && st.openFilter) { st.openFilter = null; render(); }
  };
  document.addEventListener('click', onDocClick);
  document.addEventListener('keydown', onDocKey);

  table.append(h('p', { class: 'empty muted' }, 'Loading…'));

  async function reload() {
    if (!root.isConnected) return;
    try {
      st.rows = await cfg.load();
      pruneSelected(visible());
    } catch (e) {
      st.rows = [];
      toast(e.message, 'err');
    }
    if (root.isConnected) render();
  }

  const selRows = (rows) => rows.filter((r) => st.selected.has(cfg.rowId(r)));

  function syncChecks(rows) {
    const cbAll = table.querySelector('thead input[type="checkbox"]');
    if (cbAll) cbAll.checked = rows.length > 0 && rows.every((r) => st.selected.has(cfg.rowId(r)));
  }

  function select(id, additive) {
    const rows = visible();
    if (!additive) {
      for (const prev of st.selected) {
        if (prev === id) continue;
        const tr = table.querySelector(`tr[data-id="${CSS.escape(prev)}"]`);
        if (tr) {
          tr.classList.remove('sel');
          tr.setAttribute('aria-selected', 'false');
          const cb = tr.querySelector('input[type="checkbox"]');
          if (cb) cb.checked = false;
        }
      }
      st.selected.clear();
    }
    const next = additive ? !st.selected.has(id) : true;
    if (next) st.selected.add(id); else st.selected.delete(id);
    const tr = table.querySelector(`tr[data-id="${CSS.escape(id)}"]`);
    if (tr) {
      tr.classList.toggle('sel', next);
      tr.setAttribute('aria-selected', String(next));
      const cb = tr.querySelector('input[type="checkbox"]');
      if (cb) cb.checked = next;
    }
    syncChecks(rows);
    renderBar(rows);
  }

  function renderBar(rows) {
    const sel = selRows(rows);
    const btns = [];
    if (cfg.create) {
      const c = cfg.create;
      if (c.menu) {
        const b = h('button', { type: 'button', class: 'btn btn-primary' }, icon('plus'), c.label || 'Create New', icon('down', 'sm'));
        btns.push(dropdown(b, c.menu.map((m) => h('button', { type: 'button', role: 'menuitem', onclick: m.onClick }, m.label))));
      } else {
        btns.push(h('button', { type: 'button', class: 'btn btn-primary', onclick: c.onClick }, icon('plus'), c.label || 'Create New'));
      }
    }
    if (cfg.edit) btns.push(h('button', { type: 'button', class: 'btn', disabled: st.busy || sel.length !== 1, onclick: () => cfg.edit(sel[0]) }, icon('edit'), 'Edit'));
    if (cfg.remove) {
      btns.push(h('button', { type: 'button', class: 'btn', disabled: st.busy || !sel.length, onclick: async () => {
        if (!(await confirmDialog(`Delete ${sel.length} item(s)?`))) return;
        st.busy = true; renderBar(rows);
        try {
          const res = await cfg.remove(sel);
          if (res !== false) toast('Deleted');
        } catch (e) { toast(e.message, 'err'); }
        st.busy = false;
        st.selected.clear();
        reload();
      } }, icon('trash'), 'Delete'));
    }
    for (const a of cfg.actions || []) {
      btns.push(h('button', { type: 'button', class: 'btn', disabled: st.busy || (a.multi ? !sel.length : sel.length !== 1), onclick: async () => {
        st.busy = true; renderBar(rows);
        let skip = false;
        try { skip = (await a.run(sel)) === false; } catch (e) { toast(e.message, 'err'); }
        st.busy = false;
        if (!skip) reload();
        else if (root.isConnected) renderBar(visible());
      } }, icon(a.icon), a.label));
    }
    const refresh = iconBtn('refresh', 'Refresh', reload);
    const views = cfg.views && cfg.views.length > 1
      ? h('div', { class: 'seg', role: 'group', 'aria-label': 'View' },
        cfg.views.map((v, i) => h('button', { type: 'button', 'aria-pressed': String(i === st.view), class: i === st.view ? 'on' : '',
          onclick: () => { st.view = i; render(); } }, v.label)))
      : null;
    clear(head, h('h1', {}, cfg.title), btns);
    const chips = cfg.chips ? h('div', { class: 'chips', role: 'group', 'aria-label': 'Quick filter' }, cfg.chips.map((c, i) => h('button', { type: 'button', class: i === st.chip ? 'chip on' : 'chip', 'aria-pressed': String(i === st.chip),
      onclick: () => { st.chip = i; pruneSelected(visible()); render(); } }, c.label, h('span', { class: 'chip-n' }, String(c.test ? st.rows.filter(c.test).length : st.rows.length))))) : null;
    clear(bar, h('div', { class: 'tb-left' }, chips || h('span', { class: 'muted' }, `${st.rows.length} total`), refresh), h('div', { class: 'tb-right' }, views));
  }

  function header(shown) {
    const all = shown.length > 0 && shown.every((r) => st.selected.has(cfg.rowId(r)));
    return h('thead', {}, h('tr', {},
      h('th', { class: 'cb' }, h('input', { type: 'checkbox', 'aria-label': 'Select all', checked: all,
        onchange: (e) => { st.selected = new Set(e.target.checked ? visible().map(cfg.rowId) : []); render(); } })),
      cfg.columns.map((c) => {
        const on = !!st.filters[c.key];
        const th = h('th', { class: c.num ? 'num' : '' }, h('span', {}, c.label),
          c.nofilter ? null : iconBtn('filter', `Filter ${c.label}`, (e) => { e.stopPropagation(); st.openFilter = st.openFilter === c.key ? null : c.key; render(); },
            { class: `ibtn fbtn${on ? ' on' : ''}`, 'aria-expanded': String(st.openFilter === c.key) }));
        if (st.openFilter === c.key) {
          const inp = h('input', { type: 'search', placeholder: 'Contains…', 'aria-label': `Filter ${c.label}`, value: st.filters[c.key] || '',
            oninput: (e) => {
              st.filters[c.key] = e.target.value;
              const rows = visible();
              pruneSelected(rows);
              renderTable(true, rows);
            },
            onkeydown: (e) => { if (e.key === 'Escape' || e.key === 'Enter') { st.openFilter = null; render(); } } });
          th.append(h('div', { class: 'fpop' }, inp, h('button', { type: 'button', class: 'btn sm', onclick: () => { delete st.filters[c.key]; st.openFilter = null; render(); } }, 'Clear')));
          setTimeout(() => inp.focus());
        }
        return th;
      })));
  }

  function stepRow(tr, dir) {
    let cur = dir > 0 ? tr.nextElementSibling : tr.previousElementSibling;
    while (cur && !cur.hasAttribute('data-id')) cur = dir > 0 ? cur.nextElementSibling : cur.previousElementSibling;
    cur?.focus();
  }

  function row(r) {
    const id = cfg.rowId(r);
    const sel = st.selected.has(id);
    return h('tr', { 'data-id': id, class: sel ? 'sel' : '', tabindex: '0', 'aria-selected': String(sel),
      onclick: (e) => { if (e.target.closest('a,button,input')) return; select(id, e.ctrlKey || e.metaKey); },
      ondblclick: () => cfg.open && cfg.open(r),
      onkeydown: (e) => {
        if (e.key === 'Enter' && cfg.open) cfg.open(r);
        if (e.key === ' ') { e.preventDefault(); select(id, true); }
        if (e.key === 'ArrowDown') { e.preventDefault(); stepRow(e.currentTarget, 1); }
        if (e.key === 'ArrowUp') { e.preventDefault(); stepRow(e.currentTarget, -1); }
      } },
    h('td', { class: 'cb' }, h('input', { type: 'checkbox', 'aria-label': 'Select row', checked: sel, onchange: () => select(id, true) })),
    cfg.columns.map((c) => h('td', { class: c.num ? 'num' : '' }, c.render ? c.render(r) : String(r[c.key] ?? ''))));
  }

  function renderTable(keepHead, rows) {
    const view = cfg.views ? cfg.views[st.view] : {};
    let body;
    if (view.group) {
      body = groupRows(rows, view.group).flatMap((g) => [
        h('tr', { class: 'grp' }, h('td', { colspan: cfg.columns.length + 1 }, `${g.name || view.none || 'Other'} (${g.rows.length})`)),
        ...g.rows.map(row)]);
    } else {
      const sorted = view.sort ? [...rows].sort(view.sort) : rows;
      body = sorted.map(row);
    }
    if (!rows.length) body = [h('tr', {}, h('td', { colspan: cfg.columns.length + 1, class: 'empty' }, 'No items'))];
    const tbody = h('tbody', {}, body);
    const t = table.querySelector('table');
    // Search and column filters redraw only the body: refresh select-all and toolbar in place.
    if (keepHead && t) {
      t.tBodies[0].replaceWith(tbody);
      syncChecks(rows);
      renderBar(rows);
    } else {
      clear(table, h('table', { class: 'grid', 'aria-label': cfg.title }, header(rows), tbody));
    }
  }

  function render() {
    const rows = visible();
    if (cfg.stats) clear(plate, cfg.stats(st.rows));
    renderBar(rows);
    renderTable(false, rows);
  }

  reload();
  return { reload, updateStats: () => { if (cfg.stats && root.isConnected) clear(plate, cfg.stats(st.rows)); } };
}

/** Stat tile row: [[label, value, tone (up|off|down|accent), href?]] */
export function statTiles(items) {
  return h('div', { class: 'stats' }, items.map(([label, value, tone, href]) => h(href ? 'a' : 'div', { class: 'stat', href },
    h('span', { class: 'stat-l' }, label), h('span', { class: `stat-v tone-${tone}` }, String(value)))));
}
