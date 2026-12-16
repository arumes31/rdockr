// Generic resource list: page header, optional stat tiles, toolbar, dense grouped table with per-column filters.
import { h, clear, icon, iconBtn, toast, confirmDialog } from './dom.js';
import { applyFilters, groupRows } from './lib.js';

/**
 * cfg: { title, load(), rowId(r), columns:[{key,label,render?,text?,num?}], views?:[{label,group?}],
 *        create?:{label,onClick?,menu?:[{label,onClick}]}, edit?(r), remove?(rows), actions?:[{label,icon,run(rows),multi?}],
 *        stats?(rows), open?(r) }
 */
export function listPage(root, cfg) {
  const st = { rows: [], filters: {}, selected: new Set(), view: 0, openFilter: null, q: '', chip: 0 };
  const head = h('div', { class: 'page-head' }, h('h1', {}, cfg.title));
  const plate = h('div');
  const bar = h('div', { class: 'toolbar' });
  const table = h('div', { class: 'tablewrap' });
  clear(root, head, plate, bar, table);
  // Top-bar search filters the visible list; the listener drops itself once this page is gone.
  const onSearch = (e) => { if (!root.isConnected) { window.removeEventListener('rdockr-search', onSearch); return; } st.q = e.detail; renderTable(true); };
  window.addEventListener('rdockr-search', onSearch);
  table.append(h('p', { class: 'empty muted' }, 'Loading…'));

  async function reload() {
    try {
      st.rows = await cfg.load();
      const ids = new Set(st.rows.map(cfg.rowId));
      for (const id of st.selected) if (!ids.has(id)) st.selected.delete(id);
    } catch (e) {
      st.rows = [];
      toast(e.message, 'err');
    }
    render();
  }

  const selRows = () => visible().filter((r) => st.selected.has(cfg.rowId(r)));

  function select(id, additive) {
    if (!additive) st.selected.clear();
    if (st.selected.has(id) && additive) st.selected.delete(id); else st.selected.add(id);
    render();
    table.querySelector(`tr[data-id="${CSS.escape(id)}"]`)?.scrollIntoView({ block: 'nearest' });
  }

  function renderBar() {
    const sel = selRows();
    const btns = [];
    if (cfg.create) {
      const c = cfg.create;
      if (c.menu) {
        const menu = h('div', { class: 'menu', role: 'menu', hidden: true },
          c.menu.map((m) => h('button', { type: 'button', role: 'menuitem', onclick: () => { menu.hidden = true; m.onClick(); } }, m.label)));
        const b = h('button', { type: 'button', class: 'btn btn-primary', 'aria-haspopup': 'menu', 'aria-expanded': 'false',
          onclick: () => { menu.hidden = !menu.hidden; b.setAttribute('aria-expanded', String(!menu.hidden)); } },
        icon('plus'), c.label || 'Create New', icon('down', 'sm'));
        btns.push(h('div', { class: 'dropdown' }, b, menu));
      } else {
        btns.push(h('button', { type: 'button', class: 'btn btn-primary', onclick: c.onClick }, icon('plus'), c.label || 'Create New'));
      }
    }
    if (cfg.edit) btns.push(h('button', { type: 'button', class: 'btn', disabled: sel.length !== 1, onclick: () => cfg.edit(sel[0]) }, icon('edit'), 'Edit'));
    if (cfg.remove) {
      btns.push(h('button', { type: 'button', class: 'btn', disabled: !sel.length, onclick: async () => {
        if (!(await confirmDialog(`Delete ${sel.length} item(s)?`))) return;
        try { await cfg.remove(sel); toast('Deleted'); } catch (e) { toast(e.message, 'err'); }
        st.selected.clear();
        reload();
      } }, icon('trash'), 'Delete'));
    }
    for (const a of cfg.actions || []) {
      btns.push(h('button', { type: 'button', class: 'btn', disabled: a.multi ? !sel.length : sel.length !== 1, onclick: async () => {
        try { await a.run(sel); } catch (e) { toast(e.message, 'err'); }
        reload();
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
      onclick: () => { st.chip = i; const vis = new Set(visible().map(cfg.rowId)); for (const id of st.selected) if (!vis.has(id)) st.selected.delete(id); render(); } }, c.label, h('span', { class: 'chip-n' }, String(c.test ? st.rows.filter(c.test).length : st.rows.length))))) : null;
    clear(bar, h('div', { class: 'tb-left' }, chips || h('span', { class: 'muted' }, `${st.rows.length} total`), refresh), h('div', { class: 'tb-right' }, views));
  }

  function header() {
    const shown = visible();
    const all = shown.length > 0 && shown.every((r) => st.selected.has(cfg.rowId(r)));
    return h('thead', {}, h('tr', {},
      h('th', { class: 'cb' }, h('input', { type: 'checkbox', 'aria-label': 'Select all', checked: all,
        onchange: (e) => { st.selected = new Set(e.target.checked ? shown.map(cfg.rowId) : []); render(); } })),
      cfg.columns.map((c) => {
        const on = !!st.filters[c.key];
        const th = h('th', { class: c.num ? 'num' : '' }, h('span', {}, c.label),
          c.nofilter ? null : iconBtn('filter', `Filter ${c.label}`, () => { st.openFilter = st.openFilter === c.key ? null : c.key; render(); },
            { class: `ibtn fbtn${on ? ' on' : ''}`, 'aria-expanded': String(st.openFilter === c.key) }));
        if (st.openFilter === c.key) {
          const inp = h('input', { type: 'search', placeholder: 'Contains…', 'aria-label': `Filter ${c.label}`, value: st.filters[c.key] || '',
            oninput: (e) => { st.filters[c.key] = e.target.value; renderTable(true); },
            onkeydown: (e) => { if (e.key === 'Escape' || e.key === 'Enter') { st.openFilter = null; render(); } } });
          th.append(h('div', { class: 'fpop' }, inp, h('button', { type: 'button', class: 'btn sm', onclick: () => { delete st.filters[c.key]; st.openFilter = null; render(); } }, 'Clear')));
          setTimeout(() => inp.focus());
        }
        return th;
      })));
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
        if (e.key === 'ArrowDown') e.currentTarget.nextElementSibling?.focus();
        if (e.key === 'ArrowUp') e.currentTarget.previousElementSibling?.focus();
      } },
    h('td', { class: 'cb' }, h('input', { type: 'checkbox', 'aria-label': 'Select row', checked: sel, onchange: () => select(id, true) })),
    cfg.columns.map((c) => h('td', { class: c.num ? 'num' : '' }, c.render ? c.render(r) : String(r[c.key] ?? ''))));
  }

  // Rows after chip, column filters and search: select-all and bulk actions only reach these.
  function visible() {
    const q = st.q.trim().toLowerCase();
    const chip = cfg.chips?.[st.chip]?.test;
    return applyFilters(chip ? st.rows.filter(chip) : st.rows, cfg.columns, st.filters)
      .filter((r) => !q || cfg.columns.some((c) => String(c.text ? c.text(r) : r[c.key] ?? '').toLowerCase().includes(q)));
  }

  function renderTable(keepHead) {
    const rows = visible();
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
    if (keepHead && t) t.tBodies[0].replaceWith(tbody);
    else clear(table, h('table', { class: 'grid', 'aria-label': cfg.title }, header(), tbody));
  }

  function render() {
    if (cfg.stats) clear(plate, cfg.stats(st.rows));
    renderBar();
    renderTable(false);
  }

  reload();
  return { reload };
}

/** Stat tile row: [[label, value, tone (up|off|down|accent), href?]] */
export function statTiles(items) {
  return h('div', { class: 'stats' }, items.map(([label, value, tone, href]) => h(href ? 'a' : 'div', { class: 'stat', href },
    h('span', { class: 'stat-l' }, label), h('span', { class: `stat-v tone-${tone}` }, String(value)))));
}
