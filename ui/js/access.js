// Access editors: per-resource controls, environment/group access policies, team members.
import { h, iconBtn, pill, toast, modal, field } from './dom.js';
import { get, post, put, del } from './api.js';

/** Resource-control types. */
export const RC = { container: 1, service: 2, volume: 3, network: 4, secret: 5, stack: 6, config: 7 };

const principals = async () => {
  const [users, teams] = await Promise.all([get('/api/users').catch(() => []), get('/api/teams').catch(() => [])]);
  return { users, teams };
};

/**
 * Checkbox list of { id, label }; returns { el, value() -> ids }. Selected ids the list cannot
 * show (e.g. teams a non-admin isn't in) stay in value(), so saving never drops them.
 */
function picker(legend, items, selected) {
  const hidden = selected.filter((id) => !items.some((it) => it.id === id));
  const boxes = items.map((it) => [it.id, h('input', { type: 'checkbox', checked: selected.includes(it.id) })]);
  const el = h('fieldset', { class: 'picker' }, h('legend', {}, legend),
    items.length ? boxes.map(([, b], i) => h('label', { class: 'chk' }, b, items[i].label)) : h('span', { class: 'muted' }, 'None'));
  return { el, value: () => [...hidden, ...boxes.filter(([, b]) => b.checked).map(([id]) => id)] };
}

const userItems = (users) => users.filter((u) => u.Role !== 1).map((u) => ({ id: u.Id, label: u.Username }));
const teamItems = (teams) => teams.map((t) => ({ id: t.Id, label: t.Name }));

/**
 * Access-control section for a Docker resource or stack. `rc` is the control the API attached
 * (`Rdockr.ResourceControl` or a stack's `ResourceControl`); none means administrators only.
 */
export async function accessSection(rc, resourceId, type, onSaved) {
  const box = h('section', { class: 'widget access', 'aria-label': 'Access control' }, h('h2', {}, 'Access control'));
  const own = rc && rc.Id && rc.ResourceId === resourceId && rc.Type === type;
  if (rc && !own) {
    const note = rc.Id === 0 || rc.System ? ' (built-in system resource, not editable)'
      : ` (inherited from ${Object.keys(RC).find((k) => RC[k] === rc.Type) || 'parent'} ${rc.ResourceId}; change it there)`;
    box.append(h('p', {}, describe(rc), h('span', { class: 'muted' }, note)));
    return box;
  }
  const { users, teams } = await principals();
  const mode = rc?.Public ? 'public' : !rc || rc.AdministratorsOnly ? 'admins' : 'restricted';
  const name = `acc${Math.random().toString(36).slice(2, 7)}`;
  const radio = (v, l) => h('label', { class: 'chk' }, h('input', { type: 'radio', name, value: v, checked: v === mode }), l);
  const up = picker('Users', userItems(users), (rc?.UserAccesses || []).map((a) => a.UserId));
  const tp = picker('Teams', teamItems(teams), (rc?.TeamAccesses || []).map((a) => a.TeamId));
  const restricted = h('div', { class: 'restricted', hidden: mode !== 'restricted' }, up.el, tp.el);
  const submit = h('button', { type: 'submit', class: 'btn btn-primary' }, 'Save access');
  const form = h('form', { onchange: () => { restricted.hidden = form.querySelector(`input[name=${name}]:checked`).value !== 'restricted'; }, onsubmit: async (e) => {
    e.preventDefault();
    submit.disabled = true;
    const m = form.querySelector(`input[name=${name}]:checked`).value;
    const body = { Public: m === 'public', AdministratorsOnly: m === 'admins', Users: m === 'admins' ? [] : up.value(), Teams: m === 'admins' ? [] : tp.value() };
    try {
      const saved = own ? await put(`/api/resource_controls/${rc.Id}`, body) : await post('/api/resource_controls', { ...body, ResourceID: resourceId, Type: type });
      toast('Access control saved');
      onSaved?.(saved);
    } catch (err) { toast(err.message, 'err'); submit.disabled = false; }
  } },
  h('div', {}, radio('public', 'Public'), radio('admins', 'Administrators only'), radio('restricted', 'Restricted to users / teams')),
  restricted, h('div', { class: 'actions' }, submit));
  box.append(h('p', {}, 'Current: ', describe(rc)), form);
  return box;
}

function describe(rc) {
  if (!rc || rc.AdministratorsOnly) return pill('administrators', 'violet');
  if (rc.Public) return pill('public', 'green');
  const n = (rc.UserAccesses || []).length + (rc.TeamAccesses || []).length;
  return pill(`restricted · ${n} user/team grant${n === 1 ? '' : 's'}`, 'blue');
}

/** Modal editing UserAccessPolicies / TeamAccessPolicies of an environment or group (full maps on PUT). */
export async function policyModal(kindUrl, obj, onSaved) {
  const { users, teams } = await principals();
  const ups = obj.UserAccessPolicies || {};
  const tps = obj.TeamAccessPolicies || {};
  const up = picker('Users', userItems(users), Object.keys(ups).map(Number));
  const tp = picker('Teams', teamItems(teams), Object.keys(tps).map(Number));
  // Keep an existing policy's role; new ones get RoleId 0.
  const map = (ids, old) => Object.fromEntries(ids.map((id) => [String(id), old[id] || { RoleId: 0 }]));
  const saveBtn = h('button', { type: 'submit', class: 'btn btn-primary', form: 'polf' }, 'Save');
  const m = modal(`Access to ${obj.Name}`, h('form', { id: 'polf', onsubmit: async (e) => {
    e.preventDefault();
    saveBtn.disabled = true;
    try {
      await put(`${kindUrl}/${obj.Id}`, { UserAccessPolicies: map(up.value(), ups), TeamAccessPolicies: map(tp.value(), tps) });
      m.close(); toast('Access saved'); onSaved?.();
    } catch (err) { toast(err.message, 'err'); saveBtn.disabled = false; }
  } }, h('p', { class: 'muted' }, 'Administrators always have access. Standard users need a grant, directly or through a team.'), up.el, tp.el),
  [saveBtn]);
}

const ROLE = { 1: 'Leader', 2: 'Member' };

/** Team page: name and memberships (add, change role, remove). */
export async function teamDetail(el, { id }) {
  const enc = encodeURIComponent(id);
  const [team, members, users] = await Promise.all([get(`/api/teams/${enc}`), get(`/api/teams/${enc}/memberships`), get('/api/users').catch(() => [])]);
  const uname = (uid) => users.find((u) => u.Id === uid)?.Username || `#${uid}`;
  const reload = async () => {
    el.replaceChildren();
    await teamDetail(el, { id });
  };
  const roleSel = (v) => h('select', { 'aria-label': 'Role' }, Object.entries(ROLE).map(([k, l]) => h('option', { value: k, selected: Number(k) === v }, l)));
  const rows = members.map((m) => {
    const sel = roleSel(m.Role);
    sel.onchange = () => {
      const next = Number(sel.value);
      put(`/api/team_memberships/${m.Id}`, { UserID: m.UserID, TeamID: m.TeamID, Role: next }).then(
        () => { m.Role = next; toast('Role changed'); },
        (e) => { sel.value = String(m.Role); toast(e.message, 'err'); },
      );
    };
    return h('tr', {}, h('td', {}, h('strong', {}, uname(m.UserID))), h('td', {}, sel),
      h('td', {}, iconBtn('trash', `Remove ${uname(m.UserID)} from the team`, () => del(`/api/team_memberships/${m.Id}`).then(reload, (e) => toast(e.message, 'err')))));
  });
  const free = users.filter((u) => !members.some((m) => m.UserID === u.Id));
  const who = h('select', { 'aria-label': 'User' }, free.map((u) => h('option', { value: u.Id }, u.Username)));
  const role = roleSel(2);
  const addBtn = h('button', { type: 'submit', class: 'btn btn-primary' }, 'Add member');
  el.append(h('h1', {}, `Team ${team.Name}`),
    h('section', { class: 'widget' }, h('h2', {}, 'Members'),
      members.length ? h('table', { class: 'grid' }, h('thead', {}, h('tr', {}, h('th', {}, 'User'), h('th', {}, 'Role'), h('th', {}, ''))), h('tbody', {}, rows))
        : h('p', { class: 'muted' }, 'No members yet.'),
      free.length ? h('form', { class: 'toolbar', onsubmit: async (e) => {
        e.preventDefault();
        addBtn.disabled = true;
        try { await post('/api/team_memberships', { UserID: Number(who.value), TeamID: Number(id), Role: Number(role.value) }); await reload(); } catch (err) { toast(err.message, 'err'); addBtn.disabled = false; }
      } }, field('User', who), field('Role', role), addBtn) : null));
}


