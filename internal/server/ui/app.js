// hivemoth panel: hash-routed pages over the JSON API, redrawn when the
// server says a capture changed.
import { honeycomb, ladder, lanes, bars, qosBar } from './charts.js';

const $ = (sel) => document.querySelector(sel);
const page = $('#page');

const state = {
  token: '',
  meta: null,
  policy: null,
  captures: [],
  cid: sessionStorage.getItem('hivemoth.capture') || '',
  view: null,
  viewKey: '',
  checks: null,
  topicUI: { mode: 'comb', q: '', open: new Set() },
  clientUI: { q: '' },
  sessUI: { q: '', state: '' },
  findUI: { level: '', open: new Set() },
  checkText: '',
  checkResult: null,
};

// --- DOM helper; text is always set as text ----------------------------------
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const k of kids.flat(Infinity)) {
    if (k == null || k === false) continue;
    el.append(k instanceof Node ? k : String(k));
  }
  return el;
}

// --- API -----------------------------------------------------------------------
function withToken(path) {
  if (!state.token) return path;
  return path + (path.includes('?') ? '&' : '?') + 'token=' + encodeURIComponent(state.token);
}

class Unauthorized extends Error {}

async function api(path, opts) {
  const res = await fetch(withToken(path), { cache: 'no-store', ...(opts || {}) });
  if (res.status === 401) throw new Unauthorized();
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(body.error || res.statusText);
  return body;
}

const current = () => state.captures.find((c) => c.id === state.cid) || null;

async function view() {
  const c = current();
  if (!c) return null;
  const key = c.id + ':' + c.version;
  if (state.view && state.viewKey === key) return state.view;
  state.view = await api(`/api/captures/${c.id}`);
  state.viewKey = key;
  const bad = $('#nav-bad');
  bad.textContent = state.view.summary.bad ? String(state.view.summary.bad) : '';
  return state.view;
}

async function checks() {
  if (!state.checks) state.checks = await api('/api/checks');
  return state.checks;
}

const checkFor = (code) => (state.checks || []).find((c) => c.code === code) || { code, level: 'warn', title: code, why: '', fix: '' };

// --- formatting ----------------------------------------------------------------
const num = (n) => Number(n || 0).toLocaleString('en');
const plural = (n, noun, many) => `${num(n)} ${n === 1 ? noun : many || noun + 's'}`;
const clock = (iso) => (iso && !iso.startsWith('0001') ? new Date(iso).toISOString().slice(11, 19) : '–');
const mono = (t) => h('span', { class: 'mono' }, t);
const dash = (v) => (v ? v : h('span', { class: 'muted' }, '–'));

function fmtSecs(sec) {
  if (!(sec > 0)) return '0 s';
  if (sec < 1) return `${Math.round(sec * 1000)} ms`;
  if (sec < 60) return `${sec.toFixed(1)} s`;
  sec = Math.round(sec);
  if (sec < 3600) return `${Math.floor(sec / 60)} min ${sec % 60} s`;
  return `${Math.floor(sec / 3600)} h ${Math.floor((sec % 3600) / 60)} min`;
}

function size(n) {
  if (n >= 1 << 20) return `${(n / (1 << 20)).toFixed(1)} MB`;
  if (n >= 1 << 10) return `${(n / (1 << 10)).toFixed(1)} KB`;
  return `${n} B`;
}

const rate = (r) => (r >= 10 ? r.toFixed(0) : r >= 1 ? r.toFixed(1) : r.toFixed(2));

// show replaces the page, leaving out the parts a page did not need.
function show(...kids) {
  page.replaceChildren(...kids.flat(Infinity).filter((k) => k != null && k !== false));
}

// --- pieces ----------------------------------------------------------------------
function head(title, sub, ...right) {
  return h('header', { class: 'head' },
    h('div', {}, h('h1', {}, title), sub ? h('p', { class: 'sub' }, sub) : null),
    right.length ? h('div', { class: 'head-right' }, right) : null);
}

function back(href, text) {
  return h('a', { class: 'back', href }, '← ', text);
}

function noCapture() {
  show(head('No capture yet', 'Load one on the captures page, or start hivemoth with a file.'),
    h('p', {}, h('a', { class: 'btn', href: '#/captures' }, 'Go to captures')));
}

const LEVEL = { bad: 'serious', warn: 'warning', info: 'note' };
const level = (lv) => h('span', { class: `lv ${lv || 'none'}` }, LEVEL[lv] || 'fine');

const topicHref = (name) => `#/topic/${encodeURIComponent(name)}`;
const clientHref = (id) => `#/client/${encodeURIComponent(id)}`;
const brokerHref = (ap) => `#/broker/${encodeURIComponent(ap)}`;
const sessionHref = (id) => `#/session/${encodeURIComponent(id)}`;

const topicLink = (name) => h('a', { href: topicHref(name), class: 'mono topic' }, name);
const clientLink = (id) => h('a', { href: clientHref(id), class: 'mono' }, id);
const brokerLink = (ap) => h('a', { href: brokerHref(ap), class: 'mono' }, ap);

function chips(list, cls, limit) {
  const items = (list || []).slice(0, limit || 99);
  const more = (list || []).length - items.length;
  return h('span', { class: 'chips' }, items.map((x) => h('span', { class: `chip ${cls || ''}` }, x)), more > 0 ? h('span', { class: 'chip' }, `+${more}`) : null);
}

function table(cols, rows) {
  return h('div', { class: 'scroll' }, h('table', {}, h('thead', {}, h('tr', {}, cols.map((c) => h('th', { class: c.num ? 'num' : '' }, c.label)))),
    h('tbody', {}, rows.length ? rows : h('tr', {}, h('td', { colspan: cols.length, class: 'muted' }, 'Nothing here.')))));
}

function td(content, cls) { return h('td', { class: cls || '' }, content); }

function kv(list) {
  return h('dl', { class: 'kv' }, list.filter(Boolean).map(([k, v]) => [h('dt', {}, k), h('dd', {}, v)]));
}

function stats(list) {
  return h('dl', { class: 'stats' }, list.filter(Boolean).map(([k, v, cls]) => h('div', { class: cls || '' }, h('dt', {}, k), h('dd', {}, v))));
}

function seg(options, on, set) {
  return h('div', { class: 'seg', role: 'group' }, options.map(([k, label]) => h('button', { 'aria-pressed': String(on === k), onclick: () => set(k) }, label)));
}

function search(value, placeholder, set) {
  const input = h('input', { type: 'search', value, placeholder, 'aria-label': placeholder });
  input.addEventListener('input', () => set(input.value));
  return input;
}

function section(title, ...kids) {
  return h('section', {}, h('h2', {}, title), kids);
}

function findingList(fs) {
  if (!fs.length) return h('p', { class: 'muted' }, 'No findings.');
  return h('ul', { class: 'flist' }, fs.map((f) => h('li', {}, level(f.level), h('div', {}, h('strong', {}, f.title), h('div', { class: 'muted' }, f.detail)))));
}

function subjectOf(f) {
  switch (f.kind) {
    case 'client': return clientLink(f.subject);
    case 'broker': return brokerLink(f.subject);
    case 'topic': return topicLink(f.subject);
    default: return mono(f.subject);
  }
}

const VERDICT = { bad: 'Open to misuse or under attack', warn: 'Needs attention', info: 'Nothing out of place', '': 'Nothing out of place' };

function worstOf(sm) {
  if (sm.bad) return 'bad';
  if (sm.warn) return 'warn';
  return sm.info ? 'info' : '';
}

function stateTag(x) {
  const cls = x.state === 'accepted' ? 'st ok' : x.state === 'refused' ? 'st bad' : 'st';
  return h('span', { class: cls }, x.state, x.reason ? h('span', { class: 'muted' }, ` · ${x.reason}`) : null);
}

function sessionTable(list, opts) {
  const o = opts || {};
  return table([{ label: 'Session' }, { label: 'Started' }, o.noClient ? null : { label: 'Client' }, o.noBroker ? null : { label: 'Broker' },
    { label: 'MQTT' }, { label: 'State' }, { label: 'Out', num: true }, { label: 'In', num: true }, { label: 'Ended' }].filter(Boolean),
  list.map((x) => h('tr', { class: x.worst ? `row-${x.worst}` : '' },
    td(h('a', { href: sessionHref(x.id), class: 'mono' }, x.id)),
    td(clock(x.start), 'mono'),
    o.noClient ? null : td([clientLink(x.client), h('span', { class: 'muted small block' }, x.addr, x.username ? ` · ${x.username}` : '')]),
    o.noBroker ? null : td(brokerLink(x.broker)),
    td(x.version),
    td(stateTag(x)),
    td(num(x.published), 'num'),
    td(num(x.delivered), 'num'),
    td(h('span', { class: 'small' }, x.ended)))));
}

function useTable(list, what, link) {
  const when = list.some((u) => u.first && !u.first.startsWith('0001'));
  return table([{ label: what }, { label: 'Count', num: true }, when ? { label: 'First' } : null, when ? { label: 'Last' } : null].filter(Boolean),
    list.map((u) => h('tr', {}, td([link(u.key), u.label ? h('span', { class: 'muted small block' }, u.label) : null]), td(num(u.count), 'num'),
      when ? td(clock(u.first), 'mono') : null, when ? td(clock(u.last), 'mono') : null)));
}

function legend() {
  return h('div', { class: 'legend' },
    h('span', {}, h('i', { class: 'sw h1' }), h('i', { class: 'sw h2' }), h('i', { class: 'sw h3' }), h('i', { class: 'sw h4' }), ' quiet to busy'),
    h('span', {}, h('i', { class: 'sw ring' }), ' retained'),
    h('span', {}, h('i', { class: 'sw warn' }), ' warning'),
    h('span', {}, h('i', { class: 'sw bad' }), ' serious'));
}

// --- Overview --------------------------------------------------------------------
async function overviewPage() {
  setNav('overview');
  const v = await view();
  if (!v) return noCapture();
  const sm = v.summary;
  const w = worstOf(sm);
  const versions = Object.entries(sm.versions || {}).map(([k, n]) => `${k} × ${n}`);
  show(
    head(v.info.name, `${fmtSecs(sm.duration)} from ${clock(sm.start)} · ${plural(sm.frames, 'frame')}, ${num(sm.mqttFrames)} carrying MQTT${v.info.live ? ' · live' : ''}`),
    h('div', { class: `verdict v-${w || 'none'}` },
      h('strong', {}, VERDICT[w]),
      h('span', {}, [sm.bad ? plural(sm.bad, 'serious finding') : null, sm.warn ? plural(sm.warn, 'warning') : null, sm.info ? plural(sm.info, 'note') : null].filter(Boolean).join(' · ') || 'no findings'),
      h('a', { href: '#/findings' }, 'See findings →')),
    stats([
      ['Sessions', num(sm.sessions)],
      ['Accepted', num(sm.accepted)],
      ['Refused', num(sm.refused), sm.refused ? 'warn' : ''],
      ['Over TLS', num(sm.tlsSessions)],
      ['Clients', num(sm.clients)],
      ['Brokers', num(sm.brokers)],
      ['Topics', num(sm.topics)],
      ['Published', num(sm.published)],
      ['Delivered', num(sm.delivered)],
      ['Retained', num(sm.retained)],
    ]),
    h('section', {}, h('div', { class: 'sec-head' }, h('h2', {}, 'Topic hive'), legend()),
      h('p', { class: 'muted' }, 'One cell for each topic, one comb for each first level. Click a cell for its writers, readers and recent messages.'),
      v.topics.length ? h('div', { class: 'card' }, honeycomb(v.topics, topicHref)) : h('p', { class: 'muted' }, 'Nothing was published.')),
    section('Activity', h('div', { class: 'card' }, lanes(v.activity, [
      { key: 'published', label: 'published' },
      { key: 'delivered', label: 'delivered', cls: 'soft' },
      { key: 'connects', label: 'connects', cls: 'ink' },
      { key: 'refused', label: 'refused', cls: 'red' },
    ]))),
    h('div', { class: 'cols-2' },
      section('Brokers', table([{ label: 'Broker' }, { label: 'Sessions', num: true }, { label: 'Clients', num: true }, { label: '' }],
        v.brokers.map((b) => h('tr', {}, td(brokerLink(b.addr)), td(num(b.sessions + b.tlsSessions), 'num'), td(num(b.clients), 'num'),
          td([b.tls ? h('span', { class: 'tag' }, 'TLS') : null, b.known ? null : h('span', { class: 'tag bad' }, 'unknown')]))))),
      section('Versions', versions.length ? h('ul', { class: 'plain' }, versions.map((x) => h('li', {}, `MQTT ${x}`))) : h('p', { class: 'muted' }, 'None seen.'),
        sm.networks.length ? h('p', { class: 'muted small' }, 'Local networks: ', sm.networks.join(', ')) : null)),
    section('Worst findings', findingList(v.findings.slice(0, 6))));
}

// --- Topics ------------------------------------------------------------------------
// tree folds the topic names into levels, adding up what was published
// below each one.
function tree(topics) {
  const root = { name: '', path: '', kids: new Map(), topic: null, published: 0, worst: '' };
  const rank = { bad: 3, warn: 2, info: 1, '': 0 };
  for (const t of topics) {
    let node = root;
    const parts = t.name.split('/');
    parts.forEach((p, i) => {
      const path = parts.slice(0, i + 1).join('/');
      if (!node.kids.has(p)) node.kids.set(p, { name: p, path, kids: new Map(), topic: null, published: 0, worst: '' });
      node = node.kids.get(p);
      node.published += t.published;
      if (rank[t.worst] > rank[node.worst]) node.worst = t.worst;
    });
    node.topic = t;
  }
  return root;
}

function treeRows(node, depth, max, ui, out) {
  for (const k of [...node.kids.values()].sort((a, b) => a.name.localeCompare(b.name))) {
    const branch = k.kids.size > 0;
    const open = ui.q || ui.open.has(k.path) || depth === 0;
    const pct = Math.max(1, Math.round((k.published / max) * 100));
    out.push(h('li', { class: `tnode d${Math.min(depth, 6)}${k.worst ? ` w-${k.worst}` : ''}` },
      branch ? h('button', { class: 'twist', 'aria-expanded': String(Boolean(open)), 'aria-label': `${open ? 'Close' : 'Open'} ${k.path}`, onclick: () => { if (ui.open.has(k.path)) ui.open.delete(k.path); else ui.open.add(k.path); topicsPage(); } }, open ? '−' : '+') : h('span', { class: 'twist none' }),
      k.topic ? h('a', { href: topicHref(k.topic.name), class: 'tname' }, k.name || '(empty)') : h('span', { class: 'tname dim' }, k.name || '(empty)'),
      h('span', { class: 'tmeter' }, h('meter', { min: 0, max: 100, value: pct })),
      h('span', { class: 'tcount mono' }, num(k.published)),
      h('span', { class: 'tmeta' }, k.topic ? [`${rate(k.topic.rate)}/s`, k.topic.retained ? h('span', { class: 'tag' }, 'retained') : null] : `${plural(k.kids.size, 'level')}`)));
    if (branch && open) treeRows(k, depth + 1, max, ui, out);
  }
  return out;
}

async function topicsPage() {
  setNav('topics');
  const v = await view();
  if (!v) return noCapture();
  const ui = state.topicUI;
  const q = ui.q.toLowerCase();
  const list = v.topics.filter((t) => !q || t.name.toLowerCase().includes(q));
  let body;
  if (ui.mode === 'comb') {
    body = list.length ? [legend(), h('div', { class: 'card' }, honeycomb(list, topicHref))] : h('p', { class: 'muted' }, 'No topic matches.');
  } else if (ui.mode === 'tree') {
    const root = tree(list);
    const max = Math.max(1, ...[...root.kids.values()].map((k) => k.published));
    body = h('ul', { class: 'tree card' }, treeRows(root, 0, max, ui, []));
  } else {
    body = table([{ label: 'Topic' }, { label: 'Published', num: true }, { label: 'Rate', num: true }, { label: 'Peak', num: true }, { label: 'QoS 0/1/2' },
      { label: 'Size' }, { label: 'Writers' }, { label: '' }],
    list.map((t) => h('tr', { class: t.worst ? `row-${t.worst}` : '' },
      td(topicLink(t.name)), td(num(t.published), 'num'), td(`${rate(t.rate)}/s`, 'num'), td(num(t.peak), 'num'),
      td(qosBar(t.qos)), td(h('span', { class: 'small' }, `${size(t.avgSize)} avg, ${size(t.maxSize)} max`)),
      td(chips(t.writers, 'mono', 3)), td(t.retained ? h('span', { class: 'tag' }, 'retained') : null))));
  }
  show(head('Topics', `${plural(v.topics.length, 'topic')} that saw a PUBLISH. Shade and rate are messages a second over the capture.`,
    search(ui.q, 'Filter topics', (x) => { ui.q = x; topicsPage().then(() => { const i = page.querySelector('input[type=search]'); i.focus(); i.setSelectionRange(x.length, x.length); }); }),
    seg([['comb', 'Hive'], ['tree', 'Tree'], ['table', 'Table']], ui.mode, (k) => { ui.mode = k; topicsPage(); })),
  body);
}

function sampleList(list) {
  if (!list.length) return h('p', { class: 'muted' }, 'No message kept.');
  return h('ol', { class: 'samples' }, list.map((x) => h('li', {},
    h('div', { class: 'sample-head' }, mono(clock(x.at)), clientLink(x.from), h('span', { class: 'muted small' }, `${size(x.size)} · QoS ${x.qos}`), x.retain ? h('span', { class: 'tag' }, 'retained') : null),
    h('pre', { class: x.text ? 'sample' : 'sample hex' }, x.preview || '(empty)'))));
}

async function topicPage(name) {
  setNav('topics');
  const c = current();
  if (!c) return noCapture();
  await view();
  const d = await api(`/api/captures/${c.id}/topic?name=${encodeURIComponent(name)}`);
  show(back('#/topics', 'Topics'),
    head(h('span', { class: 'mono' }, d.name), `${plural(d.published, 'message')} published, ${num(d.delivered)} delivered, from ${clock(d.first)} to ${clock(d.last)}`, level(d.worst)),
    stats([
      ['Rate', `${rate(d.rate)}/s`],
      ['Peak', `${num(d.peak)} in a second`],
      ['Size', `${size(d.avgSize)} avg`],
      ['Largest', size(d.maxSize)],
      ['Retained', num(d.retained), d.retained ? '' : ''],
      ['Cleared', num(d.cleared)],
    ]),
    h('div', { class: 'row' }, h('span', { class: 'muted small' }, 'QoS 0 / 1 / 2'), qosBar(d.qos), h('span', { class: 'mono small' }, d.qos.join(' / '))),
    section('Over the capture', h('div', { class: 'card' }, bars(d.series, `Messages on ${d.name}`))),
    h('div', { class: 'cols-2' },
      section('Writers', useTable(d.writerUses, 'Client', clientLink)),
      section('Readers', d.readerUses.length ? useTable(d.readerUses, 'Client', clientLink) : h('p', { class: 'muted' }, 'No delivery seen: no subscriber, or the broker side was not captured.'))),
    section('Recent messages', sampleList(d.samples)),
    section('Findings', findingList(d.findings)));
}

// --- Clients -------------------------------------------------------------------------
async function clientsPage() {
  setNav('clients');
  const v = await view();
  if (!v) return noCapture();
  const ui = state.clientUI;
  const q = ui.q.toLowerCase();
  const list = v.clients.filter((x) => !q || x.id.toLowerCase().includes(q) || x.addrs.some((a) => a.includes(q)) || (x.usernames || []).some((u) => u.toLowerCase().includes(q)));
  show(head('Clients', 'Every client identifier that sent a CONNECT, with the addresses it came from. A client that sent no identifier is listed by its address.',
    search(ui.q, 'Filter clients', (x) => { ui.q = x; clientsPage().then(() => { const i = page.querySelector('input[type=search]'); i.focus(); i.setSelectionRange(x.length, x.length); }); })),
  table([{ label: 'Client' }, { label: 'From' }, { label: 'User' }, { label: 'MQTT' }, { label: 'Sessions', num: true }, { label: 'Refused', num: true },
    { label: 'Out', num: true }, { label: 'In', num: true }, { label: 'Level' }],
  list.map((x) => h('tr', { class: x.worst ? `row-${x.worst}` : '' },
    td(clientLink(x.id)),
    td([chips(x.addrs, 'mono', 2), x.local ? null : h('span', { class: 'tag' }, 'outside')]),
    td(x.usernames && x.usernames.length ? chips(x.usernames, 'mono', 2) : dash('')),
    td(x.versions.join(', ')),
    td(num(x.sessions), 'num'),
    td(x.refused ? h('span', { class: 'bad-text' }, num(x.refused)) : '0', 'num'),
    td(num(x.published), 'num'),
    td(num(x.delivered), 'num'),
    td(level(x.worst))))));
}

async function clientPage(id) {
  setNav('clients');
  const c = current();
  if (!c) return noCapture();
  await view();
  const d = await api(`/api/captures/${c.id}/client?id=${encodeURIComponent(id)}`);
  show(back('#/clients', 'Clients'),
    head(h('span', { class: 'mono' }, d.id), `${plural(d.sessions, 'session')} from ${clock(d.first)} to ${clock(d.last)}`, level(d.worst)),
    h('div', { class: 'cols-2' },
      kv([
        ['Addresses', chips(d.addrs, 'mono')],
        ['Network', d.local ? 'local' : h('span', { class: 'warn-text' }, 'outside the local networks')],
        ['User names', d.usernames && d.usernames.length ? chips(d.usernames, 'mono') : dash('')],
        ['MQTT', d.versions.join(', ')],
        ['Subscribed to', d.filters && d.filters.length ? chips(d.filters, 'mono') : dash('')],
      ]),
      stats([['Published', num(d.published)], ['Delivered to it', num(d.delivered)], ['Topics', num(d.topics)], ['Peak', `${num(d.peak)}/s`], ['Refused', num(d.refused), d.refused ? 'warn' : '']])),
    d.series.counts.length ? section('Publishes over the capture', h('div', { class: 'card' }, bars(d.series, `Publishes by ${d.id}`))) : null,
    section('Topics written', d.wrote.length ? useTable(d.wrote, 'Topic', topicLink) : h('p', { class: 'muted' }, 'Published nothing.')),
    section('Sessions', sessionTable(d.recent, { noClient: true })),
    section('Findings', findingList(d.findings)));
}

// --- Brokers ---------------------------------------------------------------------------
async function brokersPage() {
  setNav('brokers');
  const v = await view();
  if (!v) return noCapture();
  show(head('Brokers', 'Every address and port a client sent MQTT to. A TLS broker shows only how many sessions it carried: what is inside stays sealed.'),
    h('div', { class: 'broker-grid' }, v.brokers.map((b) => h('a', { href: brokerHref(b.addr), class: `broker-card w-${b.worst || 'none'}` },
      h('div', { class: 'bc-head' }, h('strong', { class: 'mono' }, b.addr), b.tls ? h('span', { class: 'tag' }, 'TLS') : h('span', { class: 'tag plain' }, 'plain'),
        b.known ? null : h('span', { class: 'tag bad' }, 'not in policy'), b.local ? null : h('span', { class: 'tag' }, 'outside')),
      stats([['Sessions', num(b.sessions + b.tlsSessions)], ['Refused', num(b.refused), b.refused ? 'warn' : ''], ['Clients', num(b.clients)], ['Published', num(b.published)]]),
      h('p', { class: 'muted small' }, b.versions.length ? `MQTT ${b.versions.join(', ')}` : 'encrypted', ` · ${clock(b.first)} to ${clock(b.last)}`)))));
}

async function brokerPage(ap) {
  setNav('brokers');
  const c = current();
  if (!c) return noCapture();
  await view();
  const d = await api(`/api/captures/${c.id}/brokers/${encodeURIComponent(ap)}`);
  show(back('#/brokers', 'Brokers'),
    head(h('span', { class: 'mono' }, d.addr), `${d.tls ? 'TLS' : 'plain MQTT'} · ${d.known ? 'in the policy' : 'not named by the policy'} · ${clock(d.first)} to ${clock(d.last)}`, level(d.worst)),
    stats([['Sessions', num(d.sessions)], ['TLS sessions', num(d.tlsSessions)], ['Refused', num(d.refused), d.refused ? 'warn' : ''], ['Clients', num(d.clients)],
      ['Published', num(d.published)], ['Delivered', num(d.delivered)]]),
    section('Clients', d.clientUses.length ? useTable(d.clientUses, 'Client', clientLink) : h('p', { class: 'muted' }, 'No client identifier was readable.')),
    section('Sessions', sessionTable(d.recent, { noBroker: true })),
    section('Findings', findingList(d.findings)));
}

// --- Sessions ---------------------------------------------------------------------------
async function sessionsPage() {
  setNav('sessions');
  const v = await view();
  if (!v) return noCapture();
  const ui = state.sessUI;
  const q = ui.q.toLowerCase();
  const counts = {};
  for (const x of v.sessions) counts[x.state] = (counts[x.state] || 0) + 1;
  const list = v.sessions.filter((x) => (!ui.state || x.state === ui.state) && (!q || x.client.toLowerCase().includes(q) || x.addr.includes(q) || x.broker.includes(q)));
  show(head('Sessions', 'One row for each TCP connection that spoke MQTT, from CONNECT to the end.',
    search(ui.q, 'Filter sessions', (x) => { ui.q = x; sessionsPage().then(() => { const i = page.querySelector('input[type=search]'); i.focus(); i.setSelectionRange(x.length, x.length); }); })),
  h('div', { class: 'toolbar' }, seg([['', `All ${num(v.sessions.length)}`], ['accepted', `Accepted ${num(counts.accepted || 0)}`], ['refused', `Refused ${num(counts.refused || 0)}`], ['no answer', `No answer ${num(counts['no answer'] || 0)}`]],
    ui.state, (k) => { ui.state = k; sessionsPage(); })),
  sessionTable(list));
}

async function sessionPage(id) {
  setNav('sessions');
  const c = current();
  if (!c) return noCapture();
  await view();
  const d = await api(`/api/captures/${c.id}/sessions/${encodeURIComponent(id)}`);
  show(back('#/sessions', 'Sessions'),
    head(`Session ${d.id}`, h('span', {}, clientLink(d.client), ` from ${d.addr} to `, brokerLink(d.broker), ` · ${clock(d.start)}, ${fmtSecs(d.duration)}`), level(d.worst)),
    h('div', { class: 'cols-2' },
      kv([
        ['State', stateTag(d)],
        ['Client id', d.clientId ? mono(d.clientId) : h('span', { class: 'warn-text' }, 'empty')],
        ['User name', d.username ? mono(d.username) : dash('')],
        ['Password', d.password ? h('span', { class: 'bad-text' }, 'sent in the clear') : 'none'],
        ['MQTT', `${d.version}, ${d.clean ? 'clean start' : 'kept session'}${d.sessionPresent ? ', session present' : ''}`],
        ['Keep alive', d.keepAlive ? `${d.keepAlive} s` : h('span', { class: 'warn-text' }, 'off')],
        d.will ? ['Will', mono(d.will)] : null,
        ['Ended', d.ended],
      ]),
      stats([['Out', num(d.published)], ['In', num(d.delivered)], ['Pings', num(d.pings)], ['Setup', fmtSecs(d.setup)], ['Longest silence', fmtSecs(d.silence)],
        ['Unfinished QoS', num(d.unfinished), d.unfinished ? 'warn' : ''], ['Bytes up', size(d.up)], ['Bytes down', size(d.down)]])),
    d.subscriptions.length ? section('Subscriptions', table([{ label: 'Filter' }, { label: 'Asked QoS', num: true }, { label: 'Granted' }],
      d.subscriptions.map((x) => h('tr', {}, td(mono(x.filter)), td(String(x.qos), 'num'), td(h('span', { class: x.granted.startsWith('QoS') ? '' : 'bad-text' }, x.granted)))))) : null,
    section('Packets', h('p', { class: 'muted' }, d.omitted ? `The first ${plural(d.events.length, 'packet')}; ${num(d.omitted)} more left out.` : `${plural(d.events.length, 'packet')}, client on the left.`),
      d.events.length ? h('div', { class: 'card ladder-wrap' }, ladder(d.events, { left: d.client, right: d.broker })) : h('p', { class: 'muted' }, 'No packet.')),
    section('Findings', findingList(d.findings)));
}

// --- Findings ----------------------------------------------------------------------------
async function findingsPage(query) {
  setNav('findings');
  const v = await view();
  if (!v) return noCapture();
  await checks();
  const ui = state.findUI;
  const q = new URLSearchParams(query || '');
  if (q.has('level')) ui.level = q.get('level');
  const counts = { bad: 0, warn: 0, info: 0 };
  for (const f of v.findings) counts[f.level]++;
  const list = v.findings.filter((f) => !ui.level || f.level === ui.level);
  const items = list.map((f) => {
    const key = f.code + '|' + f.subject;
    const c = checkFor(f.code);
    const open = ui.open.has(key);
    return h('li', { class: `finding ${f.level}` },
      h('button', { class: 'frow', 'aria-expanded': String(open), onclick: () => { if (open) ui.open.delete(key); else ui.open.add(key); findingsPage(); } },
        level(f.level), h('span', { class: 'ftitle' }, f.title), h('span', { class: 'fsub mono' }, f.subject),
        h('span', { class: 'fcount' }, `×${num(f.count)}`), h('span', { class: 'fwhen mono' }, clock(f.last))),
      open ? h('div', { class: 'fbody' },
        h('p', {}, h('span', { class: 'muted' }, `${f.kind} `), subjectOf(f)), h('p', {}, f.detail),
        f.hosts && f.hosts.length ? h('p', {}, h('span', { class: 'muted' }, 'Addresses: '), chips(f.hosts, 'mono')) : null,
        h('p', { class: 'muted' }, c.why),
        h('p', {}, h('b', {}, 'What to do. '), c.fix),
        h('p', { class: 'muted small' }, `Code ${f.code} · first ${clock(f.first)}, last ${clock(f.last)}`)) : null);
  });
  show(head('Findings', 'Attacks and publishes the policy forbids first, then what is risky or broken, then things worth knowing. Open one for what it means.'),
    h('div', { class: 'toolbar' }, seg([['', `All ${num(v.findings.length)}`], ['bad', `Serious ${num(counts.bad)}`], ['warn', `Warnings ${num(counts.warn)}`], ['info', `Notes ${num(counts.info)}`]],
      ui.level, (k) => { ui.level = k; findingsPage(); })),
    items.length ? h('ul', { class: 'findings' }, items) : h('p', { class: 'muted' }, 'No findings at this level.'));
}

// --- Policy ---------------------------------------------------------------------------------
async function copyText(btn, text) {
  try {
    await navigator.clipboard.writeText(text);
    btn.textContent = 'Copied';
  } catch {
    btn.textContent = 'Copy failed';
  }
  setTimeout(() => { btn.textContent = 'Copy'; }, 1500);
}

function prefixes(list) { return chips(list, 'mono', 6); }

async function policyPage() {
  setNav('policy');
  const pv = await api('/api/policy');
  const c = current();
  const p = pv.policy;
  const inForce = p ? h('section', {},
    h('h2', {}, `In force: ${p.source}`),
    h('div', { class: 'cols-2' },
      kv([
        ['Networks', p.networks.length ? prefixes(p.networks) : 'taken from the capture'],
        ['Brokers', p.brokers.length ? prefixes(p.brokers) : 'any'],
        ['Anonymous', p.anonymous || 'flagged (default)'],
        ['Passwords without TLS', p.plaintextAuth || 'flagged (default)'],
        ['TLS ports', (p.tlsPorts.length ? p.tlsPorts : [8883]).join(', ')],
        ['Most publishes a second', String(p.maxRate || 50)],
        ['Largest payload', size(p.maxPayload || 256 << 10)],
      ]),
      h('div', {},
        h('h3', {}, 'Writers'),
        p.writers.length ? h('ul', { class: 'rules' }, p.writers.map((w) => h('li', {}, mono(w.filter), h('span', { class: 'arrow' }, '←'), prefixes(w.prefixes)))) : h('p', { class: 'muted' }, 'None: anyone may publish anywhere.'),
        h('h3', {}, 'Retained'),
        p.retain.length ? chips(p.retain, 'mono') : h('p', { class: 'muted' }, 'Not limited.'))))
    : h('section', {}, h('h2', {}, 'No policy'), h('p', { class: 'muted' }, 'Without a policy hivemoth cannot tell who may write where: it still flags guessing, takeovers, passwords in the clear, floods and payloads over 256 KB. Start it with -policy, or draft one below.'));

  const area = h('textarea', { rows: 9, spellcheck: 'false', 'aria-label': 'Policy to check', placeholder: 'network 192.0.2.0/24\nbroker 192.0.2.10:1883 192.0.2.10:8883\nwriter cmd/# 192.0.2.20/32\nwriter site/# 192.0.2.0/24\nretain site/+/+/status\nmax-rate 40\nmax-payload 128KiB' });
  area.value = state.checkText;
  const out = h('p', { class: 'status-line' });
  const showResult = () => {
    const r = state.checkResult;
    if (!r) return;
    out.className = r.ok ? 'status-line ok-text' : 'status-line bad-text';
    out.textContent = r.ok ? `Reads fine: ${plural(r.policy.networks.length, 'network')}, ${plural(r.policy.brokers.length, 'broker')}, ${plural(r.policy.writers.length, 'writer')}.` : r.error;
  };
  const run = async () => {
    state.checkText = area.value;
    state.checkResult = await api('/api/policy/check', { method: 'POST', body: area.value });
    showResult();
  };
  area.addEventListener('keydown', (e) => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); run(); } });
  showResult();

  let draft = null;
  if (c) {
    const d = await api(`/api/captures/${c.id}/learn`);
    const copy = h('button', { class: 'btn small', onclick: () => copyText(copy, d.text) }, 'Copy');
    draft = h('section', {}, h('div', { class: 'sec-head' }, h('h2', {}, `Drafted from ${c.name}`),
      h('div', {}, copy, ' ', h('button', { class: 'btn small', onclick: () => { area.value = d.text; state.checkText = d.text; area.focus(); } }, 'Edit below'))),
    h('p', { class: 'muted' }, 'The brokers that accepted clients, who wrote under each first level, the retained topics and limits with room to spare. Clients with a serious finding are left out.'),
    h('pre', { class: 'code-block' }, d.text),
    d.skipped.length ? h('details', {}, h('summary', {}, `Left out ${plural(d.skipped.length, 'item')}`),
      h('ul', { class: 'plain' }, d.skipped.map((x) => h('li', {}, mono(x.what), h('span', { class: 'muted' }, ` · ${x.why}`))))) : null);
  }
  show(head('Policy', 'The local networks, the brokers clients may use, who may write under which topics, what may be retained and how fast.'),
    inForce, draft,
    h('section', {}, h('h2', {}, 'Check a policy'), area, h('div', { class: 'row' }, h('button', { class: 'btn primary', onclick: run }, 'Check'), h('span', { class: 'muted small' }, 'Ctrl+Enter')), out));
}

// --- Captures --------------------------------------------------------------------------------
async function capturesPage() {
  setNav('captures');
  const statusLine = h('p', { class: 'status-line' });
  const input = h('input', { type: 'file', accept: '.pcap,.pcapng,.cap', hidden: true });
  const drop = h('div', { class: 'drop' },
    h('strong', {}, 'Drop a pcap or pcapng here'),
    h('span', { class: 'muted' }, 'or ', h('button', { class: 'linkish', onclick: () => input.click() }, 'choose one'), '. MQTT needs whole packets, so capture with the full snap length. The file is read in memory; nothing leaves this machine.'));
  const upload = async (file) => {
    if (!file) return;
    statusLine.className = 'status-line';
    statusLine.textContent = `Reading ${file.name}…`;
    try {
      const info = await api(`/api/captures?name=${encodeURIComponent(file.name)}`, { method: 'POST', body: file });
      pick(info.id);
      statusLine.textContent = `${info.name}: ${plural(info.frames, 'frame')} (${info.link}).`;
      await refreshCaptures();
      location.hash = '#/overview';
    } catch (e) {
      if (e instanceof Unauthorized) throw e;
      statusLine.className = 'status-line bad-text';
      statusLine.textContent = e.message;
    }
  };
  input.addEventListener('change', () => upload(input.files[0]));
  drop.addEventListener('dragover', (e) => { e.preventDefault(); drop.classList.add('over'); });
  drop.addEventListener('dragleave', () => drop.classList.remove('over'));
  drop.addEventListener('drop', (e) => { e.preventDefault(); drop.classList.remove('over'); upload(e.dataTransfer.files[0]); });

  const rows = state.captures.map((c) => {
    const skipped = Object.values(c.skipped || {}).reduce((a, b) => a + b, 0);
    return h('tr', {},
      td([h('a', { href: '#/overview', onclick: () => pick(c.id) }, c.name), h('div', { class: 'muted small' }, c.source)]),
      td(c.format ? `${c.format} · ${c.link}` : '–'),
      td(num(c.frames), 'num'),
      td(skipped ? h('span', { title: Object.entries(c.skipped).map(([k, n]) => `${k}: ${n}`).join(', ') }, num(skipped)) : '–', 'num'),
      td(c.live ? h('span', { class: 'ok-text' }, 'live') : c.error ? h('span', { class: 'warn-text', title: c.error }, 'stopped early') : h('span', { class: 'muted' }, 'read')),
      td(h('div', { class: 'actions' }, ['markdown', 'json', 'table'].map((f) => h('a', { class: 'btn small', href: withToken(`/api/captures/${c.id}/report?format=${f}`) }, f === 'table' ? 'text' : f)))));
  });
  show(head('Captures', 'Files this panel has read. Frames that are not TCP are counted and skipped. Reports carry the summary, the topics, the clients, the brokers and every finding.'),
    table([{ label: 'Name' }, { label: 'Format' }, { label: 'Frames', num: true }, { label: 'Skipped', num: true }, { label: 'State' }, { label: 'Report' }], rows),
    h('section', {}, h('h2', {}, 'Add a capture'),
      state.meta && state.meta.uploads ? [drop, input, statusLine] : h('p', { class: 'muted' }, 'Uploads are turned off for this panel (-max-upload 0). Start it with the files instead.')));
}

// --- About -----------------------------------------------------------------------------------
async function aboutPage() {
  setNav('about');
  const m = state.meta || {};
  const all = await checks();
  show(head('About', `hivemoth ${m.version || ''} · ${m.mode || ''} mode`),
    h('div', { class: 'prose' },
      h('p', {}, 'hivemoth reads MQTT out of packet captures. It puts each TCP stream back together, parses every control packet of MQTT 3.1, 3.1.1 and 5.0, and follows the sessions from CONNECT to the end: who connected with which identifier and user name, what they subscribed to, what they published where, and how it ended. It never sends a packet and never connects to a broker.'),
      h('h2', {}, 'The hive'),
      h('p', {}, 'Each cell of the honeycomb is one topic, each comb a first level of the topic tree. A darker cell carries more messages a second, a ring marks a topic with a retained message, and red marks a serious finding such as a publish the policy does not allow.'),
      h('h2', {}, 'Policy'),
      h('p', {}, 'A policy names the local networks, the brokers clients may use, which addresses may publish under which topic filters, what may be retained, whether anonymous sessions and passwords without TLS are allowed, and how fast and how large publishes may be. ', h('code', {}, 'hivemoth learn'), ' drafts one from a capture.'),
      h('h2', {}, 'What it checks'),
      h('table', { class: 'checks' }, h('tbody', {}, all.map((c) => h('tr', {}, h('th', {}, level(c.level)), h('td', {}, h('strong', {}, c.title), h('span', { class: 'code' }, c.code), c.policy ? h('span', { class: 'code' }, 'policy') : null, h('p', {}, c.why)))))),
      h('h2', {}, 'Privacy'),
      h('p', {}, 'A capture holds user names, passwords sent in the clear and every payload. hivemoth never shows a password, keeps only the first bytes of a few messages a topic, and keeps everything in this process. The panel listens on loopback unless started with ', h('code', {}, '-listen-any'), ', which needs a token.')));
}

// --- token prompt -----------------------------------------------------------------------------
function askToken() {
  const input = h('input', { type: 'password', placeholder: 'token', 'aria-label': 'API token' });
  const form = h('form', { class: 'token-form', onsubmit: (e) => { e.preventDefault(); state.token = input.value; sessionStorage.setItem('hivemoth.token', state.token); boot(); } },
    input, h('button', { class: 'btn primary', type: 'submit' }, 'Open'));
  show(head('Token needed', 'This panel was started with a token. Paste it to continue.'), form);
  input.focus();
}

// --- picker and navigation ---------------------------------------------------------------------
function pick(id) {
  state.cid = id;
  sessionStorage.setItem('hivemoth.capture', id);
  renderPicker();
}

function renderPicker() {
  const sel = $('#capture-pick');
  sel.replaceChildren(...(state.captures.length
    ? state.captures.map((c) => h('option', { value: c.id, selected: c.id === state.cid }, `${c.name}${c.live ? ' · live' : ''}`))
    : [h('option', { value: '' }, 'no capture')]));
}

$('#capture-pick').addEventListener('change', (e) => { pick(e.target.value); route(); });

function setNav(name) {
  for (const a of document.querySelectorAll('.rail nav a')) {
    if (a.dataset.page === name) a.setAttribute('aria-current', 'page');
    else a.removeAttribute('aria-current');
  }
}

let busy = false;
let again = false;

async function route(keep) {
  if (busy) { again = true; return; }
  busy = true;
  const [path, query] = (location.hash || '#/overview').split('?');
  const [, name, ...rest] = path.split('/');
  const arg = decodeURIComponent(rest.join('/'));
  const y = keep ? window.scrollY : 0;
  try {
    switch (name) {
      case 'topics': await topicsPage(); break;
      case 'topic': await topicPage(arg); break;
      case 'clients': await clientsPage(); break;
      case 'client': await clientPage(arg); break;
      case 'brokers': await brokersPage(); break;
      case 'broker': await brokerPage(arg); break;
      case 'sessions': await sessionsPage(); break;
      case 'session': await sessionPage(arg); break;
      case 'findings': await findingsPage(keep ? '' : query); break;
      case 'policy': await policyPage(); break;
      case 'captures': await capturesPage(); break;
      case 'about': await aboutPage(); break;
      default: await overviewPage();
    }
    if (keep) window.scrollTo(0, y);
  } catch (e) {
    if (e instanceof Unauthorized) askToken();
    else show(head('Something went wrong', e.message));
  } finally {
    busy = false;
    if (again) { again = false; route(true); }
  }
}

window.addEventListener('hashchange', () => { route(); page.focus({ preventScroll: true }); window.scrollTo(0, 0); });

async function refreshCaptures() {
  state.captures = await api('/api/captures');
  if (!current() && state.captures.length) state.cid = state.captures[0].id;
  renderPicker();
}

let lastRefresh = 0;
let pending = null;

function onCaptures(list) {
  const before = current();
  state.captures = list;
  if (!current() && list.length) state.cid = list[0].id;
  renderPicker();
  const now = current();
  if (!now || (before && before.version === now.version && before.id === now.id)) return;
  // Redraw at most every two seconds while a capture grows, and never
  // under someone typing.
  clearTimeout(pending);
  const wait = Math.max(0, 2000 - (Date.now() - lastRefresh));
  pending = setTimeout(() => {
    const name = (location.hash || '').split('/')[1];
    const active = document.activeElement;
    if (name === 'about' || name === 'policy' || (active && (active.tagName === 'INPUT' || active.tagName === 'TEXTAREA'))) return;
    lastRefresh = Date.now();
    route(true);
  }, wait);
}

function stream() {
  const conn = $('#conn');
  const es = new EventSource(withToken('/api/stream'));
  es.addEventListener('hello', (e) => { conn.className = 'conn on'; conn.title = 'connected'; onCaptures(JSON.parse(e.data)); });
  es.addEventListener('captures', (e) => onCaptures(JSON.parse(e.data)));
  es.onerror = () => { conn.className = 'conn off'; conn.title = 'reconnecting'; };
}

async function boot() {
  const params = new URLSearchParams(location.search);
  state.token = params.get('token') || sessionStorage.getItem('hivemoth.token') || state.token;
  if (params.get('token')) {
    sessionStorage.setItem('hivemoth.token', state.token);
    history.replaceState(null, '', location.pathname + location.hash);
  }
  try {
    state.meta = await api('/api/meta');
    state.policy = (await api('/api/policy')).policy;
  } catch (e) {
    if (e instanceof Unauthorized) return askToken();
    show(head('Cannot reach hivemoth', e.message));
    return;
  }
  state.captures = state.meta.captures;
  if (!current() && state.captures.length) state.cid = state.captures[0].id;
  renderPicker();
  stream();
  route();
}

boot();
