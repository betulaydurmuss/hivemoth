// Drawings of the panel: the honeycomb of topics, the ladder of packets
// in a session, the lanes of activity over the capture and a small bar
// series. Everything is SVG built with DOM calls; colours come from
// classes in styles.css.

const NS = 'http://www.w3.org/2000/svg';

export function s(tag, attrs, ...kids) {
  const el = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v);
  }
  for (const k of kids.flat(Infinity)) {
    if (k == null || k === false) continue;
    el.append(k instanceof Node ? k : document.createTextNode(String(k)));
  }
  return el;
}

const r1 = (n) => Math.round(n * 10) / 10;
const ms = (iso) => (iso && !iso.startsWith('0001') ? Date.parse(iso) : 0);

function hover(el, text) {
  el.prepend(s('title', {}, text));
  return el;
}

function hexPath(cx, cy, r) {
  const pts = [];
  for (let i = 0; i < 6; i++) {
    const a = (Math.PI / 3) * i - Math.PI / 2;
    pts.push(`${r1(cx + r * Math.cos(a))},${r1(cy + r * Math.sin(a))}`);
  }
  return `M${pts.join('L')}Z`;
}

// heat puts a rate into one of five shades, on a log scale against the
// busiest topic so that a quiet topic still shows next to a loud one.
function heat(rate, max) {
  if (!(rate > 0) || !(max > 0)) return 0;
  const f = Math.log1p(rate) / Math.log1p(max);
  return Math.min(4, Math.max(1, Math.ceil(f * 4)));
}

// honeycomb draws one cell for each topic, one comb for each first
// level of the topic tree. Shade is the rate, a ring marks a retained
// message, red a serious finding and an amber edge a warning.
export function honeycomb(topics, href, opts) {
  const o = opts || {};
  const r = o.r || 15;
  const w = Math.sqrt(3) * r;
  const cols = o.cols || 26;
  const left = 104;
  const groups = new Map();
  for (const t of topics) {
    const first = t.name.startsWith('/') ? '/' : t.name.split('/')[0];
    if (!groups.has(first)) groups.set(first, []);
    groups.get(first).push(t);
  }
  const max = Math.max(0, ...topics.map((t) => t.rate));
  const kids = [];
  let y = r + 4;
  for (const [name, list] of [...groups.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    list.sort((a, b) => a.name.localeCompare(b.name));
    kids.push(s('text', { x: 0, y: y + 4, class: 'comb-label' }, name.length > 14 ? name.slice(0, 13) + '…' : name));
    list.forEach((t, i) => {
      const row = Math.floor(i / cols);
      const col = i % cols;
      const cx = left + col * w + (row % 2 ? w / 2 : 0);
      const cy = y + row * r * 1.5;
      const cls = ['cell', `h${heat(t.rate, max)}`, t.worst === 'bad' ? 'bad' : '', t.worst === 'warn' ? 'warn' : ''].join(' ').trim();
      const g = s('a', { href: href(t.name), class: 'cell-link' },
        s('path', { d: hexPath(cx, cy, r - 1.2), class: cls }),
        t.retained ? s('circle', { cx: r1(cx), cy: r1(cy), r: r1(r * 0.38), class: 'ret' }) : null);
      kids.push(hover(g, `${t.name}\n${t.rate.toFixed(2)} a second, ${t.published} published${t.retained ? `, ${t.retained} retained` : ''}${t.worst ? `\n${t.worst === 'bad' ? 'serious finding' : t.worst === 'warn' ? 'warning' : 'note'}` : ''}`));
    });
    const rows = Math.ceil(list.length / cols);
    y += rows * r * 1.5 + r * 1.2;
  }
  const width = left + cols * w + w / 2 + 2;
  return s('svg', { viewBox: `0 0 ${r1(width)} ${r1(y)}`, class: 'honeycomb', role: 'img', 'aria-label': `${topics.length} topics in ${groups.size} groups` }, kids);
}

