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

// ladder draws the packets of a session as rungs between the client on
// the left and the broker on the right.
export function ladder(events, opts) {
  const o = opts || {};
  const width = 640;
  const step = 24;
  const lx = 150;
  const rx = 470;
  const t0 = events.length ? ms(events[0].at) : 0;
  const height = events.length * step + 40;
  const kids = [
    s('text', { x: lx, y: 14, class: 'lad-end', 'text-anchor': 'middle' }, o.left || 'client'),
    s('text', { x: rx, y: 14, class: 'lad-end', 'text-anchor': 'middle' }, o.right || 'broker'),
    s('line', { x1: lx, y1: 22, x2: lx, y2: height - 6, class: 'lad-pole' }),
    s('line', { x1: rx, y1: 22, x2: rx, y2: height - 6, class: 'lad-pole' }),
  ];
  events.forEach((e, i) => {
    const y = 36 + i * step;
    const up = e.from === 'client';
    const [a, b] = up ? [lx, rx] : [rx, lx];
    const dir = up ? 1 : -1;
    const cls = `rung ${up ? 'up' : 'down'}${e.note ? ' noted' : ''}`;
    const label = e.type + (e.topic ? ` ${e.topic}` : '') + (e.qos ? ` q${e.qos}` : '') + (e.retain ? ' r' : '');
    const g = s('g', { class: cls },
      s('text', { x: 0, y: y + 4, class: 'lad-time' }, `+${((ms(e.at) - t0) / 1000).toFixed(2)} s`),
      s('line', { x1: a, y1: y, x2: b - dir * 6, y2: y }),
      s('path', { d: `M${b},${y}l${-dir * 7},-4v8z` }),
      s('text', { x: (lx + rx) / 2, y: y - 5, 'text-anchor': 'middle', class: 'lad-label' }, label.length > 46 ? label.slice(0, 45) + '…' : label),
      e.note ? s('text', { x: rx + 12, y: y + 4, class: 'lad-note' }, e.note.length > 22 ? e.note.slice(0, 21) + '…' : e.note) : null);
    kids.push(hover(g, `${e.type} from the ${e.from}, ${e.size} bytes${e.topic ? `\n${e.topic}` : ''}${e.id ? `\npacket id ${e.id}` : ''}${e.note ? `\n${e.note}` : ''}`));
  });
  return s('svg', { viewBox: `0 0 ${width} ${height}`, class: 'ladder', role: 'img', 'aria-label': `${events.length} packets` }, kids);
}

// lanes draws the capture as rows of bars sharing one time axis: one
// row for each kind of count in the activity.
export function lanes(act, rows) {
  const width = 760;
  const lane = 38;
  const left = 92;
  const n = Math.max(1, ...rows.map((r) => (act[r.key] || []).length));
  const bw = (width - left) / n;
  const kids = [];
  rows.forEach((r, i) => {
    const list = act[r.key] || [];
    const max = Math.max(1, ...list);
    const top = i * (lane + 10);
    kids.push(s('text', { x: 0, y: top + lane / 2 + 4, class: 'lane-label' }, r.label));
    kids.push(s('line', { x1: left, y1: top + lane, x2: width, y2: top + lane, class: 'lane-base' }));
    list.forEach((v, j) => {
      if (!v) return;
      const hgt = Math.max(1.5, (v / max) * (lane - 4));
      kids.push(hover(s('rect', { x: r1(left + j * bw + 0.5), y: r1(top + lane - hgt), width: r1(Math.max(1, bw - 1)), height: r1(hgt), class: `lane-bar ${r.cls || ''}` }),
        `${r.label}: ${v} in ${act.step} s from +${Math.round(j * act.step)} s`));
    });
    kids.push(s('text', { x: width, y: top + 9, 'text-anchor': 'end', class: 'lane-max' }, `max ${max}`));
  });
  const height = rows.length * (lane + 10) + 14;
  const total = n * act.step;
  for (let k = 0; k <= 4; k++) {
    const x = left + ((width - left) * k) / 4;
    kids.push(s('text', { x: r1(x), y: height - 2, 'text-anchor': k === 0 ? 'start' : k === 4 ? 'end' : 'middle', class: 'lane-axis' }, `+${Math.round((total * k) / 4)} s`));
  }
  return s('svg', { viewBox: `0 0 ${width} ${height}`, class: 'lanes', role: 'img', 'aria-label': 'Activity over the capture' }, kids);
}

// bars draws a series of counts as a small strip.
export function bars(series, label) {
  const counts = series.counts || [];
  const width = 1000;
  const height = 90;
  const max = Math.max(1, ...counts);
  const bw = width / Math.max(1, counts.length);
  return s('svg', { viewBox: `0 0 ${width} ${height + 14}`, class: 'bars', role: 'img', 'aria-label': label },
    s('line', { x1: 0, y1: height, x2: width, y2: height, class: 'lane-base' }),
    counts.map((v, j) => (v ? hover(s('rect', { x: r1(j * bw + 0.5), y: r1(height - (v / max) * (height - 4)), width: r1(Math.max(1, bw - 1)), height: r1((v / max) * (height - 4)), class: 'lane-bar' }),
      `${v} from +${Math.round(j * series.step)} s`) : null)),
    s('text', { x: 0, y: height + 12, class: 'lane-axis' }, '+0 s'),
    s('text', { x: width, y: height + 12, class: 'lane-axis', 'text-anchor': 'end' }, `+${Math.round(counts.length * series.step)} s · max ${max} a step`));
}

// qosBar shows how the messages of a topic split across QoS 0, 1 and 2.
export function qosBar(qos) {
  const total = qos[0] + qos[1] + qos[2];
  if (!total) return s('svg', { viewBox: '0 0 60 8', class: 'qosbar' });
  let x = 0;
  return s('svg', { viewBox: '0 0 60 8', class: 'qosbar', role: 'img', 'aria-label': `QoS ${qos.join(' / ')}` },
    qos.map((n, i) => {
      if (!n) return null;
      const w = (n / total) * 60;
      const el = hover(s('rect', { x: r1(x), y: 0, width: r1(w), height: 8, class: `q${i}` }), `QoS ${i}: ${n}`);
      x += w;
      return el;
    }));
}
