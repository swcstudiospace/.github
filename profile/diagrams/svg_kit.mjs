// Zero-dependency SVG kit for the USSR Toolkit profile diagrams.
// Labels are width-checked and cards are margin- and overlap-checked at build
// time, so a layout defect fails the generator instead of shipping.
export const W = 1000;
export const M = 24;
export const FONT = "-apple-system,'Segoe UI',Helvetica,Arial,sans-serif";
const INK = '#1F2937';
const MUTE = '#6B7280';
export const TONES = {
  green: { fill: '#ECFDF5', stroke: '#6EE7B7', bar: '#10B981', ink: '#065F46' },
  sky: { fill: '#F0F9FF', stroke: '#7DD3FC', bar: '#0EA5E9', ink: '#075985' },
  indigo: { fill: '#EEF2FF', stroke: '#A5B4FC', bar: '#6366F1', ink: '#3730A3' },
  amber: { fill: '#FFFBEB', stroke: '#FCD34D', bar: '#F59E0B', ink: '#92400E' },
  rose: { fill: '#FFF1F2', stroke: '#FDA4AF', bar: '#F43F5E', ink: '#9F1239' },
  slate: { fill: '#F8FAFC', stroke: '#CBD5E1', bar: '#64748B', ink: '#1F2937' },
  white: { fill: '#FFFFFF', stroke: '#D1D5DB', bar: '#9CA3AF', ink: '#1F2937' },
};
const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const r = (v) => Math.round(v * 10) / 10;
// Conservative advance-width estimate for Segoe/Helvetica-class sans fonts.
const textW = (s, size, bold) => [...String(s)].length * size * (bold ? 0.6 : 0.54);
const EPS = 0.5;

export class Doc {
  constructor(file, h, title, sub, foot) {
    Object.assign(this, { file, h, title, sub, foot, body: [], errs: [], tones: new Set(), boxes: [] });
    this.fit('title', title, 20, true, W - 2 * M - 150);
    this.fit('subtitle', sub, 12, false, W - 2 * M);
    this.fit('footer', foot, 10.5, false, W - 2 * M - 150);
  }
  fit(where, s, size, bold, max) {
    const w = textW(s, size, bold);
    if (w > max) this.errs.push(`${this.file}: ${where} "${s}" ~${Math.round(w)}px > ${Math.round(max)}px`);
  }
  tone(name) {
    this.tones.add(name);
    return TONES[name];
  }
  text(x, y, s, o = {}) {
    const { size = 12, bold = false, fill = INK, anchor = 'start', halo = false } = o;
    this.body.push(`<text x="${r(x)}" y="${r(y)}" font-size="${size}"${bold ? ' font-weight="700"' : ''} fill="${fill}"${anchor === 'start' ? '' : ` text-anchor="${anchor}"`}${halo ? ' stroke="#FFFFFF" stroke-width="4" stroke-linejoin="round" paint-order="stroke"' : ''}>${esc(s)}</text>`);
  }
  frame(x, y, w, h, label, tone = 'green') {
    const T = this.tone(tone);
    this.fit('frame label', label, 11, true, w - 36);
    this.body.push(`<rect x="${x}" y="${y}" width="${w}" height="${h}" rx="16" fill="${T.fill}" fill-opacity="0.35" stroke="${T.bar}" stroke-width="1.2" stroke-dasharray="8 5"/>`);
    this.text(x + 18, y + 22, label, { size: 11, bold: true, fill: T.ink });
  }
  card(x, y, w, h, o = {}) {
    const { title = '', lines = [], tone = 'white', dashed = false, compact = false } = o;
    const T = this.tone(tone);
    const ts = compact ? 13 : 14.5;
    if (x < M - EPS || x + w > W - M + EPS || y < 0 || y + h > this.h - 30) this.errs.push(`${this.file}: card "${title}" outside drawable area`);
    for (const b of this.boxes) {
      if (x < b.x + b.w && b.x < x + w && y < b.y + b.h && b.y < y + h) this.errs.push(`${this.file}: "${title}" overlaps "${b.t}"`);
    }
    this.boxes.push({ x, y, w, h, t: title });
    this.fit(`title of "${title}"`, title, ts, true, w - 30);
    if (h < 44 + 16 * (lines.length - 1) + 8) this.errs.push(`${this.file}: "${title}" too short for ${lines.length} lines`);
    for (const l of lines) this.fit(`line of "${title}"`, l, 11.5, false, w - 30);
    this.body.push(`<rect x="${r(x)}" y="${r(y)}" width="${r(w)}" height="${h}" rx="10" fill="${T.fill}" stroke="${T.stroke}" stroke-width="1.4"${dashed ? ' stroke-dasharray="6 4"' : ''} filter="url(#sh)"/>`);
    this.body.push(`<rect x="${r(x + 1)}" y="${r(y + 10)}" width="4" height="${h - 20}" rx="2" fill="${T.bar}"/>`);
    this.text(x + 18, y + 24, title, { size: ts, bold: true, fill: T.ink });
    lines.forEach((l, i) => this.text(x + 18, y + 44 + i * 16, l, { size: 11.5, fill: MUTE }));
    return { x, y, w, h, l: [x, y + h / 2], r: [x + w, y + h / 2], t: [x + w / 2, y], b: [x + w / 2, y + h] };
  }
  link(pts, o = {}) {
    const { tone = 'slate', label, lx, ly, dashed = false, both = false } = o;
    const T = this.tone(tone);
    let d = `M${r(pts[0][0])},${r(pts[0][1])}`;
    for (let i = 1; i < pts.length - 1; i++) {
      const [x0, y0] = pts[i - 1];
      const [x1, y1] = pts[i];
      const [x2, y2] = pts[i + 1];
      const l1 = Math.hypot(x1 - x0, y1 - y0);
      const l2 = Math.hypot(x2 - x1, y2 - y1);
      const k = Math.min(8, l1 / 2, l2 / 2);
      d += ` L${r(x1 - ((x1 - x0) / l1) * k)},${r(y1 - ((y1 - y0) / l1) * k)} Q${r(x1)},${r(y1)} ${r(x1 + ((x2 - x1) / l2) * k)},${r(y1 + ((y2 - y1) / l2) * k)}`;
    }
    const e = pts[pts.length - 1];
    d += ` L${r(e[0])},${r(e[1])}`;
    this.body.push(`<path d="${d}" fill="none" stroke="${T.bar}" stroke-width="1.8"${dashed ? ' stroke-dasharray="5 4"' : ''} marker-end="url(#a-${tone})"${both ? ` marker-start="url(#a-${tone})"` : ''}/>`);
    if (label) this.text(lx ?? (pts[0][0] + e[0]) / 2, ly ?? (pts[0][1] + e[1]) / 2 - 6, label, { size: 11, fill: T.ink, anchor: lx === undefined ? 'middle' : 'start', halo: true });
  }
  render() {
    const markers = [...this.tones].map((t) => `<marker id="a-${t}" markerWidth="9" markerHeight="9" refX="7.5" refY="3.5" orient="auto-start-reverse" markerUnits="userSpaceOnUse"><path d="M0,0 L8,3.5 L0,7 Z" fill="${TONES[t].bar}"/></marker>`);
    const head = [
      `<rect width="${W}" height="${this.h}" fill="#FFFFFF"/>`,
      `<rect width="${W}" height="78" fill="url(#hd)"/>`,
      `<rect y="78" width="${W}" height="3" fill="url(#ac)"/>`,
      `<text x="${M}" y="42" font-size="20" font-weight="700" fill="${INK}">${esc(this.title)}</text>`,
      `<text x="${M}" y="64" font-size="12" fill="${MUTE}">${esc(this.sub)}</text>`,
      `<rect x="${W - M - 118}" y="22" width="118" height="24" rx="12" fill="#FFFFFF" stroke="#6EE7B7"/>`,
      `<text x="${W - M - 59}" y="38" font-size="11" font-weight="700" fill="#065F46" text-anchor="middle">USSR TOOLKIT</text>`,
    ];
    const foot = [
      `<line x1="${M}" y1="${this.h - 30}" x2="${W - M}" y2="${this.h - 30}" stroke="#E5E7EB"/>`,
      `<text x="${M}" y="${this.h - 12}" font-size="10.5" fill="${MUTE}">${esc(this.foot)}</text>`,
      `<text x="${W - M}" y="${this.h - 12}" font-size="10.5" fill="#9CA3AF" text-anchor="end">make_diagrams.mjs</text>`,
    ];
    return [
      `<svg xmlns="http://www.w3.org/2000/svg" width="${W}" height="${this.h}" viewBox="0 0 ${W} ${this.h}" font-family="${FONT}" role="img" aria-labelledby="t d">`,
      `<title id="t">${esc(this.title)}</title>`,
      `<desc id="d">${esc(this.sub)}</desc>`,
      '<defs>',
      '<linearGradient id="hd" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="#ECFDF5"/><stop offset="1" stop-color="#F0FDFA"/></linearGradient>',
      '<linearGradient id="ac" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="#10B981"/><stop offset="1" stop-color="#0EA5E9"/></linearGradient>',
      '<filter id="sh" x="-4%" y="-6%" width="108%" height="118%"><feDropShadow dx="0" dy="1" stdDeviation="1.6" flood-color="#0F172A" flood-opacity="0.10"/></filter>',
      ...markers,
      '</defs>',
      ...head,
      ...this.body,
      ...foot,
      '</svg>',
    ].join('\n') + '\n';
  }
}

export function cols(count, x0, x1, gap) {
  const w = (x1 - x0 - (count - 1) * gap) / count;
  return Array.from({ length: count }, (_, i) => [x0 + i * (w + gap), w]);
}

export function flow(d, y, h, items, o = {}) {
  const { x0 = M, x1 = W - M, gap = 22, arrows = true } = o;
  const cards = cols(items.length, x0, x1, gap).map(([x, w], i) => d.card(x, y, w, h, items[i]));
  if (arrows) for (let i = 0; i < cards.length - 1; i++) d.link([cards[i].r, cards[i + 1].l]);
  return cards;
}

// Dependency-free well-formedness check: balanced tags, no stray angle brackets.
export function wellFormed(svg) {
  const tag = /<(\/?)([A-Za-z][\w:-]*)((?:\s+[\w:-]+="[^"]*")*)\s*(\/?)>/g;
  const stack = [];
  for (const [, close, name, , selfClose] of svg.matchAll(tag)) {
    if (selfClose) continue;
    if (close) {
      if (stack.pop() !== name) return `unbalanced </${name}>`;
    } else stack.push(name);
  }
  if (stack.length) return `unclosed <${stack.pop()}>`;
  if (/[<>]/.test(svg.replace(tag, ''))) return 'stray angle bracket';
  return null;
}
