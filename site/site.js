// Colors TOML and shell comments, and marks where the reader is in the docs. The pages work without it.
for (const code of document.querySelectorAll('code.toml')) {
  const safe = code.textContent.replace(/&/g, '&amp;').replace(/</g, '&lt;');
  code.innerHTML = safe.split('\n').map((line) => {
    if (/^\s*#/.test(line)) return `<span class="c">${line}</span>`;
    if (/^\s*\[\[?[\w.]+\]\]?/.test(line)) return `<span class="h">${line}</span>`;
    return line.replace(/("[^"]*")|(#.*$)|([\w-]+)(?=\s*=)/g, (all, text, comment, key) =>
      text ? `<span class="s">${text}</span>` : comment ? `<span class="c">${comment}</span>` : `<span class="k">${key}</span>`);
  }).join('\n');
}
for (const code of document.querySelectorAll('code.sh')) {
  const safe = code.textContent.replace(/&/g, '&amp;').replace(/</g, '&lt;');
  code.innerHTML = safe.replace(/(^|\s)(#.*)$/gm, '$1<span class="c">$2</span>');
}
const links = [...document.querySelectorAll('.side a')];
if (links.length) {
  const parts = links.map((a) => document.getElementById(a.hash.slice(1)));
  const mark = () => {
    let at = 0;
    parts.forEach((p, i) => { if (p.getBoundingClientRect().top < 140) at = i; });
    if (innerHeight + scrollY >= document.body.scrollHeight - 4) at = parts.length - 1;
    links.forEach((a, i) => a.classList.toggle('here', i === at));
  };
  addEventListener('scroll', mark, { passive: true });
  mark();
}

// The live graph. It asks once a second, only while somebody can see it, and less often if nobody answers.
const graph = document.querySelector('.graph');
if (graph) {
  const part = (name) => graph.querySelector(`[data-${name}]`);
  const svg = graph.querySelector('svg');
  const say = (text) => { part('said').textContent = text; part('said').hidden = !text; };
  const short = (n) => n.toLocaleString('en', { maximumFractionDigits: n < 10 && n % 1 ? 1 : 0 });
  let rates = [], at = null, seen = false, timer = 0, busy = false, failed = 0, last = 0, still = 0;

  const draw = () => {
    const w = svg.clientWidth, h = svg.clientHeight;
    if (!w || rates.length < 2) { svg.replaceChildren(); return; }
    // The top of the scale is 1, 2 or 5 with zeros.
    const most = Math.max(...rates, 1), ten = 10 ** Math.floor(Math.log10(most));
    const top = [1, 2, 5, 10].map((n) => n * ten).find((n) => n >= most);
    const left = 12 + 7 * short(top).length, bottom = h - 22;
    const x = (i) => w - 8 - (rates.length - 1 - i) * (w - 8 - left) / 59, y = (v) => bottom - v / top * (bottom - 10);
    const line = rates.map((v, i) => `${x(i).toFixed(1)},${y(v).toFixed(1)}`).join(' ');
    let out = '';
    for (const v of [0, top / 2, top]) {
      out += `<line class="grid" x1="${left}" x2="${w - 8}" y1="${y(v)}" y2="${y(v)}"/><text x="${left - 8}" y="${y(v) + 4}" text-anchor="end">${short(v)}</text>`;
    }
    out += `<text x="${left}" y="${h - 4}">1 minute ago</text><text x="${w - 8}" y="${h - 4}" text-anchor="end">now</text>`;
    out += `<polygon class="under" points="${x(0)},${bottom} ${line} ${w - 8},${bottom}"/><polyline class="line" points="${line}"/>`;
    const i = at === null ? rates.length - 1 : Math.min(rates.length - 1, Math.max(0, Math.round(rates.length - 1 - (w - 8 - at) * 59 / (w - 8 - left))));
    if (at !== null) {
      const ago = rates.length - 1 - i, right = x(i) > w - 150;
      out += `<line class="cursor" x1="${x(i)}" x2="${x(i)}" y1="10" y2="${bottom}"/><text class="tip" x="${x(i) + (right ? -10 : 10)}" y="22" text-anchor="${right ? 'end' : 'start'}">${short(rates[i])} a second, ${ago ? `${ago} s ago` : 'now'}</text>`;
    }
    svg.innerHTML = out + `<circle class="dot" cx="${x(i)}" cy="${y(rates[i])}" r="4.5"/>`;
  };
  const down = () => {
    rates = [];
    part('now').textContent = '–';
    part('more').textContent = '';
    say('The live server doesn\u2019t answer right now. Nothing else on this page depends on it.');
    draw();
  };
  const ask = async () => {
    timer = 0;
    if (busy || !seen || document.hidden) return;
    busy = true;
    try {
      const got = await (await fetch(graph.dataset.from, { cache: 'no-store', signal: AbortSignal.timeout(4000) })).json();
      // It may answer while nobody counts any more.
      still = got.at === last ? still + 1 : 0;
      last = got.at;
      if (still > 5) throw new Error('old numbers');
      failed = 0;
      rates = got.rates;
      if (rates.length > 1) {
        const most = Math.max(...rates);
        part('now').textContent = short(rates.at(-1));
        part('more').textContent = `${short(most)} at most in the last minute · ${got.total.toLocaleString('en')} in all since its start`;
        svg.setAttribute('aria-label', `Requests per second over the last minute: ${short(rates.at(-1))} now, ${short(most)} at most`);
        say('');
      }
      draw();
    } catch {
      failed += 1;
      if (failed > 1) down();
    }
    busy = false;
    next();
  };
  const next = () => {
    if (!timer && seen && !document.hidden) timer = setTimeout(ask, Math.min(30000, 1000 * 2 ** Math.max(0, failed - 1)));
  };
  const wake = () => { if (seen && !document.hidden && !timer && !busy) timer = setTimeout(ask, 0); };
  new IntersectionObserver((all) => { seen = all.at(-1).isIntersecting; wake(); }).observe(graph);
  document.addEventListener('visibilitychange', wake);
  new ResizeObserver(draw).observe(svg);
  svg.addEventListener('pointermove', (e) => { at = e.offsetX; draw(); });
  svg.addEventListener('pointerleave', () => { at = null; draw(); });
}
