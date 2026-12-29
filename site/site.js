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
