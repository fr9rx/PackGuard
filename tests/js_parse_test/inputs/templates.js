const esc = (s) => s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

function html(strings, ...values) {
  return strings.reduce((out, part, i) => out + part + (i < values.length ? esc(String(values[i])) : ''), '');
}

export function render(items) {
  return html`<ul>
    ${items.map((it) => `<li class="${it.done ? 'done' : ''}">${it.title} ${`(${it.tags.join(`, `)})`}</li>`).join('\n')}
  </ul>`;
}

export const raw = String.raw`C:\new\table \u{ not an escape`;
export const nested = `a${`b${`c${1 + 2}d`}e`}f ${{ x: '}' }.x} ${/}/.source}`;
