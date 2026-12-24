const date = /(\d{4})-(\d{2})-(\d{2})/;
const words = /\b\w+\b/g;
const named = /(?<key>[a-z_]+)\s*=\s*(?<value>"[^"]*"|'[^']*'|\S+)/gi;
const tricky = /[/\]'"`]+/g;
console.log('on 2024-03-09 ok'.match(date).slice(1).join('.'));
console.log('the quick, brown fox'.match(words).join('_'));
for (const m of 'a = 1 B="two words" c_d=\'x\''.matchAll(named)) {
    console.log(m.groups.key, m.groups.value);
}
console.log('a/b]c\'d"e`f'.replace(tricky, '-'));
console.log('aaa'.replace(/a/, '$&$&'), 'abc'.replace(/(b)/, "[$1$$$`$']"));
console.log('x1y22z333'.split(/(\d+)/).join(' '));
console.log(date.test('1999-12-31'), date.source, words.flags);
const sticky = /o/y;
sticky.lastIndex = 1;
console.log(sticky.test('foo'), sticky.lastIndex, sticky.test('foo'), sticky.test('foo'));
const built = new RegExp('\\d+' + '\\.' + '\\d+', 'g');
console.log('pi 3.14 e 2.71'.match(built).join(), built.source);
console.log('CamelCaseName'.replace(/[A-Z]/g, (c, i) => (i ? '_' : '') + c.toLowerCase()));
console.log(/\u{1F600}/u.test('😀'), /^.$/.test('😀'), /^.$/u.test('😀'), /a.b/s.test('a\nb'));
const a = 10, b = 2, g = 1;
console.log(a /b/ g, a / b / g);
console.log(/=+$/[Symbol.replace]('abc===', ''));
