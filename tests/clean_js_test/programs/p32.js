const data = {
    'name': 'pkg',
    'version': '1.0.0',
    'list': [1, 'two', null, true, { 'deep': [] }],
    'skip': undefined,
    'fn': function () {},
    'num': -1.5e-9,
    'text': 'q"uo\\te\n\u0001\ud800'
};
const text = JSON.stringify(data);
console.log(text);
console.log(JSON.stringify(data, null, 2));
console.log(JSON.stringify(data, ['name', 'list', 'deep'], '\t'));
const back = JSON.parse(text, (k, val) => (typeof val === 'number' ? val * 2 : val));
console.log(back.list[0], back.num, back.text.length, 'skip' in back);
console.log(JSON.stringify({ toJSON: () => ({ replaced: true }) }));
console.log(JSON.stringify([undefined, () => 1, NaN, Infinity]));
console.log(JSON.stringify('é€😀'), JSON.stringify({ a: 1 }, (k, val) => (k === 'a' ? 'A' : val)));
try {
    JSON.parse('{bad}');
} catch (e) {
    console.log(e.constructor.name);
}
const embedded = '{"cmd":"ec' + 'ho","args":["a","b"]}';
console.log(JSON.parse(embedded).cmd, JSON.parse(embedded)['args'].join());
