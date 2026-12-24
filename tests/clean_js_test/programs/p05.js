const prefix = 'item';
let counter = 0;
const sym = Symbol('tag');
function nextKey() {
    counter += 1;
    console.log('nextKey', counter);
    return prefix + counter;
}
const bag = {
    [nextKey()]: nextKey(),
    [nextKey()]: counter,
    [sym]: 'hidden',
    [`${prefix}-t`]: 3,
    [1 + 2]: 'three',
    [nextKey.length]: 'zero',
    ['lit']: 'literal',
    ['__proto__']: 'own'
};
console.log(JSON.stringify(bag));
console.log(bag[sym], Object.keys(bag).join(';'));
console.log(Object.getOwnPropertyNames(bag).length, Object.getPrototypeOf(bag) === Object.prototype);
const proto = { __proto__: { inherited: 'yes' }, own: 1 };
console.log(proto.inherited, Object.keys(proto).join());
const x = 5, y = 6;
const short = { x, y, sum() { return this.x + this.y; }, 'quoted method'() { return 'q'; } };
console.log(short.sum(), short['quoted method'](), JSON.stringify(short));
const arr = [];
arr[nextKey()] = 'by key';
arr[0] = 'by index';
console.log(arr.length, Object.keys(arr).join());
