const key = { id: 1 };
const map = new Map([['a', 1], [key, 'obj'], [NaN, 'nan']]);
map.set('b', 2).set('a', 3);
console.log(map.size, map.get('a'), map.get(key), map.get({ id: 1 }), map.get(NaN));
for (const [k, val] of map) {
    console.log(typeof k, val);
}
console.log(map.delete('a'), map.delete('a'), map.has('b'), [...map.keys()].length);
const set = new Set('mississippi');
console.log([...set].join(''), set.size, set.has('s'), set.has('x'));
set.add('x').delete('m');
console.log([...set.values()].sort().join(''));
const counts = {};
for (const ch of 'banana') counts[ch] = (counts[ch] || 0) + 1;
console.log(JSON.stringify(counts), JSON.stringify([...Object.entries(counts)]));
const weak = new WeakMap();
weak.set(key, 'weakly');
console.log(weak.get(key), weak.has({}));
const grouped = [1, 2, 3, 4, 5, 6].reduce((acc, n) => {
    const slot = n % 2 ? 'odd' : 'even';
    acc.set(slot, [...(acc.get(slot) || []), n]);
    return acc;
}, new Map());
console.log(JSON.stringify(Object.fromEntries(grouped)));
map.forEach((val, k) => console.log('each', String(val)));
