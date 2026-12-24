const [a, , b = 'two', ...rest] = [1, 2, undefined, 4, 5, 6];
console.log(a, b, rest.join());
let m = 1, n = 2;
[m, n] = [n, m];
console.log(m, n);
const source = { id: 7, 'full name': 'Grace', tags: ['x', 'y'], extra: null, more: 3 };
const { id, 'full name': fullName, tags: [firstTag, secondTag = 'none'], extra = 'def', ...others } = source;
console.log(id, fullName, firstTag, secondTag, extra, JSON.stringify(others));
const key = 'more';
const { [key]: picked, [key + 'x']: absent = 'absent' } = source;
console.log(picked, absent);
function show({ x, y = x * 2 } = { x: 1 }, [z, w] = [x + 1, y]) {
    return [x, y, z, w].join(' ');
}
console.log(show());
console.log(show({ x: 5 }));
console.log(show({ x: 5, y: 0 }, [9]));
for (const [k, v] of Object.entries({ p: 1, q: 2 })) {
    console.log(k + '=' + v);
}
const target = {};
[target.one, target['two']] = 'hi';
({ length: target.len } = 'hello');
console.log(JSON.stringify(target));
