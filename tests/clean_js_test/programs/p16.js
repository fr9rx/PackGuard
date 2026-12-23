const base = [1, 2, 3];
const more = [0, ...base, ...'45', ...new Set([6, 6, 7])];
console.log(more.join(), Math.max(...more), Math.min(...base, -1));
const defaults = { color: 'red', size: 1 };
const merged = { ...defaults, size: 2, ...null, ...'ab' };
console.log(JSON.stringify(merged));
let calls = 0;
function fresh() {
    calls += 1;
    return 'fresh' + calls;
}
function use(value = fresh(), other = value + '!') {
    return value + ' ' + other;
}
console.log(use());
console.log(use('given'));
console.log(use(undefined, 'o'));
console.log(use(null), calls);
function gather(first, ...others) {
    return first + '/' + others.length + '/' + others.join('.');
}
console.log(gather(1), gather(1, 2, 3), gather(...base, ...base));
console.log(gather.length, use.length, ((a, b = 1, c) => 0).length);
const copy = [...base];
copy.push(4);
console.log(base.length, copy.length);
console.log(String.fromCharCode(...[72, 105]));
