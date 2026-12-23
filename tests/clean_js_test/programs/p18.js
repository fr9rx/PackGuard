let trace = '';
const t = (name, value) => {
    trace += name;
    return value;
};
const r = (t('a', 1), t('b', 2), t('c', 3));
console.log(r, trace);
for (let i = 0, j = 10; i < j; i += 3, j -= 3) {
    console.log(i, j);
}
const arr = [(t('d', 4), 5), t('e', 6)];
console.log(arr.length, arr.join(), trace);
const obj = {
    n: 'own',
    who() {
        return this === obj ? 'obj' : 'other';
    }
};
console.log(obj.who(), (obj.who)(), (0, obj.who)());
let x = 0;
if (x++, x > 0) console.log('x', x);
console.log((x += 2, x *= 3), x);
function f(a, b) {
    return arguments.length;
}
console.log(f((1, 2)), f(1, 2), f((trace = '', t('z', 9))), trace);
const pick = x > 5 ? (t('p', 'big'), 'B') : (t('q', 'small'), 'S');
console.log(pick, trace);
while (x--, x > 4) trace += '.';
console.log(x, trace);
