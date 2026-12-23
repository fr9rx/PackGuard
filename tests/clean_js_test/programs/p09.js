const viaVar = [];
for (var i = 0; i < 4; i++) {
    viaVar.push(function () { return i; });
}
const viaLet = [];
for (let j = 0; j < 4; j++) {
    viaLet.push(() => j * j);
    j += 0;
}
const viaIife = [];
for (var k = 0; k < 4; k++) {
    viaIife.push((function (n) { return function () { return n + 100; }; })(k));
}
console.log(viaVar.map((f) => f()).join());
console.log(viaLet.map((f) => f()).join());
console.log(viaIife.map((f) => f()).join());
function makeCounter(start) {
    let value = start;
    return {
        up: () => ++value,
        down: () => --value,
        peek() { return value; }
    };
}
const c1 = makeCounter(10);
const c2 = makeCounter(20);
c1.up();
c1.up();
c2.down();
console.log(c1.peek(), c2.peek(), i, k);
const getters = {};
for (const key of ['a', 'b', 'c']) {
    getters[key] = () => key.repeat(3);
}
console.log(getters.a() + getters['b']() + getters.c());
let w = 0;
do {
    const seen = w;
    getters['w' + w] = () => seen;
} while (++w < 3);
console.log(getters.w0(), getters.w1(), getters.w2());
