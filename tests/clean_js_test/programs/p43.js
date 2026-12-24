const ops = {
    add: function (a, b) { return a + b; },
    sub: function (a, b) { return a - b; },
    mul: function (a, b) { return a * b; },
    call: function (f, x, y) { return f(x, y); },
    word: 'original'
};
console.log(ops.add(1, 2), ops['mul'](ops.add(1, 2), ops.sub(10, 4)), ops.word);
ops.word = 'changed';
ops['add'] = ops.mul;
console.log(ops.add(3, 4), ops.word, ops.call(ops.sub, 9, 2));
const fixed = { plus: (a, b) => a + b, label: 'L' };
function poke(target) {
    target.label = 'poked';
    target.plus = (a, b) => a - b;
}
console.log(fixed.plus(5, 3), fixed.label);
poke(fixed);
console.log(fixed.plus(5, 3), fixed.label);
const methods = {
    base: 10,
    get: function () { return this.base; },
    scale: function (a, b) { return a * b + (this ? this.base || 0 : 0); }
};
console.log(methods.get(), methods.scale(2, 3));
const pick = 'su' + 'b';
console.log(ops[pick](8, 1), Object.keys(ops).join());
const lib = { both: function (a, b) { return a && b; }, either: function (a, b) { return a || b; } };
let hits = 0;
const hit = () => ++hits;
console.log(lib.both(0, hit()), lib.either(1, hit()), hits);
const tight = { minus: function (a, b) { return a - b; }, times: function (a, b) { return a * b; } };
console.log(tight.minus(10, tight.minus(4, 1)), tight.times(1 + 2, 3 + 4), (-tight.minus(1, 2)) ** 2);
