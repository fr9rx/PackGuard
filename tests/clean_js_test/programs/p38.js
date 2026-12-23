const factorial = function fac(n) {
    return n > 1 ? n * fac(n - 1) : 1;
};
console.log(factorial(6), typeof fac);
let rebound = function walk(depth) {
    const before = typeof walk;
    walk = null;
    return depth ? rebound(depth - 1) : before + ' ' + typeof walk;
};
console.log(rebound(2));
const table = {
    down: function step(n) {
        return n ? step(n - 1) + '.' : '!';
    }
};
const moved = table.down;
table.down = null;
console.log(moved(4), table.down);
console.log([1, 2, 3, 4].map(function sq(x) { return x > 2 ? x : sq(x + 1); }).join());
const shadow = 'outer';
console.log((function shadow() { return typeof shadow; })(), shadow);
function curry(fn) {
    return function curried(...args) {
        if (args.length >= fn.length) return fn(...args);
        return (...more) => curried(...args, ...more);
    };
}
const add3 = curry((a, b, c) => a + b + c);
console.log(add3(1)(2)(3), add3(1, 2)(3), add3('a')('b', 'c'));
console.log((() => (() => (() => 'deep')())())(), (function () { return (x) => x; })()('id'));
