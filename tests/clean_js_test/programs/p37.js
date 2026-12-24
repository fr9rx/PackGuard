function aliased(a, b) {
    a = 'A';
    arguments[1] = 'B';
    return [a, b, arguments[0], arguments.length].join();
}
function me() {
    return this === globalThis;
}
console.log(aliased(1, 2));
console.log(aliased(1));
console.log(me(), eval('var leaked = 40; leaked + 2'));
implicit = 'created';
console.log(globalThis.implicit, delete globalThis.implicit, typeof implicit);
function strictInner(a) {
    'use strict';
    a = 'A';
    return arguments[0];
}
console.log(strictInner('kept'));
var sloppy = { x: 'scope x' };
with (sloppy) {
    console.log(x, typeof y);
    x = 'written';
}
console.log(sloppy.x);
function sum() {
    let total = 0;
    for (let i = 0; i < arguments.length; i++) total += arguments[i];
    return total;
}
function forward() {
    return sum.apply(null, arguments) + Array.prototype.slice.call(arguments, 1).length;
}
console.log(sum(1, 2, 3), forward(4, 5, 6, 7), [...(function () { return arguments; })(8, 9)].join());
var static = 1, yield = 2, let_ = 3;
console.log(static + yield + let_, 017 + 1);
