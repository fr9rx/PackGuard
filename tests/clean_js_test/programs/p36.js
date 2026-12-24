'use strict';
const frozen = Object.freeze({ a: 1 });
function attempt(label, action) {
    try {
        action();
        console.log(label, 'ok');
    } catch (e) {
        console.log(label, e.constructor.name);
    }
}
attempt('write frozen', () => {
    frozen.a = 2;
});
attempt('delete frozen', () => {
    delete frozen['a'];
});
attempt('undeclared', () => {
    undeclaredThing = 1;
});
attempt('number prop', () => {
    (5).x = 1;
});
attempt('getter only', () => {
    const o = { get v() { return 1; } };
    o.v = 2;
});
function args(a) {
    a = 'changed';
    return arguments[0];
}
function me() {
    return this;
}
console.log(args('passed'), me() === undefined, frozen.a);
console.log(eval('var leaked = 1; leaked + 1'), typeof leaked);
