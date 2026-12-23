const seen = [];
function v(name, value) {
    seen.push(name);
    return value;
}
function report(label, result) {
    console.log(label, result, seen.splice(0).join(''));
}
report('add', v('a', 1) + v('b', 2) * v('c', 3));
report('cmp', v('a', 1) > v('b', 2));
report('pow', v('a', 2) ** v('b', 3) ** v('c', 1));
report('and', v('a', 0) && v('b', 1));
report('or', v('a', 0) || v('b', '') || v('c', 'x'));
const box = { m: (x, y) => x + y };
report('call', v('o', box)[v('k', 'm')](v('x', 'X'), v('y', 'Y')));
const list = [];
v('t', list)[v('i', 0)] = v('r', 'R');
report('assign', list[0]);
const objects = { [v('k1', 'a')]: v('v1', 1), [v('k2', 'b')]: v('v2', 2) };
report('object', JSON.stringify(objects));
report('template', `${v('1', 'p')}-${v('2', 'q')}`);
const gt = (p, q) => q < p;
report('swapped', gt(v('L', 5), v('R', 3)));
const order = {
    toString() {
        seen.push('(toString)');
        return 's';
    },
    valueOf() {
        seen.push('(valueOf)');
        return 40;
    }
};
report('coerce+', order + 2);
report('coerceS', '' + order);
report('coerceT', `${order}`);
report('concat', ''.concat(order));
report('less', v('a', order) < v('b', 41));
report('greater', v('a', order) > v('b', order));
