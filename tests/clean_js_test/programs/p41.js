const sum = eval('1 + 2 * 3');
console.log(sum, eval('"a" + "b"'), eval('[1,2,3].map(x => x * x).join("-")'));
console.log(eval('(function () { var t = 0; for (var i = 0; i < 5; i++) t += i; return t; })()'));
console.log(eval('if (true) { "from if" } else { "no" }'), eval(''), eval(42));
eval('globalThis.fromEval = "set by eval"');
console.log(globalThis.fromEval);
const indirect = eval;
console.log(indirect('typeof globalThis'), (0, eval)('var made = 5; made * made'), made);
console.log(eval('cons' + 'ole.log("printed inside"), "returned"'));
const fn = new Function('a', 'b', 'return a * b + 1');
console.log(fn(6, 7), Function('return "no new"')());
const escaped = eval('\'qu\\\'ote\' + "\\n" + `t${1 + 1}`');
console.log(JSON.stringify(escaped));
console.log(eval(['40', '+', '2'].join(' ')), eval('lav'.split('').reverse().join('') === 'val' ? '"yes"' : '"no"'));
const code = String.fromCharCode(55, 42, 54);
console.log(eval(code));
try {
    eval('(');
} catch (e) {
    console.log(e.constructor.name);
}
