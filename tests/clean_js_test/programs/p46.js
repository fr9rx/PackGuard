function Stack() {
    const items = [];
    return {
        push: (...v) => (items.push(...v), items.length),
        pop: () => items.pop(),
        get top() { return items[items.length - 1]; },
        get size() { return items.length; }
    };
}
function evaluate(expr) {
    const stack = Stack();
    for (const token of expr.split(' ')) {
        if (/^-?\d+$/.test(token)) {
            stack.push(Number(token));
            continue;
        }
        const b = stack.pop();
        const a = stack.pop();
        switch (token) {
            case '+': stack.push(a + b); break;
            case '-': stack.push(a - b); break;
            case '*': stack.push(a * b); break;
            case '/': stack.push(Math.trunc(a / b)); break;
            default: throw new Error('unknown ' + token);
        }
    }
    return stack.top;
}
console.log(evaluate('3 4 + 5 *'), evaluate('100 7 / 2 -'), evaluate('2 3 4 * -'));
try {
    evaluate('1 2 ?');
} catch (err) {
    console.log(err.message);
}
const s = Stack();
console.log(s.push('a', 'b'), s.top, s.pop(), s.size, s.top);
