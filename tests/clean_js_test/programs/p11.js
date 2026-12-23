function fact(n) {
    return n <= 1 ? 1 : n * fact(n - 1);
}
function fib(n, memo = new Map()) {
    if (n < 2) return n;
    if (!memo.has(n)) memo.set(n, fib(n - 1, memo) + fib(n - 2, memo));
    return memo.get(n);
}
function hanoi(n, from, to, via, moves) {
    if (n === 0) return moves;
    hanoi(n - 1, from, via, to, moves);
    moves.push(from + '>' + to);
    return hanoi(n - 1, via, to, from, moves);
}
function isEven(n) {
    return n === 0 ? true : isOdd(n - 1);
}
function isOdd(n) {
    return n === 0 ? false : isEven(n - 1);
}
function permute(text) {
    if (text.length < 2) return [text];
    const out = [];
    for (let i = 0; i < text.length; i++) {
        for (const rest of permute(text.slice(0, i) + text.slice(i + 1))) out.push(text[i] + rest);
    }
    return out;
}
console.log(fact(10), fact(20), fact(25));
console.log(fib(30), fib(78));
console.log(hanoi(3, 'A', 'C', 'B', []).join(' '));
console.log(isEven(10), isOdd(7), isOdd(0));
console.log(permute('abc').join());
console.log((function self(n) { return n ? self(n - 1) + n : 0; })(10));
