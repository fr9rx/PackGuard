const big = 123456789012345678901234567890n;
console.log(String(big), big * big, big / 7n, big % 7n, -big);
console.log(2n ** 100n, 1n << 70n, big >> 80n, -5n / 2n, -5n % 2n, ~5n);
console.log(typeof 0n, 0n === 0, 0n == 0, 1n < 2, 2n > 1.5, !0n, !!1n);
console.log(BigInt('0x' + 'ff'), BigInt(2 ** 53) + 1n, BigInt.asUintN(8, 257n), BigInt.asIntN(8, 255n));
console.log('n=' + 10n, 10n + 'n', `${5n ** 3n}`, (255n).toString(16), [1n, 2n].join());
function fact(n) {
    return n < 2n ? 1n : n * fact(n - 1n);
}
console.log(fact(30n));
let acc = 0n;
for (let i = 1n; i <= 10n; i++) acc += i * i;
console.log(acc, Number(acc) + 0.5);
try {
    console.log(1n + 1);
} catch (e) {
    console.log(e.constructor.name);
}
console.log([3n, 1n, 2n].sort((a, b) => (a < b ? -1 : 1)).join('<'));
