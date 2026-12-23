console.log(0, -0, [-0], String(-0), 1 / -0, (-0).toString(), JSON.stringify(-0));
console.log(1e21, 1e-7, 123456789012345680000, 0.000001, 1.5e300 * 1e10, -1 / 0, 0 / 0);
console.log(.5, 5., 0x1f, 0o17, 0b1011, 010, 09.5, 1_000_000, 1.25e+2);
console.log((3.14159).toFixed(2), (1234.5678).toPrecision(6), (0.00012).toExponential(1));
console.log((255).toString(2), (255).toString(16), (-42).toString(36), parseInt('ff', 16), parseInt('12px'));
console.log(parseFloat('3.14abc'), Number(''), Number(' 0b11 '), Number('12a'), parseInt('0x10'), parseInt('08'));
console.log(100..toString(), 1.0 + 2.50, 2 ** 53, 2 ** 53 + 1, Number.MAX_SAFE_INTEGER, Number.EPSILON);
console.log(Math.round(-2.5), Math.round(2.5), Math.trunc(-7.9), Math.floor(-7.1), Math.sign(-3), Math.abs(-0));
console.log(Number.isInteger(5.0), 0.1 * 3, 1 / 3, -1.5 % 1, 4294967295 >>> 0, -1 >>> 0);
console.log('' + 1e100, '' + 0.1 + 0.2, 5 + 5 + 'px', 'px' + 5 + 5, -5 + 'px');
console.log([10, 1, 5].toString(), `${1 / 7}`, (123456.789).toLocaleString('en-US'));
console.log(Object.is(-0, +('-' + '0')), Object.is(NaN, +'x'), -(1 - 1), 0 * -1);
const sizes = [0, 999, 1024, 1536000];
for (const size of sizes) {
    const unit = size < 1000 ? 'B' : size < 1e6 ? 'KB' : 'MB';
    const scaled = size < 1000 ? size : size < 1e6 ? size / 1000 : size / 1e6;
    console.log(scaled.toFixed(unit === 'B' ? 0 : 2) + ' ' + unit, String(size).padStart(8, '.'));
}
