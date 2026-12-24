function classify(x) {
    let out = [];
    switch (x) {
        case 1:
            out.push('one');
        case 2:
            out.push('two-or-fell');
            break;
        case '1':
            out.push('string one');
            break;
        default:
            out.push('default');
        case 'z':
            out.push('z-or-after-default');
            break;
        case 'a' + 'b': {
            let out2 = 'ab';
            out.push(out2);
        }
        case null:
            out.push('null-ish');
    }
    return out.join(',');
}
for (const v of [1, 2, '1', '2', 'z', 'ab', null, undefined, NaN, 1.0]) {
    console.log(String(v), classify(v));
}
let probes = '';
const probe = (v) => {
    probes += v;
    return v;
};
switch (probe(3)) {
    case probe(1):
    case probe(2):
        break;
    case probe(3):
        probes += '!';
    case probe(4):
        probes += '?';
}
console.log(probes);
