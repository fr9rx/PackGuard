function* count(limit) {
    for (let i = 0; i < limit; i++) {
        const got = yield i;
        console.log('got', got);
    }
    return 'done';
}
const it = count(3);
console.log(JSON.stringify(it.next('ignored')));
console.log(JSON.stringify(it.next('a')));
console.log(JSON.stringify(it.next('b')));
console.log(JSON.stringify(it.next('c')));
console.log(JSON.stringify(it.next('d')));
function* inner() {
    try {
        yield 'x';
        yield 'y';
    } finally {
        console.log('inner closed');
    }
}
function* outer() {
    const r = yield* inner();
    yield String(r);
    yield* [1, 2];
    yield* 'hi';
}
console.log([...outer()].join('|'));
for (const v of outer()) {
    console.log('first only', v);
    break;
}
function* naturals() {
    let n = 1;
    while (true) yield n++;
}
const [p, q, r] = naturals();
console.log(p + q + r);
const thrown = inner();
thrown.next();
try {
    thrown.throw(new Error('boom'));
} catch (e) {
    console.log('caught', e.message);
}
