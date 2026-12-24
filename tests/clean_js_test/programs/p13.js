const order = [];
const wait = (ms, v) => new Promise((resolve) => setTimeout(() => resolve(v), ms));
async function step(name, ms) {
    order.push('start ' + name);
    const got = await wait(ms, name);
    order.push('end ' + got);
    return got.toUpperCase();
}
async function failing() {
    await null;
    throw new Error('bad ' + 'news');
}
async function main() {
    console.log('in main');
    const both = await Promise.all([step('slow', 30), step('fast', 5)]);
    console.log(both.join());
    console.log(order.join('; '));
    console.log(await Promise.race([wait(40, 'late'), wait(1, 'soon')]));
    try {
        await failing();
    } catch (e) {
        console.log('caught', e.message);
    } finally {
        console.log('finally');
    }
    const settled = await Promise.allSettled([failing(), wait(1, 2), 3]);
    console.log(settled.map((s) => s.status).join());
    let total = 0;
    for await (const n of [wait(10, 1), wait(1, 2), 3]) {
        total = total * 10 + n;
    }
    console.log(total);
}
Promise.resolve().then(() => console.log('microtask'));
setTimeout(() => console.log('timer'), 0);
main().then(() => console.log('main done'));
console.log('after call');
