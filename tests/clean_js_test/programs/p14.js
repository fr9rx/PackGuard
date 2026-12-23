async function* ticks(n) {
    for (let i = 0; i < n; i++) {
        await new Promise((r) => setImmediate(r));
        yield i;
    }
}
const thenable = {
    then(resolve) {
        console.log('then called');
        resolve('from thenable');
    }
};
async function a() {
    console.log('a1');
    await undefined;
    console.log('a2');
    await undefined;
    console.log('a3');
}
async function b() {
    console.log('b1');
    await undefined;
    console.log('b2');
}
(async () => {
    await Promise.all([a(), b()]);
    for await (const t of ticks(3)) console.log('tick', t);
    console.log(await thenable);
    const chain = await Promise.resolve(1)
        .then((v) => v + 1)
        .then((v) => { throw v * 10; })
        .catch((v) => v + 1)
        .finally(() => console.log('cleanup'));
    console.log(chain);
    const obj = { async m(x) { return x + (await x); } };
    console.log(await obj['m'](21));
})();
