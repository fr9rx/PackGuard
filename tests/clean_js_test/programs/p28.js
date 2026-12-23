let reads = 0;
const source = {
    get value() {
        reads += 1;
        console.log('get value', reads);
        return reads;
    },
    set value(v) {
        console.log('set value', v);
    }
};
console.log(source.value + source['value'] * 10);
source.value += 5;
source['value']++;
const { value } = source;
console.log(value, reads);
const spread = { ...source };
console.log(spread.value, spread.value, reads);
source.value;
source.value, source.value;
console.log(reads);
const lazy = {};
Object.defineProperty(lazy, 'once', {
    configurable: true,
    get() {
        console.log('computing');
        Object.defineProperty(lazy, 'once', { value: 'ready' });
        return 'first';
    }
});
console.log(lazy.once, lazy.once, lazy['once']);
const proxy = new Proxy({ a: 'A', b: 'B' }, {
    get(target, key) {
        console.log('proxy get', String(key));
        return key in target ? target[key] : '?';
    }
});
console.log(proxy.a + proxy['b'] + proxy.c);
