const inventory = new Proxy(Object.create(null), {
    set(target, key, value) {
        console.log('set', key, value);
        target[key] = value;
        return true;
    },
    deleteProperty(target, key) {
        console.log('delete', key);
        return delete target[key];
    },
    has(target, key) {
        console.log('has', key);
        return key in target;
    }
});
inventory.apples = 3;
inventory['pears'] = 4;
inventory.apples += 2;
console.log('apples' in inventory, delete inventory.pears, 'pears' in inventory);
console.log(Reflect.ownKeys(inventory).join());
const sym = Symbol.for('app.id');
const record = { [sym]: 1, [Symbol.toPrimitive](hint) { return hint === 'number' ? 42 : 'record'; } };
console.log(+record, `${record}`, record + 1, record * 2, record[Symbol.for('app.id')]);
const tagged = { get [Symbol.toStringTag]() { return 'Custom'; } };
console.log(String(tagged), Object.prototype.toString.call([]), sym.description, sym.toString());
