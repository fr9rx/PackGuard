const person = {
    name: 'Lin',
    hello() {
        return 'hello ' + (this && this.name !== undefined ? this.name : 'nobody');
    },
    arrowLater() {
        return () => this.name;
    },
    nested: {
        name: 'inner',
        get() {
            return this.name;
        }
    }
};
const taken = person.hello;
globalThis.name = undefined;
console.log(person.hello(), person['hello'](), taken());
console.log((person.hello)(), (0, person.hello)(), (person.name && person.hello)());
console.log((true ? person.hello : null)(), person.nested.get(), person['nested']['get']());
console.log(person.arrowLater()(), person.arrowLater.call({ name: 'other' })());
const holder = { name: 'holder', borrowed: taken, list: [taken] };
console.log(holder.borrowed(), holder.list[0].name, holder.list[0]());
const bound = taken.bind({ name: 'bound' });
console.log(bound(), holder.borrowed.call(person), bound.call(holder));
const fns = [function () { return this.length; }, 2, 3];
console.log(fns[0]());
function strictThis() {
    'use strict';
    return typeof this;
}
console.log(strictThis(), strictThis.call(5), strictThis.call(null));
console.log([1].map(person.hello, person).join(), [1, 2].map(function () { return this.name; }, person).join());
