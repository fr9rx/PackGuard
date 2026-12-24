function Animal(name) {
    this.name = name;
}
Animal.prototype.speak = function () {
    return this.name + ' makes a sound';
};
Animal.prototype['walk'] = function () {
    return this.name + ' walks';
};
function Dog(name) {
    Animal.call(this, name);
}
Dog.prototype = Object.create(Animal.prototype);
Dog.prototype.constructor = Dog;
Dog.prototype.speak = function () {
    return Animal.prototype.speak.call(this) + ': woof';
};
const rex = new Dog('Rex');
console.log(rex.speak(), rex['walk']());
console.log(rex instanceof Dog, rex instanceof Animal, rex.constructor.name);
console.log(Object.keys(rex).join(), Object.prototype.hasOwnProperty.call(rex, 'speak'));
for (const k in rex) console.log('key', k);
Array.prototype.last = function () {
    return this[this.length - 1];
};
String.prototype.shout = function () {
    return this.toUpperCase() + '!';
};
console.log([1, 2, 3].last(), 'quiet'.shout(), 'q'['shout']());
const bare = Object.create(null);
bare.toString = () => 'own toString';
console.log('' + bare, Object.getPrototypeOf(bare));
const made = Object.create({ greet() { return 'hi from ' + this.id; } }, { id: { value: 'made' } });
console.log(made.greet(), Object.keys(made).length);
