function introduce(greeting, mark) {
    return greeting + ', ' + this.name + mark;
}
const cat = { name: 'Cat' };
const dog = { name: 'Dog' };
console.log(introduce.call(cat, 'Hi', '!'), introduce.apply(dog, ['Yo', '?']));
const hiCat = introduce.bind(cat, 'Hey');
console.log(hiCat('.'), hiCat.call(dog, ';'), hiCat.length);
const twice = hiCat.bind(dog, '#');
console.log(twice());
console.log(Math.max.apply(null, [3, 9, 2]), Array.prototype.join.call({ 0: 'a', 1: 'b', length: 2 }, '+'));
console.log(Array.prototype.map.call('abc', (c) => c + c).join(''));
console.log([].concat.apply([], [[1], [2, 3]]).join(), Function.prototype.call.call(introduce, cat, 'So', '~'));
const has = Object.prototype.hasOwnProperty;
console.log(has.call(cat, 'name'), has.call(cat, 'toString'));
const uncurried = Function.prototype.call.bind(String.prototype.toUpperCase);
console.log(['x', 'y'].map(uncurried).join());
function Point(x, y) {
    this.x = x;
    this.y = y;
}
const Fixed = Point.bind({ x: 'ignored' }, 1);
const p = new Fixed(2);
console.log(p.x, p.y, p instanceof Point, p instanceof Fixed);
const applied = Reflect.apply(introduce, dog, ['Re', '*']);
console.log(applied, Reflect.construct(Point, [5, 6]).y);
