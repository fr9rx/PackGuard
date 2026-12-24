const people = [
    { name: 'eve', age: 31 },
    { name: 'bob', age: 25 },
    { name: 'amy', age: 31 },
    { name: 'dan', age: 19 }
];
const byAge = [...people].sort((a, b) => a.age - b.age);
console.log(byAge.map((p) => p.name).join());
const byBoth = [...people].sort((a, b) => b.age - a.age || a.name.localeCompare(b.name));
console.log(byBoth.map((p) => p.name + ':' + p.age).join(' '));
console.log([10, 1, 5, 100, 9].sort().join(), [10, 1, 5, 100, 9].sort((a, b) => a - b).join());
console.log(['b', undefined, 'a', 'B', 'A'].sort().join('|'));
let comparisons = 0;
const sorted = [5, 3, 8, 1, 9, 2].sort((a, b) => {
    comparisons++;
    return a < b ? -1 : a > b ? 1 : 0;
});
console.log(sorted.join(''), comparisons > 0);
const numbers = [3, 1, 2];
const same = numbers.sort();
console.log(same === numbers, numbers.reverse().join(), numbers === same);
console.log(people.filter((p) => p.age > 20).map(({ name }) => name).join());
console.log(people.reduce((sum, p) => sum + p.age, 0), people.find((p) => p.age === 31).name);
console.log(people.findIndex((p) => p.name === 'dan'), people.some((p) => p.age < 20), people.every((p) => p.age < 20));
console.log([1, [2, [3, [4]]]].flat(2).join(';'), [1, 2].flatMap((x) => [x, x * 2]).join());
