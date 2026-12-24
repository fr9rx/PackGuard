class Range {
    constructor(from, to) {
        this.from = from;
        this.to = to;
    }
    [Symbol.iterator]() {
        let at = this.from;
        const end = this.to;
        return {
            next: () => (at <= end ? { value: at++, done: false } : { value: undefined, done: true }),
            return() {
                console.log('closed early');
                return { done: true };
            },
            [Symbol.iterator]() {
                return this;
            }
        };
    }
}
console.log([...new Range(1, 5)].join());
for (const n of new Range(1, 100)) {
    if (n > 3) break;
    console.log('n', n);
}
const [first, second] = new Range(7, 9);
console.log(first, second, Math.max(...new Range(2, 6)));
console.log(Array.from(new Range(1, 3), (x) => x * x).join());
const tree = {
    value: 2,
    kids: [{ value: 1, kids: [] }, { value: 3, kids: [] }],
    *[Symbol.iterator]() {
        yield this.value;
        for (const kid of this.kids) yield* { ...kid, [Symbol.iterator]: tree[Symbol.iterator] };
    }
};
console.log([...tree].join('<'));
