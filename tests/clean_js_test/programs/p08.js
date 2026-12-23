class Shape {
    constructor(name) {
        this.name = name;
    }
    area() {
        return 0;
    }
    describe() {
        return this.name + ' with area ' + this.area().toFixed(2);
    }
    static kind() {
        return 'shape';
    }
}
class Circle extends Shape {
    constructor(r) {
        super('circle');
        this.r = r;
    }
    area() {
        return Math.PI * this.r ** 2;
    }
    static kind() {
        return 'round ' + super.kind();
    }
}
class Ring extends Circle {
    constructor(r, inner) {
        super(r);
        this.inner = inner;
        this.name = 'ring';
    }
    area() {
        return super.area() - Math.PI * this.inner ** 2;
    }
    describe() {
        return '[' + super['describe']() + ']';
    }
}
for (const s of [new Shape('blob'), new Circle(2), new Ring(3, 1)]) {
    console.log(s.describe(), s.constructor.kind());
}
console.log(Object.getPrototypeOf(Ring) === Circle, new Ring(1, 0) instanceof Shape);
const base = { hello() { return 'base hello'; } };
const derived = { __proto__: base, hello() { return 'derived then ' + super.hello(); } };
console.log(derived.hello());
