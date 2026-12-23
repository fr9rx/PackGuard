class Shape {
  #id;
  static count = 0;
  static {
    this.registry = new Map();
  }
  constructor(name) {
    this.name = name;
    this.#id = ++Shape.count;
  }
  get id() { return this.#id; }
  set label(value) { this.name = String(value).trim(); }
  area() { return 0; }
  static has(o) { return #id in o; }
  toString() { return `${this.name}#${this.#id}: ${this.area().toFixed(2)}`; }
}

class Circle extends Shape {
  radius = 1;
  constructor(radius) {
    super('circle');
    this.radius = radius ?? this.radius;
  }
  area() { return Math.PI * this.radius ** 2; }
  *[Symbol.iterator]() { yield this.radius; yield* [1, 2, 3]; }
  async load(url) {
    const res = await fetch(url);
    return res?.ok ? res.json() : null;
  }
}

export default Circle;
export { Shape };
