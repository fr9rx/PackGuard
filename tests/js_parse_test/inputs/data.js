module.exports = {
  "name": "catalogue",
  "version": 3,
  "items": [
    { "id": 1, "tags": ["a", "b"], "price": 9.99, "stock": null, "active": true },
    { "id": 2, "tags": [], "price": 1.5e2, "stock": -4, "active": false },
    { "id": 3, "nested": { "deep": { "deeper": [[[[0x10, 0o17, 0b101, 1_000_000, 12n]]]] } } },
  ],
  "weights": [.5, 5., 0.25, 1e-3, 017, 089],
  "if": "reserved", "class": "also", 42: "number key", ["comp" + "uted"]: undefined,
};
