function add(a, b) {
  return a + b;
}

function multiply(a, b) {
  let total = 0;
  for (let i = 0; i < b; i += 1) {
    total = add(total, a);
  }
  return total;
}

module.exports = { add, multiply };
