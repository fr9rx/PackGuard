const words = ["alpha", "beta", "gamma"];

function longest(list) {
  return list.reduce((best, word) => (word.length > best.length ? word : best), "");
}

console.log(longest(words));
