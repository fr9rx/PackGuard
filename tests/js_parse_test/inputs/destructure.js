function options({ a = 1, b: [c, , d = a] = [], 'e f': g, [h]: i, ...rest } = {}, ...tail) {
  [c, d] = [d, c];
  ({ x: rest.x, y: rest['y'] = 2, ...tail[0] } = tail);
  for (const [key, { value = key }] of Object.entries(rest)) tail.push({ key, value });
  for (var { length } in tail) length++;
  return { a, c, d, g, i, rest, tail };
}

const swap = ([x, y]) => [y, x];
const pick = async ({ id }, [first] = []) => ({ id, first });
export { options, swap, pick };
