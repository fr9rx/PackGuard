function classify(items, limit) {
  var seen = 0, out = [];
  outer: for (var i = 0, n = items.length; i < n; i++) {
    switch (typeof items[i]) {
      case 'number':
        if (!(items[i] > 0)) continue outer;
        else if (items[i] >= limit) break outer;
        out.push(items[i]);
        break;
      case 'string': {
        let s = items[i];
        do s = s.slice(1); while (s.length > 3)
        out.push(s);
        break;
      }
      default:
        while (seen < 3) seen++, out.push(null);
    }
  }
  try {
    if (!out.length) throw new RangeError('empty');
    else return out.length > 1 ? out : out[0];
  } catch (e) {
    return e instanceof RangeError ? void 0 : new Error;
  } finally {
    seen += 1;
  }
}
