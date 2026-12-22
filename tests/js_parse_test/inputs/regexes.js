const rules = [
  { name: 'date', re: /^(\d{4})-(\d\d)-(\d\d)$/ },
  { name: 'path', re: /\/[^/\\]*\//g },
  { name: 'class', re: /[/\]\[]+/ },
  { name: 'unicode', re: /[\p{L}--[a-z]]/v },
  { name: 'named', re: /(?<word>\w+)\s+\k<word>/dgimsu },
];

function ratio(a, b) {
  return a / b / 2 + (a) / b;
}

function match(line) {
  for (const { name, re } of rules)
    if (re.test(line)) return name;
  if (line) /x/.test(line);
  let n = line.length
  n /= 2
  return /=/.test(line) ? n / 1 : ratio(n, 3) /* half */ / 4
}

module.exports = { rules, match };
