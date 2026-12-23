var banner = '' +
  '+----------------------+\n' +
  '|  sample banner text  |\n' +
  '|  second line "here"  |\n' +
  "|  third line 'there'  |\n" +
  '+----------------------+\n' +
  'continued \
on the next line ' +
  String.fromCharCode(65, 66, 67) + '\u{1F600}' + "\x41\u0042";
var encoded = "Y29uc29sZS5sb2coImhlbGxvIHdvcmxkIik7";
var hex = "636f6e736f6c652e6c6f67282268656c6c6f2229";
console.log(banner + [1, 2, 3].map(function (n) { return n * n; }).join('+') + encoded + hex);
