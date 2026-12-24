const quotes = 'it\'s "quoted"';
const other = "it's \"quoted\" too";
const slashes = 'C:\\temp\\new\\table';
const lines = 'one\ntwo\r\nthree\tfour';
const ctrl = 'a\0b\x01c\x7fd\be\ff\vg';
const template = `multi
line ${quotes} \` \${not} end`;
console.log(quotes);
console.log(other);
console.log(slashes);
console.log(JSON.stringify(lines));
console.log(JSON.stringify(ctrl));
console.log(JSON.stringify(template));
console.log('\x41\u0042\u{43}\104'.length);
console.log('\x41\u0042\u{43}');
console.log('</script>' + '<!--' + '-->');
console.log(JSON.stringify('\u2028' + '\u2029'), ('\u2028' + '\u2029').length);
console.log(JSON.stringify('${x}' + '`' + '\'' + '"' + '\\'));
console.log('line\
continued');
console.log(JSON.stringify(['\'', '"', '\\', '\n', '\r', '\t', '']));
console.log(JSON.stringify('%41%' + '42'), decodeURIComponent('%e2%82%ac'));
