const key = 7;
const codes = [111, 98, 106, 98, 117];
console.log(codes.map((c) => String.fromCharCode(c ^ 5)).join(''));
console.log(String.fromCharCode(...codes.map((c) => c + 1)));
console.log(codes.map(function (c) { return String.fromCharCode(c - key); }).join(''));
let moving = 1;
console.log([65, 66, 67].map((c) => String.fromCharCode(c + moving++)).join(''));
console.log([65, 66, 67].map((c, i) => String.fromCharCode(c + i)).join(''));
console.log(String.fromCharCode(65 + 65536, 66.9), String.fromCharCode());
const hex = '68656c6c6f';
console.log(hex.match(/../g).map((h) => String.fromCharCode(parseInt(h, 16))).join(''));
const b64 = 'aGVs' + 'bG8g' + 'd29ybGQ=';
console.log(Buffer.from(b64, 'base64').toString(), atob(b64), btoa('hi'));
let shared = ['r', 'e', 'v'];
console.log(shared.reverse().join(''), shared.join(''));
let grows = 'a';
grows += 'b';
console.log(grows + 'c' + 'd');
let twice = 'x';
console.log(twice + 'y');
twice = 'z';
console.log(twice + 'y');
const once = 'on' + 'ce';
function inner(once) {
    return once + '!';
}
console.log(inner('shadow'), once);
