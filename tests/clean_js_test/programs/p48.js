function caesar(text, shift) {
    return text.replace(/[a-z]/gi, (ch) => {
        const base = ch <= 'Z' ? 65 : 97;
        return String.fromCharCode((ch.charCodeAt(0) - base + shift + 26) % 26 + base);
    });
}
function xor(text, key) {
    let out = '';
    for (let i = 0; i < text.length; i++) {
        out += String.fromCharCode(text.charCodeAt(i) ^ key.charCodeAt(i % key.length));
    }
    return out;
}
function rc4(data, key) {
    const s = Array.from({ length: 256 }, (_, i) => i);
    let j = 0;
    for (let i = 0; i < 256; i++) {
        j = (j + s[i] + key.charCodeAt(i % key.length)) % 256;
        [s[i], s[j]] = [s[j], s[i]];
    }
    let i = 0;
    j = 0;
    return [...data].map((ch) => {
        i = (i + 1) % 256;
        j = (j + s[i]) % 256;
        [s[i], s[j]] = [s[j], s[i]];
        return String.fromCharCode(ch.charCodeAt(0) ^ s[(s[i] + s[j]) % 256]);
    }).join('');
}
const secret = caesar('Hello, World', 3);
console.log(secret, caesar(secret, -3));
const hidden = xor('attack at dawn', 'key');
console.log(JSON.stringify(hidden), xor(hidden, 'key'));
const sealed = rc4('round trip', 'pass');
console.log(Array.from(sealed, (c) => c.charCodeAt(0).toString(16).padStart(2, '0')).join(''));
console.log(rc4(sealed, 'pass'));
