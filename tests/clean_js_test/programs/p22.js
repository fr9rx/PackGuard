function tag(strings, ...values) {
    return JSON.stringify(strings) + ' raw=' + JSON.stringify(strings.raw) + ' values=' + values.join('|');
}
console.log(tag`plain`);
console.log(tag`a${1}b${'two'}c`);
console.log(tag`\n\x41${2 + 3}\u0042`);
console.log(tag``);
console.log(tag`\unicode ${'x'}`);
console.log(String.raw`C:\new\table${1}\``);
const same = (s) => s;
const site = () => same`x`;
console.log(site() === site(), Object.isFrozen(site()));
const who = 'world';
console.log(`hello ${who}, ${who.length + 1} ${`nested ${who.toUpperCase()}`}`);
console.log(`${1}${2}` + 3, `${null} ${undefined} ${[1, 2]} ${{}}`);
console.log(`${'a' + 'b'}${'c'}` + 'd');
const box = {
    prefix: '>',
    fmt(s, v) {
        return this.prefix + s[0] + v;
    }
};
console.log(box.fmt`n=${5}`, box['fmt']`m=${6}`);
const curried = (s1) => (s2) => s1[0] + s2[0];
console.log(curried`first``second`);
