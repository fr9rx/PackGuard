const codes = { red: 31, green: 32, yellow: 33, blue: 34, magenta: 35, cyan: 36 };
function paint(name, text) {
    const code = codes[name];
    return code === undefined ? text : '\u001b[' + code + 'm' + text + '\u001b[0m';
}
module.exports = Object.keys(codes).reduce((all, name) => {
    all[name] = (text) => paint(name, text);
    return all;
}, {});
