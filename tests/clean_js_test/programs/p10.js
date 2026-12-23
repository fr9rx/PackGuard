console.log(early(), typeof late, typeof inner);
console.log(hoisted);
var hoisted = 'now set';
var late = function () {
    return 'late';
};
function early() {
    return 'early ' + twice(4);
    function twice(n) {
        return n * 2;
    }
}
function shadow() {
    console.log(typeof value, value);
    var value = 'local';
    if (value) {
        var value = 'redeclared';
        let block = 'b';
        console.log(block, value);
    }
    return value;
}
var value = 'global';
console.log(shadow(), value);
function dup() {
    return 'first';
}
function dup() {
    return 'second';
}
console.log(dup(), late());
try {
    console.log(notYet);
    let notYet = 1;
} catch (e) {
    console.log(e.constructor.name);
}
{
    function fromBlock() {
        return 'block function';
    }
    console.log(fromBlock());
}
console.log(typeof fromBlock, hoisted);
