const words = ['alpha', 'beta', 'gamma', 'delta', 'epsilon'];
function read(i) {
    return words[i - 100];
}
console.log(read(100), read(104));
(function (list, times) {
    while (--times) list.push(list.shift());
})(words, 4);
console.log(read(100), read(104), words.join());
const table = ['one', 'two', 'three'];
const view = table;
view[1] = 'TWO';
table.push('four');
console.log(table[1], view[3], table.length);
function cached() {
    const list = ['k1', 'k2'];
    cached = function () {
        return list;
    };
    return cached();
}
cached().push('k3');
console.log(cached().join(), cached() === cached());
const nums = ['10', '20', '30'];
let turns = 0;
while (parseInt(nums[0]) - parseInt(nums[1]) !== 20) {
    nums.push(nums.shift());
    turns++;
}
console.log(turns, nums.join());
let offset = 2;
const shifted = (i) => table[i - offset];
console.log(shifted(2));
offset = 1;
console.log(shifted(2));
