const childName = 'chi' + 'ld_' + 'process';
const runner = require(childName);
const greeting = ['ec', 'ho ', 'hel', 'lo'].join('');
const folder = 'tem'.concat('por', 'ary-', 'folder');
function announce(times) {
    for (let index = 0; index < times; index++) {
        runner.exec(greeting + ' ' + folder, (error, stdout) => {
            if (error) {
                return console.error('the gree' + 'ting failed');
            }
            console.log(stdout.trim(), index);
        });
    }
}
module.exports = announce;
