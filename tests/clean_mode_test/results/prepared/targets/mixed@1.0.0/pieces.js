const childName = 'child_process';
const runner = require(childName);
const greeting = 'echo hello';
const folder = 'temporary-folder';
function announce(times) {
    for (let index = 0; index < times; index++) {
        runner.exec('echo hello temporary-folder', (error, stdout) => {
            if (error) {
                return console.error('the greeting failed');
            }
            console.log(stdout.trim(), index);
        });
    }
}
module.exports = announce;
