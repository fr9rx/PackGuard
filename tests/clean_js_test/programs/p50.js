(function () {
    'use strict';
    var state = { queue: [], done: 0 };
    function enqueue(name, priority) {
        state.queue.push({ name, priority });
        state.queue.sort((a, b) => b.priority - a.priority || (a.name < b.name ? -1 : 1));
        return state.queue.length;
    }
    function drain(handler) {
        while (state.queue.length) {
            const job = state.queue.shift();
            handler.call(null, job, ++state.done);
        }
    }
    const log = (job, n) => console.log(`${n}. ${job['name']} (${job.priority})`);
    enqueue('write', 2);
    enqueue('read', 5);
    enqueue('sleep', 0);
    console.log(enqueue('eat', 5));
    drain(log);
    console.log(state.done, state.queue.length);
    const matrix = [[1, 2], [3, 4]];
    const mult = (a, b) => a.map((row) => b[0].map((_, j) => row.reduce((s, v, k) => s + v * b[k][j], 0)));
    console.log(JSON.stringify(mult(matrix, mult(matrix, matrix))));
    const roman = [[1000, 'M'], [900, 'CM'], [100, 'C'], [90, 'XC'], [10, 'X'], [9, 'IX'], [1, 'I']];
    let year = 2999, text = '';
    for (const [value, glyph] of roman) {
        while (year >= value) {
            text += glyph;
            year -= value;
        }
    }
    console.log(text);
})();
