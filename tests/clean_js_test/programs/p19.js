const grid = [[1, 2, 3], [4, 0, 6], [7, 8, 9]];
let visited = [];
outer: for (let i = 0; i < grid.length; i++) {
    inner: for (let j = 0; j < grid[i].length; j++) {
        if (grid[i][j] === 0) continue outer;
        if (grid[i][j] === 8) break outer;
        if (j === 2) continue inner;
        visited.push(grid[i][j]);
    }
}
console.log(visited.join());
let n = 0;
loop: while (true) {
    switch (n++) {
        case 0:
            continue loop;
        case 3:
            break loop;
        default:
            console.log('n', n);
    }
}
block: {
    console.log('in block', n);
    if (n > 2) break block;
    console.log('not printed');
}
let k = 10, steps = '';
again: do {
    k -= 3;
    if (k === 4) continue again;
    steps += k + ' ';
} while (k > 0);
console.log(steps.trim(), k);
for (const prop in { a: 1, b: 2, c: 3 }) {
    if (prop === 'b') continue;
    console.log('prop', prop);
}
