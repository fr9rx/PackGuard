function tryReturn() {
    try {
        return 'from try';
    } finally {
        console.log('finally runs');
    }
}
function override() {
    try {
        throw new Error('x');
    } catch (e) {
        return 'from catch';
    } finally {
        return 'from finally';
    }
}
function mutate() {
    let v = 1;
    try {
        return v;
    } finally {
        v = 2;
    }
}
function loop() {
    let log = '';
    for (let i = 0; i < 4; i++) {
        try {
            if (i === 1) continue;
            if (i === 3) break;
            if (i === 2) throw i;
            log += 'ok' + i;
        } catch {
            log += 'caught';
        } finally {
            log += ';';
        }
    }
    return log;
}
class AppError extends Error {
    constructor(code) {
        super('code ' + code);
        this.name = 'AppError';
        this.code = code;
    }
}
console.log(tryReturn(), override(), mutate(), loop());
try {
    try {
        throw new AppError(7);
    } finally {
        console.log('inner finally');
    }
} catch ({ name, message, code = 0 }) {
    console.log(name, message, code);
}
console.log(String(new AppError(1)), new AppError(2) instanceof Error);
