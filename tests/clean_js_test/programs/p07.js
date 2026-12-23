class Vault {
    #secret;
    #log = [];
    static #opened = 0;
    constructor(secret) {
        this.#secret = secret;
    }
    #note(what) {
        this.#log.push(what);
        return this;
    }
    open(guess) {
        this.#note('try ' + guess);
        if (guess === this.#secret) {
            Vault.#opened++;
            return 'open';
        }
        return 'shut';
    }
    get log() {
        return this.#log.join(', ');
    }
    static get opened() {
        return Vault.#opened;
    }
    static has(thing) {
        try {
            return thing.#secret !== undefined;
        } catch (e) {
            return false;
        }
    }
}
const v = new Vault('pw' + '1');
console.log(v.open('nope'), v.open('pw1'));
console.log(v.log);
console.log(Vault.opened, Vault.has(v), Vault.has({}));
console.log(JSON.stringify(v), Object.keys(v).length);
