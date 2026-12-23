class Emitter {
    constructor() { this.listeners = new Map(); }
    on(event, listener) {
        const list = this.listeners.get(event) || [];
        list.push(listener);
        this.listeners.set(event, list);
        return () => this.off(event, listener);
    }
    off(event, listener) {
        const list = this.listeners.get(event) || [];
        this.listeners.set(event, list.filter((item) => item !== listener));
    }
    emit(event, ...values) {
        for (const listener of this.listeners.get(event) || []) {
            listener(...values);
        }
    }
}
module.exports = Emitter;
