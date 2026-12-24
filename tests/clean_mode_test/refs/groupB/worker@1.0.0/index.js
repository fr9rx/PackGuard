class Queue {
    constructor(limit) {
        this.limit = limit;
        this.items = [];
    }
    push(item) {
        if (this.items.length >= this.limit) {
            throw new RangeError('the queue is full');
        }
        this.items.push(item);
        return this;
    }
    async drain(handler) {
        while (this.items.length > 0) {
            const item = this.items.shift();
            await handler(item);
        }
    }
}

module.exports = { Queue, createQueue: (limit = 16) => new Queue(limit) };
