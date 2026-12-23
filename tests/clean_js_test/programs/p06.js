class Account {
    owner = 'nobody';
    balance = 0;
    history = [];
    static count = 0;
    static label = 'acct';
    constructor(owner, start) {
        this.owner = owner;
        this.balance = start;
        Account.count += 1;
    }
    get summary() {
        return this.owner + ':' + this.balance;
    }
    set deposit(amount) {
        this.balance += amount;
        this.history.push(amount);
    }
    static create(owner) {
        return new this(owner, 10);
    }
}
const a = new Account('ann', 5);
const b = Account.create('bob');
a.deposit = 7;
b['deposit'] = 3;
console.log(a.summary, b['summary']);
console.log(Account.count, Account['label'], a.history.join(), JSON.stringify(b));
console.log(Object.keys(a).join(), typeof Account, a instanceof Account);
console.log(Account.name, Object.getOwnPropertyNames(Account.prototype).join());
