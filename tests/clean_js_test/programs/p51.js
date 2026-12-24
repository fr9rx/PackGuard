class Badge {
    #mark = 'official';
    static isBadge(thing) {
        return #mark in thing;
    }
    read() {
        return 'mark: ' + this.#mark;
    }
}
class Copy {
    constructor() {
        this.mark = 'official';
    }
}
const badge = new Badge();
const things = [badge, new Copy(), {}, Object.create(badge)];
console.log(things.map((t) => (Badge.isBadge(t) ? 'badge' : 'other')).join(' '));
console.log(badge.read(), Object.keys(badge).length);
