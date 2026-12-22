const Emitter = require('events');

function Queue(limit) {
  if (!(this instanceof Queue)) return new Queue(limit);
  Emitter.call(this);
  this.limit = limit || Infinity;
  this.jobs = [];
  this.active = 0;
}

Object.setPrototypeOf(Queue.prototype, Emitter.prototype);

Queue.prototype.push = function push(job) {
  this.jobs.push(job);
  this.run();
  return this;
};

Queue.prototype.run = function () {
  var self = this;
  while (self.active < self.limit && self.jobs.length) {
    ++self.active;
    self.jobs.shift()(function done(err) {
      --self.active;
      err ? self.emit('error', err) : self.jobs.length ? self.run() : self.active || self.emit('drain');
    });
  }
};

module.exports = exports = Queue;
