'use strict';

const https = require('https');
const os = require('os');

function checkStatus(url, done) {
  const started = Date.now();
  const request = https.get(url, response => {
    response.resume();
    response.on('end', () => {
      done(null, {
        url: url,
        status: response.statusCode,
        millis: Date.now() - started,
        checkedFrom: os.hostname()
      });
    });
  });
  request.on('error', err => done(err));
  request.setTimeout(5000, () => request.destroy(new Error('timeout')));
}

function summary(result) {
  return result.url + ' answered ' + result.status + ' in ' + result.millis + ' ms (from ' + result.checkedFrom + ')';
}

module.exports = { checkStatus, summary };

if (require.main === module) {
  checkStatus('https://example.com/', (err, result) => {
    console.log(err ? 'error: ' + err.message : summary(result));
  });
}
