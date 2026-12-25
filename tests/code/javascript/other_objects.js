// Methods of other objects that only have the name of one of Node.js.
const crypto = require('crypto');

class Watcher {
  constructor(host, name) {
    this.host = host;
    this.name = name;
  }

  version(data) {
    return this.host.createHash(data);
  }

  sign(document) {
    return this.printer.createSign(document);
  }

  signed(a, header) {
    return a.createSign({ header: header, payload: this.name });
  }

  known(data) {
    return this.host.createHash('md5').update(data).digest('hex'); // expect: MD5
  }

  open(data) {
    return crypto.createHash(this.name).update(data).digest('hex'); // expect: Unknown (chosen at run time)
  }
}

module.exports = Watcher;
