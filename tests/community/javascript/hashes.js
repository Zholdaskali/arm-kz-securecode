// Inert scan fixture; never executed.
const crypto = require('crypto');
function weak(password) {
  // ruleid: md5-used-as-password
  savePassword(crypto.createHash('md5').update(password).digest('hex'));
}
function strong(password) {
  // ok: md5-used-as-password
  savePassword(bcrypt.hashSync(password, 12));
}
