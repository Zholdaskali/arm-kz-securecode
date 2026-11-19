// Synthetic scanner cases only. Never execute.
const crypto = require("crypto");

function positive(value, req, db, node) {
  // ruleid: js-weak-hash
  crypto.createHash("md5");
}

function negative(value, req, db, node) {
  // ok: js-weak-hash
  crypto.createHash("sha256");
}
