// Synthetic scanner cases only. Never execute.
const crypto = require("crypto");

function positive(value, req, db, node) {
  // ruleid: js-predictable-random
  Math.random();
}

function negative(value, req, db, node) {
  // ok: js-predictable-random
  crypto.randomBytes(32);
}
