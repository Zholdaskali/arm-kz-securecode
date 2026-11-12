// Synthetic scanner cases only. Never execute.
const crypto = require("crypto");

function positive(value: string, req: any, db: any, node: any) {
  // ruleid: js-predictable-random
  Math.random();
}

function negative(value: string, req: any, db: any, node: any) {
  // ok: js-predictable-random
  crypto.randomBytes(32);
}
