// Synthetic scanner cases only. Never execute.
const crypto = require("crypto");

function positive(value: string, req: any, db: any, node: any) {
  // ruleid: js-weak-hash
  crypto.createHash("md5");
}

function negative(value: string, req: any, db: any, node: any) {
  // ok: js-weak-hash
  crypto.createHash("sha256");
}
