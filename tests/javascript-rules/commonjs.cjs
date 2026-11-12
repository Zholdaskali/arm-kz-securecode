// Synthetic code: never run.
const proc = require("node:child_process");
const hashes = require("node:crypto");
function positive(value) {
  // ruleid: js-child-process-exec
  proc.exec(value);
  // ruleid: js-weak-hash
  hashes.createHash("md5");
}
function negative(value) {
  // ok: js-child-process-exec
  proc.execFile("/usr/bin/printf", ["%s", value]);
  // ok: js-weak-hash
  hashes.createHash("sha256");
}
