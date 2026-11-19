// Synthetic scanner cases only. Never execute.
const child_process = require("child_process");

function positive(value, req, db, node) {
  // ruleid: js-child-process-exec
  child_process.exec(value);
}

function negative(value, req, db, node) {
  // ok: js-child-process-exec
  child_process.execFile("/usr/bin/printf", ["%s", value]);
}
