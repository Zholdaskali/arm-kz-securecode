// Synthetic scanner cases only. Never execute.
const child_process = require("child_process");

function positive(value: string, req: any, db: any, node: any) {
  // ruleid: js-child-process-exec
  child_process.exec(value);
}

function negative(value: string, req: any, db: any, node: any) {
  // ok: js-child-process-exec
  child_process.execFile("/usr/bin/printf", ["%s", value]);
}
