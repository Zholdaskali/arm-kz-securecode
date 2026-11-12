// Synthetic code: never run.
import {exec as runShell, execFile as runFile} from "node:child_process";
import {createHash} from "node:crypto";
import * as tls from "node:https";
function positive(value: string) {
  // ruleid: js-child-process-exec
  runShell(value);
  // ruleid: js-weak-hash
  createHash("md5");
  // ruleid: js-tls-verification-disabled
  new tls.Agent({rejectUnauthorized: false});
}
function negative(value: string) {
  // ok: js-child-process-exec
  runFile("/usr/bin/printf", ["%s", value]);
  // ok: js-weak-hash
  createHash("sha256");
  // ok: js-tls-verification-disabled
  new tls.Agent({rejectUnauthorized: true});
}
