// Synthetic scanner cases only. Never execute.
const https = require("https");

function positive(value: string, req: any, db: any, node: any) {
  // ruleid: js-tls-verification-disabled
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
}

function negative(value: string, req: any, db: any, node: any) {
  // ok: js-tls-verification-disabled
  new https.Agent({rejectUnauthorized: true});
}
