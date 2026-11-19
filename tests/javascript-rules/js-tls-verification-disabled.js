// Synthetic scanner cases only. Never execute.
const https = require("https");

function positive(value, req, db, node) {
  // ruleid: js-tls-verification-disabled
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
}

function negative(value, req, db, node) {
  // ok: js-tls-verification-disabled
  new https.Agent({rejectUnauthorized: true});
}
