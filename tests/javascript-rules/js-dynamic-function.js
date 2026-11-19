// Synthetic scanner cases only. Never execute.


function positive(value, req, db, node) {
  // ruleid: js-dynamic-function
  new Function("return " + value);
}

function negative(value, req, db, node) {
  // ok: js-dynamic-function
  JSON.parse(value);
}
