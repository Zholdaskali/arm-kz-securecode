// Synthetic scanner cases only. Never execute.


function positive(value, req, db, node) {
  // ruleid: js-dynamic-evaluation
  eval(value);
}

function negative(value, req, db, node) {
  // ok: js-dynamic-evaluation
  JSON.parse(value);
}
