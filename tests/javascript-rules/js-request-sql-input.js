// Synthetic scanner cases only. Never execute.


function positive(value, req, db, node) {
  // ruleid: js-request-sql-input
  db.query("SELECT id FROM users WHERE name=" + req.query.name);
}

function negative(value, req, db, node) {
  // ok: js-request-sql-input
  db.query("SELECT id FROM users WHERE name=?", [req.query.name]);
}
