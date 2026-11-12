// Synthetic scanner cases only. Never execute.


function positive(value: string, req: any, db: any, node: any) {
  // ruleid: js-request-sql-input
  db.query("SELECT id FROM users WHERE name=" + req.query.name);
}

function negative(value: string, req: any, db: any, node: any) {
  // ok: js-request-sql-input
  db.query("SELECT id FROM users WHERE name=?", [req.query.name]);
}
