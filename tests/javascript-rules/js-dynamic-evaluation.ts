// Synthetic scanner cases only. Never execute.


function positive(value: string, req: any, db: any, node: any) {
  // ruleid: js-dynamic-evaluation
  eval(value);
}

function negative(value: string, req: any, db: any, node: any) {
  // ok: js-dynamic-evaluation
  JSON.parse(value);
}
