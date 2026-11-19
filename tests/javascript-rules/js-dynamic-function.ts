// Synthetic scanner cases only. Never execute.


function positive(value: string, req: any, db: any, node: any) {
  // ruleid: js-dynamic-function
  new Function("return " + value);
}

function negative(value: string, req: any, db: any, node: any) {
  // ok: js-dynamic-function
  JSON.parse(value);
}
