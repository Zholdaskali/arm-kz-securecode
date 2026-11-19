// Synthetic scanner cases only. Never execute.


function positive(value: string, req: any, db: any, node: any) {
  // ruleid: js-dom-html-input
  node.innerHTML = location.search;
}

function negative(value: string, req: any, db: any, node: any) {
  // ok: js-dom-html-input
  node.textContent = location.search;
}
