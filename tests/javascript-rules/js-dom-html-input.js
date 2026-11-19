// Synthetic scanner cases only. Never execute.


function positive(value, req, db, node) {
  // ruleid: js-dom-html-input
  node.innerHTML = location.search;
}

function negative(value, req, db, node) {
  // ok: js-dom-html-input
  node.textContent = location.search;
}
