// Synthetic code: never run.
export function positive(value) {
  // ruleid: js-dynamic-evaluation
  return eval(value);
}
export function negative(value) {
  // ok: js-dynamic-evaluation
  return JSON.parse(value);
}
