// Syntax regression only; no React installation or execution.
export function positive({expression}) {
  // ruleid: js-dynamic-evaluation
  const result = eval(expression);
  return <span>{result}</span>;
}
export function negative({expression}) {
  // ok: js-dynamic-evaluation
  const result = JSON.parse(expression);
  return <span>{String(result)}</span>;
}
