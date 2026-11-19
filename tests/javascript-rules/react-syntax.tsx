// Syntax regression only; no React installation or execution.
export function positive({expression}: {expression: string}) {
  // ruleid: js-dynamic-evaluation
  const result = eval(expression);
  return <span>{result}</span>;
}
export function negative({expression}: {expression: string}) {
  // ok: js-dynamic-evaluation
  const result = JSON.parse(expression);
  return <span>{String(result)}</span>;
}
