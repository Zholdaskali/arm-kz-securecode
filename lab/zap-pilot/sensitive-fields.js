// AFM research rule, not a built-in ZAP capability. Synthetic lab only.
const Metadata = Java.type('org.zaproxy.addon.commonlib.scanrules.ScanRuleMetadata');
function getMetadata() {
  return Metadata.fromYaml(`id: 900001
name: AFM research sensitive information fields
status: alpha
description: JSON response exposes fields requiring application-specific review.
solution: Use an explicit response DTO and verify authorization of sensitive properties.
risk: HIGH
confidence: MEDIUM
cweId: 200
wascId: 13
references:
  - https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/
`);
}
function scan(ps,msg,src) {
  if (msg.getResponseHeader().getStatusCode() !== 200) return;
  if (!String(msg.getResponseHeader().getHeader('Content-Type')).includes('application/json')) return;
  const body=String(msg.getResponseBody());
  if (/"(passwordHash|verificationToken|iin|phone)"\s*:/.test(body)) {
    ps.newAlert().setEvidence('Sensitive JSON field present; value intentionally omitted.').raise();
  }
}
