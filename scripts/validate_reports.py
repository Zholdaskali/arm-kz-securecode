"""Validate scanner contracts without displaying findings or secret values."""
import json
import sys
from pathlib import Path


def require(condition):
    if not condition:
        raise ValueError("unexpected report structure")


def validate(name, data):
    if name == "semgrep":
        require(isinstance(data, dict))
        require(isinstance(data.get("results"), list))
        require(isinstance(data.get("errors"), list) and not data["errors"])
        for item in data["results"]:
            require(isinstance(item, dict) and isinstance(item.get("check_id"), str)
                    and isinstance(item.get("path"), str) and isinstance(item.get("start"), dict))
        return len(data["results"])
    if name == "trivy":
        require(isinstance(data, dict) and data.get("SchemaVersion") == 2)
        require(data.get("ArtifactType") == "filesystem" and isinstance(data.get("ArtifactName"), str))
        results = data.get("Results", [])
        require(isinstance(results, list))
        count = 0
        for item in results:
            require(isinstance(item, dict) and isinstance(item.get("Target"), str))
            vulns = item.get("Vulnerabilities") or []
            require(isinstance(vulns, list))
            for vuln in vulns:
                require(isinstance(vuln, dict) and isinstance(vuln.get("VulnerabilityID"), str)
                        and isinstance(vuln.get("PkgName"), str) and isinstance(vuln.get("Severity"), str))
            count += len(vulns)
        return count
    require(isinstance(data, list))
    for item in data:
        require(isinstance(item, dict) and isinstance(item.get("RuleID"), str)
                and isinstance(item.get("File"), str) and isinstance(item.get("StartLine"), int))
        require(item.get("Secret") == "REDACTED" and item.get("Match") == "REDACTED")
    return len(data)


def main():
    failed = False
    for name in ("semgrep", "trivy", "gitleaks"):
        try:
            data = json.loads((Path("/reports") / (name + ".json")).read_text())
            count = validate(name, data)
            print(f"{name}: JSON корректен, находок: {count}")
        except (OSError, ValueError, TypeError, KeyError):
            print(f"{name}: отсутствующий, некорректный или ошибочный отчёт", file=sys.stderr)
            failed = True
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
