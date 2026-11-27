"""Validate scanner contracts without displaying findings or secret values."""
from securecode.shared.paths import repository_root
import argparse
import json
import sys
from pathlib import Path
from securecode.scanning.language_profiles import coverage


def require(condition):
    if not condition:
        raise ValueError("unexpected report structure")


def validate(name, data):
    if name == "semgrep":
        require(isinstance(data, dict))
        require(isinstance(data.get("results"), list))
        require(isinstance(data.get("errors"), list) and not data["errors"])
        paths = data.get("paths")
        require(isinstance(paths, dict) and isinstance(paths.get("scanned"), list))
        require(bool(paths["scanned"]) and all(isinstance(p, str) and p for p in paths["scanned"]))
        for item in data["results"]:
            require(isinstance(item, dict) and isinstance(item.get("check_id"), str)
                    and isinstance(item.get("path"), str) and isinstance(item.get("start"), dict))
            line = item["start"].get("line")
            require(type(line) is int and line > 0)
        return len(data["results"])
    if name == "trivy":
        require(isinstance(data, dict) and data.get("SchemaVersion") == 2)
        require(data.get("ArtifactType") == "filesystem" and isinstance(data.get("ArtifactName"), str))
        results = data.get("Results", [])
        require(isinstance(results, list))
        count = 0
        for item in results:
            require(isinstance(item, dict) and isinstance(item.get("Target"), str))
            packages = item.get('Packages')
            require(packages is None or isinstance(packages, list) and all(isinstance(p, dict) for p in packages))
            vulns = item.get("Vulnerabilities")
            if vulns is None:
                vulns = []
            require(isinstance(vulns, list))
            for vuln in vulns:
                require(isinstance(vuln, dict) and isinstance(vuln.get("VulnerabilityID"), str)
                        and isinstance(vuln.get("PkgName"), str) and isinstance(vuln.get("Severity"), str))
            count += len(vulns)
        return count
    require(name == "gitleaks")
    require(isinstance(data, list))
    for item in data:
        require(isinstance(item, dict) and isinstance(item.get("RuleID"), str)
                and isinstance(item.get("File"), str) and type(item.get("StartLine")) is int and item["StartLine"] > 0)
        # Gitleaks replaces the secret substring, retaining non-secret context.
        # Some rules match the whole token; generic-api-key also matches its key.
        match = item.get("Match")
        require(item.get("Secret") == "REDACTED" and isinstance(match, str)
                and "REDACTED" in match)
    return len(data)


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--reports',type=Path,default=repository_root()/'reports')
    args=parser.parse_args()
    failed = False
    manifest_path = args.reports/'run.json'
    manifest = json.loads(manifest_path.read_text()) if manifest_path.exists() else {}
    for name in ("semgrep", "trivy", "gitleaks"):
        label="OpenGrep" if name=="semgrep" and manifest.get("sast_engine",{}).get("name")=="opengrep" else name
        if name == 'trivy' and manifest.get('profile') == 'fast' and manifest.get('scanners', {}).get(name, {}).get('status') == 'skipped_profile':
            print('trivy: не запускался в fast-профиле; SCA не проверен')
            continue
        try:
            data = json.loads((args.reports / (name + ".json")).read_text())
            count = validate(name, data)
            if name == 'semgrep' and manifest.get('languages'):
                coverage(data, manifest['languages'])
            print(f"{label}: JSON корректен, находок: {count}")
        except (OSError, ValueError, TypeError, KeyError):
            print(f"{label}: отсутствующий, некорректный или ошибочный отчёт", file=sys.stderr)
            failed = True
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
