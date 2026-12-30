"""Summarize scanner results without logging matched data."""

import collections
import json
import sys
from pathlib import Path

from resolve import environments


def inventory(report, expected):
    results = report["Results"]
    if not results:
        raise ValueError("missing dependency targets")
    packages = {}
    findings = collections.Counter()
    for result in results:
        target = Path(result["Target"]).parent.name
        if target not in expected or target in packages:
            raise ValueError("unexpected dependency target")
        names = {
            package["Name"].lower(): package["Version"]
            for package in result["Packages"]
        }
        for spec in expected[target]:
            name, pinned, version = spec.partition("==")
            if pinned and names.get(name.lower()) != version:
                raise ValueError("missing or incorrect pinned dependency")
        if not {"ansible-core", "jinja2", "pyyaml"} <= names.keys():
            raise ValueError("missing direct or transitive packages")
        packages[target] = len(names)
        for finding in result.get("Vulnerabilities", []):
            if finding["Severity"] in ("HIGH", "CRITICAL"):
                findings[
                    target.rsplit(".", 1)[0]
                    if target.startswith("collection-")
                    else target,
                    finding["PkgName"],
                    finding["VulnerabilityID"],
                    finding["Severity"],
                ] += 1
    if set(packages) != set(expected):
        raise ValueError("missing resolution")
    return findings, sum(packages.values())


def code(report, required=("server/ansible_safe_mcp.py", "clients/dsh/index.js")):
    paths = report["paths"]["scanned"]
    scanned = {p.removeprefix("/src/").removeprefix("./") for p in paths}
    if report["errors"] or not set(required) <= scanned:
        raise ValueError("missing or incomplete source scan")
    findings = collections.Counter()
    for finding in report["results"]:
        if finding["extra"]["severity"] == "ERROR":
            findings[
                finding["check_id"], finding["path"], finding["extra"]["lines"].strip()
            ] += 1
    return findings, len(paths)


def secrets(report):
    if not isinstance(report, list):
        raise ValueError("invalid secret report")
    return collections.Counter(
        (item["RuleID"], item["File"]) for item in report
    ), "tree"


def runtime_files(tree):
    files = {"server/ansible_safe_mcp.py", "clients/dsh/index.js"}
    for subdir in ("server", "collections", "clients"):
        files.update(
            str(f.relative_to(tree))
            for f in (tree / subdir).rglob("*.py")
            if "tests" not in f.parts
        )
    return files


def compare(directory):
    added = 0
    for name, parse, required in (
        ("Gitleaks", secrets, None),
        ("Trivy", inventory, environments),
        ("Semgrep", code, runtime_files),
    ):
        old, new = (
            parse(
                json.loads((directory / f"{side}-{name}.json").read_text()),
                *([required(directory.parent / side)] if required else []),
            )
            for side in ("base", "merge")
        )
        delta = (new[0] - old[0]).total()
        print(
            f"- {name} existing {old[0].total()}, introduced {delta}, scanned {old[1]} → {new[1]}"
        )
        added += delta
    history, _ = secrets(json.loads((directory / "history.json").read_text()))
    print(f"- Gitleaks history matches {history.total()}")
    return added + history.total()


if __name__ == "__main__":
    try:
        count = compare(Path(sys.argv[1]))
    except (KeyError, TypeError, ValueError, OSError):
        sys.exit("Incomplete scanner report")
    sys.exit(1 if count else 0)
