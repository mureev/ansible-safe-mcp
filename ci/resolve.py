"""Resolve the installation range and test matrices without executing project code."""

import json
import re
import subprocess
import sys
from pathlib import Path


def versions(row, key, minors):
    prefix = key + ": "
    if not row.startswith(prefix):
        raise ValueError("review matrix key")
    values = json.loads(row[len(prefix) :])
    if (
        not isinstance(values, list)
        or len(values) != len(minors)
        or any(
            not isinstance(v, str) or not re.fullmatch(rf"2\.{minor}\.[0-9]+", v)
            for minor, v in zip(minors, values)
        )
    ):
        raise ValueError("review matrix versions")
    return values


def inputs(installer, workflow):
    lines = [
        row.strip() for row in installer.splitlines() if re.search(r"\bpip\d*\b", row)
    ]
    rule = re.search(r'"(ansible-core>=\d+\.\d+,<\d+\.\d+)"', installer)
    if not rule or lines != [
        'if [ -n "$UV" ]; then "$UV" pip install -q --python "$VENV/bin/python" '
        + rule[0],
        'else "$VENV/bin/python" -m pip install -q ' + rule[0] + "; fi",
    ]:
        raise ValueError("review installer inputs")
    # Only the reviewed, single-line folded run blocks are supported.
    commands = []
    rows = workflow.splitlines()
    for i, row in enumerate(rows):
        if not re.search(r"\bpip\d*\b", row):
            continue
        if (
            i == 0
            or rows[i - 1] not in ("        run: >-", "      - run: >-")
            or not row.startswith("          python ")
        ):
            raise ValueError("review pip block")
        following = next((line for line in rows[i + 1 :] if line.strip()), "")
        if following.startswith("          "):
            raise ValueError("review continued install command")
        commands.append(row.strip())
    matrices = [
        row.strip()
        for row in workflow.splitlines()
        if re.match(r"\s*(?:ansible|core):", row)
    ]
    collection = bool(re.search(r"(?m)^  collection:", workflow))
    if len(matrices) != 1 + collection or len(commands) != len(matrices):
        raise ValueError("review matrix inputs")
    prefix = "python -m pip install --only-binary=:all: "
    install = re.fullmatch(
        prefix
        + r"((?:[a-zA-Z0-9][a-zA-Z0-9_-]*==[0-9]+\.[0-9]+\.[0-9]+ )+)ansible-core==\$\{\{ matrix.ansible \}\}",
        commands[0],
    )
    if not install:
        raise ValueError("review offline install")
    runs = {"installer": [rule[1]]}
    for side, version in zip(
        ("minimum", "maximum"), versions(matrices[0], "ansible", (17, 21))
    ):
        runs[side] = [*install[1].split(), "ansible-core==" + version]
    if collection:
        selector = "python-version: ${{ startsWith(matrix.core, '2.22.') && '3.13' || '3.12' }}"
        if selector not in workflow.split("  collection:", 1)[1]:
            raise ValueError("review collection Python versions")
        if commands[1] != prefix + "ansible-core==${{ matrix.core }}":
            raise ValueError("review collection install")
        for version in versions(matrices[1], "core", range(17, 23)):
            runs["collection-" + version] = ["ansible-core==" + version]
    return runs


def environments(tree):
    return inputs(
        (tree / "install.sh").read_text(),
        (tree / ".github/workflows/offline-tests.yml").read_text(),
    )


def resolve(tree, output):
    runs = environments(tree)
    for name, specs in runs.items():
        dest = output / name
        dest.mkdir()
        report = dest / "resolution.json"
        subprocess.run(
            [
                sys.executable,
                "-m",
                "pip",
                "install",
                "--dry-run",
                "--ignore-installed",
                "--quiet",
                "--only-binary=:all:",
                *(
                    ["--python-version", "3.13"]
                    if name.startswith("collection-2.22.")
                    else []
                ),
                "--report",
                str(report),
                *specs,
            ],
            check=True,
        )
        records = [row["metadata"] for row in json.loads(report.read_text())["install"]]
        (dest / "requirements.txt").write_text(
            "".join(f"{r['name']}=={r['version']}\n" for r in records)
        )
        report.unlink()


if __name__ == "__main__":
    resolve(Path(sys.argv[1]), Path(sys.argv[2]))
