"""A project folder inside an existing git repo gets no nested .git; one outside gets its own."""

from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
from unittest.mock import patch
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "server"))

fails = 0
with tempfile.TemporaryDirectory() as t:
    outer = os.path.join(t, "infra")
    os.makedirs(os.path.join(outer, "ansible"))
    subprocess.run(["git", "init", "-q"], cwd=outer, check=True)
    for proj, want_git in (
        (os.path.join(outer, "ansible"), False),
        (os.path.join(t, "standalone"), True),
    ):
        env = dict(
            os.environ,
            ASM_PROJECT=proj,
            ASM_STATE=os.path.join(t, "state-" + os.path.basename(proj)),
        )
        code = "import ansible_safe_mcp as m; c = m.Config(); c.setup()"
        subprocess.run(
            [sys.executable, "-c", code],
            env=env,
            cwd=os.path.join(HERE, "..", "server"),
            check=True,
            capture_output=True,
        )
        has = os.path.isdir(os.path.join(proj, ".git"))
        ok = has == want_git
        fails += not ok
        print(
            "%s %s: own .git %s"
            % ("PASS" if ok else "FAIL", os.path.basename(proj), has)
        )
    import ansible_safe_mcp as m

    def git(*args):
        return subprocess.check_output(["git", *args], cwd=proj).decode().strip()

    def refused(call, detail):
        try:
            call()
        except m.ToolError as err:
            assert detail in str(err) and "private diagnostic" not in str(err), err
        else:
            raise AssertionError("expected refusal")

    with patch.dict(os.environ, env):
        server = m.Server()
    root = Path(proj)
    rel = "checks/linux/sample.sh"
    target = root / rel

    def write(content):
        server.t_playbook(dict(action="write", path=rel, content=content))

    def delete():
        server.t_playbook(dict(action="delete", path=rel))

    other = root / "roles" / "other"
    other.write_text("staged")
    git("add", "roles/other")
    other.write_text("unstaged")
    index = git("ls-files", "-s", "roles/other")
    write("first")
    assert git("ls-tree", "-r", "--name-only", "HEAD") == rel
    first = git("rev-parse", "HEAD")
    write("first")
    assert first == git("rev-parse", "HEAD")
    write("second")
    assert git("show", "HEAD:" + rel) == "second"
    target.write_text("manual")
    if (target.parent / "Sample.sh").exists():
        refused(
            lambda: server._save_project_file("checks/linux/Sample.sh", None),
            "exact spelling",
        )
        assert target.read_text() == "manual"
    refused(delete, "local changes")
    git("add", rel)
    target.write_text("second")
    refused(lambda: write("third"), "local changes")
    assert git("show", ":" + rel) == "manual" and target.read_text() == "second"
    git("reset", "-q", "HEAD", "--", rel)
    delete()
    assert not target.exists() and not git("ls-tree", "-r", "--name-only", "HEAD")
    target.write_text("untracked")
    refused(lambda: write("replacement"), "local changes")
    assert target.read_text() == "untracked"
    target.unlink()

    with (
        patch.object(server, "_resolve", return_value=[]),
        ThreadPoolExecutor(2) as pool,
    ):
        results = list(
            pool.map(
                lambda step: server.t_hands(
                    dict(hosts="example", steps=[step], why="same name")
                ),
                ["echo one", "echo two"],
            )
        )
    assert all("did not run" in result for result in results)
    files = list((root / "oneoffs").glob("*.yml"))
    assert len(files) == 2 and files[0].read_text() != files[1].read_text()
    for file in files:
        assert git("show", "HEAD:oneoffs/" + file.name) == file.read_text().strip()
    assert (
        git("ls-files", "-s", "roles/other") == index
        and other.read_text() == "unstaged"
    )
    assert git("diff", "--cached", "--name-only") == "roles/other"
    print("PASS scoped create, no-op, update, conflict, delete and concurrent hands")

    (root / ".gitignore").write_text(rel + "\n")
    refused(lambda: write("ignored"), "ignored file")
    assert not target.exists()
    (root / ".gitignore").unlink()
    target.symlink_to(other)
    refused(lambda: write("redirected"), "symlink")
    assert other.read_text() == "unstaged"
    target.unlink()
    print("PASS ignored path and symlink refused before write")

    real_link = os.link

    def competing_link(source, destination):
        real_link(source, destination)
        target.write_text("from editor")
        git("add", rel)

    with patch.object(os, "link", competing_link):
        refused(lambda: write("generated"), "index changed")
    assert git("show", ":" + rel) == target.read_text() == "from editor"
    git("reset", "-q", "HEAD", "--", rel)
    target.unlink()
    print("PASS competing index update retained")

    real_run = subprocess.run

    def late_edit(args, **kwargs):
        if "commit" in args:
            target.write_text("from editor")
        return real_run(args, **kwargs)

    with patch.object(subprocess, "run", late_edit):
        refused(lambda: write("generated"), "commit differs")
    assert target.read_text() == "from editor"
    assert git("ls-files", "-s", "roles/other") == index
    delete()
    print("PASS edit during commit cannot be reported as the requested write")

    hook = root / ".git/hooks/pre-commit"
    hook.parent.mkdir(exist_ok=True)
    git("config", "core.hooksPath", str(hook.parent))
    hook.write_text("#!/bin/sh\necho private diagnostic >&2\nexit 1\n")
    hook.chmod(0o700)
    before = git("rev-parse", "HEAD")
    refused(lambda: write("pending"), "commit unconfirmed")
    assert git("rev-parse", "HEAD") == before and target.read_text() == "pending"
    assert git("ls-files", "-s", "roles/other") == index
    print("PASS hook failure leaves work visible without exposing output")
print("project-in-repo: %s" % ("all passed" if not fails else "%d failed" % fails))
sys.exit(1 if fails else 0)
