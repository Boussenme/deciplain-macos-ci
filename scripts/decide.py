"""Decides on Linux whether Deciplain needs a macOS run, and starts it for one exact commit.

A manual start always runs. A scheduled start runs when main changed, since the last commit that passed on macOS, in
any file that policy.json does not list as unrelated to macOS. When in doubt it runs. "Not needed" is never a pass:
this job only says that no run was started.
"""
from __future__ import annotations

import fnmatch
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SHA = re.compile(r"[0-9a-f]{40}")
CONTINUE = "https://circleci.com/api/v2/pipeline/continue"


def policy() -> dict:
    return json.loads((ROOT / "policy.json").read_text(encoding="utf-8"))


def git(repo, *args, check=True) -> str:
    p = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, timeout=300)
    if check and p.returncode:
        raise SystemExit(f"git {args[0]} failed: {p.stderr.strip()[-400:]}")
    return p.stdout.strip() if p.returncode == 0 else ""


def resolve(repo, wanted: str) -> str:
    """The full id of a commit that is on a branch or tag of the canonical repository. A commit that only exists in
    somebody's fork is refused: GitHub serves those too, by id."""
    wanted = wanted.strip() or "main"
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,120}", wanted) or ".." in wanted:
        raise SystemExit("the commit, tag or branch name is not valid")
    for name in (f"refs/remotes/origin/{wanted}", f"refs/tags/{wanted}", wanted if SHA.fullmatch(wanted) else ""):
        sha = git(repo, "rev-parse", "--verify", "--quiet", f"{name}^{{commit}}", check=False) if name else ""
        if SHA.fullmatch(sha):
            if git(repo, "for-each-ref", "--contains", sha, "refs/remotes/origin", "refs/tags"):
                return sha
            raise SystemExit("this commit is on no branch or tag of the canonical repository")
    raise SystemExit("no such commit, tag or branch in the canonical repository")


def relevant(files, unrelated) -> list:
    return [f for f in files if not any(fnmatch.fnmatchcase(f, pat) for pat in unrelated)]


def decide(repo, manual: bool, wanted: str, last_passed: str, unrelated) -> dict:
    sha = resolve(repo, wanted if manual else "main")
    on_main = bool(git(repo, "for-each-ref", "--contains", sha, "refs/remotes/origin/main"))
    out = {"target_sha": sha, "on_main": on_main}
    if manual:
        return {**out, "run": True, "reason": "started by hand"}
    known = bool(SHA.fullmatch(last_passed)) and bool(git(repo, "cat-file", "-t", last_passed, check=False))
    if not known:
        return {**out, "run": True, "reason": "no earlier pass on macOS is known"}
    if last_passed == sha:
        return {**out, "run": False, "reason": "this commit already passed on macOS"}
    files = relevant(git(repo, "diff", "--name-only", "--no-renames", last_passed, sha).splitlines(), unrelated)
    if not files:
        return {**out, "run": False, "reason": "only files unrelated to macOS changed since the last pass"}
    return {**out, "run": True, "reason": f"{len(files)} changed file(s) matter for macOS, for example {files[0]}"[:300]}


def start(decision: dict, key: str, opener=urllib.request.urlopen) -> None:
    body = {"continuation-key": key, "configuration": (ROOT / ".circleci/macos.yml").read_text(encoding="utf-8"),
            "parameters": {k: decision[k] for k in ("target_sha", "on_main", "reason")}}
    req = urllib.request.Request(CONTINUE, data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json", "Accept": "application/json"})
    with opener(req, timeout=60) as r:
        if r.status not in (200, 201, 202):
            raise SystemExit(f"CircleCI did not start the macOS workflow (HTTP {r.status})")


def main() -> int:
    p = policy()
    manual = os.environ.get("RUN_MACOS", "").strip().lower() in ("1", "true")
    saved = Path.home() / "macos-passed" / "sha"
    last = saved.read_text(encoding="utf-8").strip() if saved.is_file() else ""
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["git", "clone", "--quiet", "--filter=blob:none", "--no-checkout", p["canonical_repository"] + ".git",
                        tmp], check=True, timeout=300)
        d = decide(tmp, manual, os.environ.get("COMMIT", ""), last, p["unrelated_to_macos"])
    print(f"commit {d['target_sha']}: {'macOS run' if d['run'] else 'NO macOS run (this is not a macOS pass)'}: {d['reason']}")
    if d["run"]:
        start(d, os.environ["CIRCLE_CONTINUATION_KEY"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
