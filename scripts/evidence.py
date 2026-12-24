"""Runs the macOS checks of one exact Deciplain commit on CircleCI and records what really happened.

    evidence.py begin        the machine is native Apple Silicon macOS; the source is exactly TARGET_SHA and clean
    evidence.py run STEP     runs scripts/steps/STEP.sh and records its result
    evidence.py finish       judges everything, writes out/evidence.json and out/SHA256SUMS, fails unless all passed

A step that is missing, skipped, stopped or cancelled is never a pass. The record is CircleCI evidence of the level
"ci" (a hosted machine). It is not GitHub build provenance and not a test on a real person's Mac.
"""
from __future__ import annotations

import collections
import hashlib
import json
import os
import platform
import re
import secrets
import signal
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "out"
WORK = Path(os.environ.get("DECIPLAIN_CI_WORK") or Path.home() / "deciplain-ci")
TREE = WORK / "deciplain"
STATE = WORK / "state.json"
SHA = re.compile(r"[0-9a-f]{40}")
LIMITS = {"dependencies": 420, "interface": 300, "mechanisms": 240, "suite": 720, "package": 420, "app_smoke": 420,
          "app_sandbox": 180, "security": 420, "update": 420}  # seconds; a hanging step must not eat the free credits
PRIVATE_ENV = re.compile(r"TOKEN|SECRET|PASSWORD|CONTINUATION|CREDENTIAL|_KEY$", re.I)


def strict_json(text):
    """JSON in which a name given twice in one object is an error. Python would silently keep the last one, so a
    FAIL followed by a PASS would read as PASS."""
    def pairs(items):
        d = dict(items)
        if len(d) != len(items):
            raise ValueError("the same name appears twice in one JSON object")
        return d
    return json.loads(text, object_pairs_hook=pairs)


def policy() -> dict:
    return strict_json((ROOT / "policy.json").read_text(encoding="utf-8"))


def load() -> dict:
    return json.loads(STATE.read_text(encoding="utf-8")) if STATE.is_file() else {}


def save(state: dict) -> None:
    STATE.parent.mkdir(parents=True, exist_ok=True)
    STATE.write_text(json.dumps(state, indent=1), encoding="utf-8")


def child_env(**extra) -> dict:
    """The checked code gets no token of this job (CircleCI puts identity tokens in the environment)."""
    return {**{k: v for k, v in os.environ.items() if not PRIVATE_ENV.search(k)}, **extra}


def out_of(*cmd, timeout=60) -> str:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return p.stdout.strip() if p.returncode == 0 else ""


def machine() -> dict:
    def number(name):
        v = out_of("sysctl", "-n", name)
        return int(v) if v.isdigit() else None
    return {"system": platform.system(), "architecture": platform.machine(), "macos": platform.mac_ver()[0],
            "macos_build": out_of("sw_vers", "-buildVersion"), "translated_by_rosetta": number("sysctl.proc_translated"),
            "arm64_hardware": number("hw.optional.arm64"), "chip": out_of("sysctl", "-n", "machdep.cpu.brand_string"),
            "cpus": number("hw.ncpu"), "memory_gb": round((number("hw.memsize") or 0) / 2**30, 1),
            "python": platform.python_version()}


def machine_problems(m: dict) -> list:
    bad = []
    if m.get("system") != "Darwin":
        bad.append("this is not macOS")
    if m.get("architecture") != "arm64" or m.get("arm64_hardware") != 1:
        bad.append("this is not Apple Silicon")
    if m.get("translated_by_rosetta") not in (0, None):
        bad.append("the process is translated by Rosetta")
    return bad


def source_problems(tree: Path, sha: str) -> list:
    if not SHA.fullmatch(sha):
        return ["the commit to check is not a full commit id"]
    bad = []
    if out_of("git", "-C", str(tree), "rev-parse", "HEAD") != sha:
        bad.append("the checked-out commit is not the requested one")
    p = subprocess.run(["git", "-C", str(tree), "status", "--porcelain", "--untracked-files=no"], capture_output=True, text=True)
    if p.returncode or p.stdout.strip():
        bad.append("tracked source files were changed")
    return bad


def prepare_keychain() -> str:
    """Deciplain uses the default keychain. On a hosted machine that one can be locked; then a temporary keychain
    becomes the default. The check itself stays the same: Deciplain's real Keychain code against a real keychain."""
    item = ["-a", "deciplain-ci-probe", "-s", "deciplain-ci-probe"]
    def ok(*cmd):
        try:
            return subprocess.run(["security", *cmd], capture_output=True, timeout=20, stdin=subprocess.DEVNULL).returncode == 0
        except subprocess.TimeoutExpired:
            return False
    if ok("add-generic-password", *item, "-w", "probe") and ok("delete-generic-password", *item):
        return "login keychain of the hosted machine"
    name, word = "deciplain-ci.keychain-db", secrets.token_urlsafe(24)
    steps = (("create-keychain", "-p", word, name), ("set-keychain-settings", name), ("unlock-keychain", "-p", word, name),
             ("list-keychains", "-d", "user", "-s", name), ("default-keychain", "-d", "user", "-s", name))
    return "temporary keychain (the login keychain was not usable)" if all([ok(*s) for s in steps]) else "no usable keychain"


def begin() -> int:
    if STATE.exists() or OUT.exists():
        print("not begun: this machine already holds a run; results of two runs must not mix")
        state = load()
        save({**state, "steps": state.get("steps", {}), "begin_problems": state.get("begin_problems", []) + ["begun twice"]})
        return 1
    sha, repo = os.environ.get("TARGET_SHA", ""), policy()["canonical_repository"]
    OUT.mkdir(exist_ok=True)
    WORK.mkdir(parents=True, exist_ok=True)
    m = machine()
    print(json.dumps(m, indent=1))
    problems = machine_problems(m)
    if SHA.fullmatch(sha) and not problems:
        subprocess.run(["git", "clone", "--quiet", "--no-checkout", repo + ".git", str(TREE)], check=True, timeout=300)
        subprocess.run(["git", "-C", str(TREE), "checkout", "--quiet", "--detach", sha], check=True, timeout=120)
        if not out_of("git", "-C", str(TREE), "for-each-ref", "--contains", sha, "refs/remotes/origin", "refs/tags"):
            problems.append("the commit is on no branch or tag of the canonical repository")
    problems += source_problems(TREE, sha)
    save({"machine": m, "commit": sha, "started": time.time(), "steps": {}, "begin_problems": problems,
          "keychain": prepare_keychain() if not problems else "not prepared"})
    print("\n".join(problems) or f"native Apple Silicon macOS; source is exactly {sha}")
    return 1 if problems else 0


def run(step: str) -> int:
    state = load()
    if step not in LIMITS:
        raise SystemExit(f"unknown step {step}")
    if not state or state.get("begin_problems"):
        print("not run: the machine or the source was not accepted")
        return 1
    pol = policy()
    modules = " ".join(pol["mandatory_modules"]) if os.environ.get("SUITE") == "mandatory" else ""
    env = child_env(TREE=str(TREE), WORK=str(WORK), OUT=str(OUT), SUITE_MODULES=modules,
                    SECURITY_MODULES=" ".join(pol["mandatory_modules"]))
    if step in state["steps"]:  # a second try must not replace the first result
        state["steps"][step] = {"status": "FAIL", "problems": ["the step was started twice"]}
        save(state)
        print(f"FAIL {step}: started twice")
        return 1
    state["steps"][step] = {"status": "started"}  # stays so when the job is stopped here
    save(state)
    t = time.time()
    p = subprocess.Popen(["/bin/sh", "-eu", str(ROOT / "scripts/steps" / f"{step}.sh")], env=env, cwd=WORK,
                         stdin=subprocess.DEVNULL, start_new_session=True)
    try:
        rc, note = p.wait(timeout=LIMITS[step]), ""
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL)
        p.wait()
        rc, note = 124, f"stopped after {LIMITS[step]} seconds"
    problems = step_problems(step, pol, OUT, os.environ.get("SUITE", "")) if rc == 0 else [note or f"exit code {rc}"]
    state["steps"][step] = {"status": "FAIL" if problems else "PASS", "seconds": round(time.time() - t, 1),
                            **({"problems": problems[:40]} if problems else {})}
    save(state)
    print(f"{state['steps'][step]['status']} {step} ({state['steps'][step]['seconds']} s)", *problems[:40], sep="\n  ")
    return 1 if problems else 0


# ---- judging the reports -------------------------------------------------------------------------------------------

def report_problems(path: Path, required) -> list:
    """Each required check must be there exactly once and say PASS; no other check may say anything but PASS or INFO.
    A check reported twice fails, whatever the two results say."""
    try:
        data = strict_json(path.read_text(encoding="utf-8"))
        rows = [(r["check"], r["status"]) for r in data["results"]]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return [f"{path.name}: no usable report ({type(exc).__name__}: {exc})"[:300]]
    names = [n for n, _ in rows]
    status = dict(rows)
    bad = [f"{n}: reported {names.count(n)} times ({', '.join(str(s) for m, s in rows if m == n)})"
           for n in sorted(set(names)) if names.count(n) > 1]
    bad += [f"{name}: {status.get(name, 'missing')}" for name in required if status.get(name) != "PASS"]
    bad += [f"{n}: {s}" for n, s in rows if n not in required and s not in ("PASS", "INFO")]
    if data.get("passed", True) is not True:
        bad.append(f"{path.name}: the report itself says it did not pass")
    counts = data.get("counts")
    if counts is not None and counts != {k: sum(s == k for _, s in rows) for k in counts}:
        bad.append(f"{path.name}: the totals contradict the results")
    return bad


def suite_problems(folder: Path, pol: dict, suite: str, tree: Path | None = None) -> list:
    """Only "pass" is a pass. A skip counts as "not for macOS" only if a person reviewed that very test and reason."""
    try:
        rows = [strict_json(x) for x in (folder / "results.jsonl").read_text(encoding="utf-8").splitlines()]
        summary = strict_json((folder / "summary.json").read_text(encoding="utf-8"))
        done, total, counts = summary["modules_done"], summary["modules_total"], summary["counts"]
        ids = collections.Counter((r["id"], r["module"], r["status"])[0] for r in rows)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return [f"no usable test record ({type(exc).__name__})"]
    reviewed = {t: why for why, tests in pol["reviewed_skips"].items() for t in tests}
    bad = [] if done == total and total else [f"only {done} of {total} test modules finished"]
    bad += [f"test reported {n} times: {t}" for t, n in ids.items() if n > 1]
    seen = collections.Counter(r["status"] for r in rows)
    if {k: v for k, v in counts.items() if v} != dict(seen) or len({r["module"] for r in rows}) != done:
        bad.append("the totals contradict the single test results")
    passed = {}
    for r in rows:
        if r["id"] != r["module"] and not r["id"].startswith(r["module"] + "."):
            bad.append(f"test listed under another module: {r['id']}")
        if r["status"] == "pass":
            passed[r["module"]] = passed.get(r["module"], 0) + 1
        elif r["status"] == "skip" and r["id"] in reviewed and r.get("message", "") == reviewed[r["id"]]:
            continue
        elif r["status"] == "skip":
            bad.append(f"skipped without review: {r['id']}: {r.get('message', '')[:160]}")
        else:
            bad.append(f"{r['status']}: {r['id']}: {r.get('message', '')[:160]}")
    bad += [f"mandatory module without a passed test: {m}" for m in pol["mandatory_modules"] if not passed.get(m)]
    if suite != "mandatory":
        have = len(list(((tree or TREE) / "tests").glob("test_*.py")))
        if total != have or not have:
            bad.append(f"the full suite was asked for: {total} of {have} test modules ran")
    return bad


def step_problems(step: str, pol: dict, out: Path, suite: str) -> list:
    if step == "mechanisms":
        return report_problems(out / "macos_mechanisms.json", pol["required_mechanisms"])
    if step == "app_smoke":
        return report_problems(out / "app_smoke.json", pol["required_app_smoke"])
    if step == "app_sandbox":
        return report_problems(out / "app_sandbox.json", pol["required_app_sandbox"])
    if step == "security":
        return suite_problems(out / "security", pol, "mandatory")
    if step == "update":
        return report_problems(out / "update.json", pol["required_update"])
    if step == "suite":
        return suite_problems(out / "suite", pol, suite)
    if step == "package":
        n = len(list(out.glob("*.dmg")))
        return [] if n == 1 else [f"{n} disk images instead of one"]
    return []


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def checksum_problems(out: Path, files: dict) -> list:
    """files: name -> SHA-256 of everything received except SHA256SUMS itself. The list must name exactly these."""
    bad, sums = [], {}
    for line in (out / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
        digest, _, name = line.partition("  ")
        if name in sums:
            bad.append(f"a file is listed twice in the checksums: {name}")
        sums[name] = digest
    return bad + ([] if sums == files else ["the files do not match the checksums"])


def release_problems(out: Path, files: dict, pol: dict, commit: str, harness: str, tree: Path | None = None) -> list:
    """Judges received evidence again, from its files. The verdict written inside it is never enough. With the source
    tree at hand, the version and the number of test modules are compared with it too."""
    bad = []

    def need(ok, text):
        if not ok:
            bad.append(text)

    e = strict_json((out / "evidence.json").read_text(encoding="utf-8"))
    need(e.get("schema") == "deciplain.external-ci/1" and e.get("provider") == "CircleCI", "unknown kind of evidence")
    need(e.get("evidence_level") == "ci", "the evidence level is wrong")
    need(e.get("verdict") == "PASS" and not e.get("problems"), "the run's own verdict is not PASS")
    need(SHA.fullmatch(commit) and e.get("commit") == commit, "the evidence is for another commit")
    need(same_repo(e.get("repository"), pol["canonical_repository"]), "the evidence is for another repository")
    need(SHA.fullmatch(harness) and (e.get("harness") or {}).get("commit") == harness,
         "the evidence names another check configuration")
    need(e.get("suite") == "full", "only the full test suite counts for a release")
    bad.extend(machine_problems(e.get("machine") or {}))
    need(set(e.get("steps") or {}) == set(pol["required_steps"]), "the recorded steps are not exactly the required ones")
    for step in pol["required_steps"]:
        need(((e.get("steps") or {}).get(step) or {}).get("status") == "PASS", f"step without a pass: {step}")
    for name, required in (("macos_mechanisms", "required_mechanisms"), ("app_smoke", "required_app_smoke"),
                           ("app_sandbox", "required_app_sandbox"), ("update", "required_update")):
        bad.extend(report_problems(out / f"{name}.json", pol[required]))
    bad.extend(suite_problems(out / "security", pol, "mandatory"))
    # Without the source tree the module count cannot be compared here; the run itself compared it.
    bad.extend(suite_problems(out / "suite", pol, "full" if tree else "mandatory", tree))
    if tree:
        need((tree / "VERSION").read_text(encoding="utf-8").strip() == e.get("version"), "the evidence is for another version")
    dmg = f"Deciplain-{e.get('version')}-macos-arm64-experimental.dmg"
    packages = e.get("packages") or []
    need([p.get("name") for p in packages] == [dmg] and files.get(dmg) == packages[0].get("sha256"),
         "the disk image is missing or differs from the evidence")
    return bad


def same_repo(url: str, wanted: str) -> bool:
    norm = lambda x: re.sub(r"^(?:https://github\.com/|git@github\.com:)", "", x or "").removesuffix(".git").lower()  # noqa: E731
    return norm(url) == norm(wanted)


def verdict(state: dict, pol: dict, out: Path, suite: str) -> list:
    if not state:
        return ["the run never began"]
    bad = list(state.get("begin_problems", []))
    bad += [f"unknown step: {s}" for s in state.get("steps", {}) if s not in pol["required_steps"]]
    for step in pol["required_steps"]:
        s = state.get("steps", {}).get(step, {}).get("status", "missing")
        problems = step_problems(step, pol, out, suite) if s == "PASS" else []  # judged again from the files
        bad += [f"{step}: {s}"] if s != "PASS" else [f"{step}: {p}" for p in problems]
    return bad


def finish() -> int:
    pol, state, suite = policy(), load(), os.environ.get("SUITE", "")
    OUT.mkdir(exist_ok=True)
    problems = verdict(state, pol, OUT, suite)
    version = (TREE / "VERSION").read_text(encoding="utf-8").strip() if (TREE / "VERSION").is_file() else ""
    if state:
        problems += source_problems(TREE, state["commit"])
    dmgs = sorted(OUT.glob("*.dmg"))
    if [d.name for d in dmgs] != [f"Deciplain-{version}-macos-arm64-experimental.dmg"]:
        problems.append("the disk image is missing or its name does not match VERSION")
    summary = OUT / "suite/summary.json"
    node = WORK / "node-version"
    evidence = {
        "schema": "deciplain.external-ci/1", "provider": "CircleCI", "evidence_level": "ci",
        "statement": "Built and tested on a CircleCI hosted machine. Not GitHub build provenance, not a real-device test, "
                     "not an official download: official downloads are only on Deciplain's GitHub Releases page.",
        "verdict": "FAIL" if problems else "PASS", "problems": problems[:200],
        "repository": pol["canonical_repository"], "commit": state.get("commit", ""), "version": version,
        "suite": suite, "enough_for_a_release": not problems and suite == "full",
        "reason": os.environ.get("REASON", ""),
        "harness": {"repository": pol["harness_repository"], "commit": os.environ.get("HARNESS_SHA", "")},
        "circleci": {"pipeline_id": os.environ.get("PIPELINE_ID", ""), "workflow_id": os.environ.get("CIRCLE_WORKFLOW_ID", ""),
                     "job": os.environ.get("CIRCLE_JOB", ""), "job_number": os.environ.get("CIRCLE_BUILD_NUM", "")},
        "machine": state.get("machine", {}), "keychain": state.get("keychain", ""),
        "node": node.read_text(encoding="utf-8").strip() if node.is_file() else "",
        "steps": state.get("steps", {}),
        "tests": json.loads(summary.read_text(encoding="utf-8"))["counts"] if summary.is_file() else {},
        "seconds": round(time.time() - state["started"], 1) if state else None,
        "packages": [{"name": d.name, "size": d.stat().st_size, "sha256": sha256(d)} for d in dmgs],
    }
    (OUT / "evidence.json").write_text(json.dumps(evidence, indent=1) + "\n", encoding="utf-8")
    files = sorted(p for p in OUT.rglob("*") if p.is_file() and p.name != "SHA256SUMS")
    (OUT / "SHA256SUMS").write_text("".join(f"{sha256(p)}  {p.relative_to(OUT).as_posix()}\n" for p in files), encoding="utf-8")
    print(json.dumps({k: evidence[k] for k in ("verdict", "problems", "commit", "suite", "machine", "keychain", "tests",
                                               "steps", "packages", "seconds")}, indent=1))
    return 1 if problems else 0


if __name__ == "__main__":
    what = sys.argv[1:]
    if what == ["begin"]:
        sys.exit(begin())
    if what == ["finish"]:
        sys.exit(finish())
    if len(what) == 2 and what[0] == "run":
        sys.exit(run(what[1]))
    sys.exit(__doc__)
