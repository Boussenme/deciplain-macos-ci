"""Offline tests of the harness itself. Simulated data on any system: they say nothing about macOS.

    python3 -m unittest discover -s tests
"""
import base64
import copy
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import decide  # noqa: E402
import evidence as ev  # noqa: E402
import identity_check  # noqa: E402
import trust_gate as gate  # noqa: E402

POL = ev.policy()
MAC = {"system": "Darwin", "architecture": "arm64", "macos": "15.3.2", "arm64_hardware": 1, "translated_by_rosetta": 0}
COMMIT, HARNESS = "a" * 40, "b" * 40
WF, PIPE, SLUG = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222", "circleci/org/project"


def report(names, **other):
    return json.dumps({"results": [{"check": n, "status": other.get(n, "PASS")} for n in names]})


def good_output(out: Path, version="1.2.3"):
    (out / "suite").mkdir(parents=True)
    (out / "macos_mechanisms.json").write_text(report(POL["required_mechanisms"] + ["desktop_tools_present"],
                                                      desktop_tools_present="INFO"))
    (out / "app_smoke.json").write_text(report(POL["required_app_smoke"]))
    (out / "app_sandbox.json").write_text(report(POL["required_app_sandbox"] + ["earlier_setting"], earlier_setting="INFO"))
    (out / "update.json").write_text(report(POL["required_update"]))
    rows = [{"id": f"{m}.C.t", "module": m, "status": "pass"} for m in POL["mandatory_modules"]]
    why, tests = next(iter(POL["reviewed_skips"].items()))
    rows.append({"id": tests[0], "module": ".".join(tests[0].split(".")[:2]), "status": "skip", "message": why})
    write_rows(out, rows)
    write_rows(out, rows[:len(POL["mandatory_modules"])], folder="security")
    (out / f"Deciplain-{version}-macos-arm64-experimental.dmg").write_bytes(b"disk image")
    return rows


def count(rows):
    return {s: sum(r["status"] == s for r in rows) for s in {r["status"] for r in rows} | {"fail"}}


def write_rows(out, rows, done=None, folder="suite"):
    (out / folder).mkdir(parents=True, exist_ok=True)
    mods = {r["module"] for r in rows}
    (out / folder / "results.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    (out / folder / "summary.json").write_text(json.dumps({"modules_done": len(mods) if done is None else done,
                                                        "modules_total": len(mods), "counts": count(rows)}))


class Repo(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.tmp = Path(t.name)

    def git(self, *a, cwd=None):
        env = {**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
               "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}
        return subprocess.run(["git", *a], cwd=cwd or self.origin, env=env, check=True, capture_output=True, text=True).stdout.strip()

    def commit(self, path, text="x"):
        f = self.origin / path
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text)
        self.git("add", "-A")
        self.git("commit", "-qm", path)
        return self.git("rev-parse", "HEAD")

    def make(self):
        self.origin = self.tmp / "origin"
        self.origin.mkdir()
        self.git("init", "-q", "-b", "main")
        return self.commit("backend/a.py")

    def clone(self):
        c = self.tmp / f"clone{len(list(self.tmp.iterdir()))}"
        self.git("clone", "-q", str(self.origin), str(c), cwd=self.tmp)
        return c


class DecideTests(Repo):
    def ask(self, last="", manual=False, wanted=""):
        return decide.decide(self.clone(), manual, wanted, last, POL["unrelated_to_macos"])

    def test_only_unrelated_changes_start_nothing(self):
        first = self.make()
        for p in ("docs/a.md", "README.md", "frontend/src/styles.css", "packaging/windows/x.py", ".github/workflows/ci.yml"):
            self.commit(p)
        self.assertFalse(self.ask(first)["run"])

    def test_changes_that_matter_or_are_unknown_start_a_run(self):
        first = self.make()
        for p in ("backend/platform_support/sandbox_macos.py", "integration/x.py", "packaging/macos/build_app.sh", "VERSION",
                  "requirements.txt", "frontend/package-lock.json", "tests/test_platform_x2.py", "something/new.bin"):
            sha = self.commit(p)
            d = self.ask(first)
            self.assertTrue(d["run"] and d["target_sha"] == sha and d["on_main"], p)
            first = sha

    def test_unknown_history_runs_and_same_commit_does_not(self):
        first = self.make()
        self.assertTrue(self.ask("")["run"])
        self.assertTrue(self.ask("c" * 40)["run"])
        self.assertFalse(self.ask(first)["run"])

    def test_manual_run_of_a_branch_is_exact_and_not_main(self):
        self.make()
        self.git("checkout", "-qb", "work/x")
        sha = self.commit("docs/a.md")
        for wanted in ("work/x", sha):
            d = self.ask(manual=True, wanted=wanted)
            self.assertEqual((d["run"], d["target_sha"], d["on_main"]), (True, sha, False))

    def test_commit_outside_every_branch_and_bad_names_are_refused(self):
        self.make()
        lost = self.commit("backend/evil.py")
        self.git("reset", "-q", "--hard", "HEAD~1")
        c = self.clone()
        self.git("fetch", "-q", "origin", lost, cwd=c)  # as GitHub serves a fork's commit
        for wanted in (lost, "d" * 40, "no-such", "--upload-pack=x", "a..b", "x;y"):
            with self.assertRaises(SystemExit, msg=wanted):
                decide.resolve(c, wanted)

    def test_start_sends_the_macos_workflow_and_never_prints_the_key(self):
        seen = []

        class Answer:
            status = 202
            __enter__ = lambda s: s
            __exit__ = lambda s, *a: None

        with mock.patch("builtins.print") as p:
            decide.start({"target_sha": COMMIT, "on_main": True, "reason": "r", "run": True}, "k-1",
                         lambda req, timeout: seen.append(req) or Answer())
        body = json.loads(seen[0].data)
        self.assertEqual(body["parameters"], {"target_sha": COMMIT, "on_main": True, "reason": "r"})
        self.assertIn("macos-arm64", body["configuration"])
        p.assert_not_called()


class JudgeTests(Repo):
    def setUp(self):
        super().setUp()
        self.out = self.tmp / "out"
        self.rows = good_output(self.out)
        self.tree = self.tmp / "tree"
        (self.tree / "tests").mkdir(parents=True)
        for i in range(len(POL["mandatory_modules"]) + 1):
            (self.tree / f"tests/test_{i}.py").touch()
        self.state = {"steps": {s: {"status": "PASS"} for s in POL["required_steps"]}}

    def judge(self):
        with mock.patch.object(ev, "TREE", self.tree):
            return ev.verdict(self.state, POL, self.out, "full")

    def test_complete_run_passes(self):
        self.assertEqual(self.judge(), [])

    def test_missing_started_or_failed_step_never_passes(self):
        for step in POL["required_steps"]:
            for status in (None, "started", "FAIL", "SKIP"):
                s = copy.deepcopy(self.state)
                if status is None:
                    del s["steps"][step]
                else:
                    s["steps"][step]["status"] = status
                with mock.patch.object(ev, "TREE", self.tree):
                    self.assertTrue(ev.verdict(s, POL, self.out, "full"), (step, status))
        self.assertTrue(ev.verdict({}, POL, self.out, "full"))

    def test_every_other_test_result_fails(self):
        for status in ("fail", "error", "hung", "crashed", "not_run", "unexpected_success", "expected_failure", "new"):
            write_rows(self.out, self.rows + [{"id": "tests.test_other.C.z", "module": "tests.test_other", "status": status}])
            self.assertTrue(self.judge(), status)

    def test_skips_need_a_review_of_that_test_and_reason(self):
        why, tests = next(iter(POL["reviewed_skips"].items()))
        for row in ({"id": "tests.test_other.C.z", "message": why}, {"id": tests[0], "message": "another reason"}):
            write_rows(self.out, self.rows + [{**row, "module": "tests.test_other", "status": "skip"}])
            self.assertTrue(any("without review" in x for x in self.judge()))

    def test_mandatory_module_missing_or_only_skipped_fails(self):
        write_rows(self.out, self.rows[1:])
        self.assertTrue(any("mandatory module" in x for x in self.judge()))

    def test_unfinished_or_smaller_suite_fails(self):
        write_rows(self.out, self.rows, done=3)
        self.assertTrue(self.judge())
        write_rows(self.out, self.rows)
        (self.tree / "tests/test_extra.py").touch()
        self.assertTrue(any("full suite" in x for x in self.judge()))

    def test_a_mechanism_that_is_skipped_failed_or_absent_fails(self):
        for name in ("keychain_round_trip", "model_code_and_agents_sandboxed", "peer_credentials_xucred"):
            for status in ("SKIP", "FAIL", "INFO"):
                (self.out / "macos_mechanisms.json").write_text(report(POL["required_mechanisms"], **{name: status}))
                self.assertTrue(self.judge(), (name, status))
            (self.out / "macos_mechanisms.json").write_text(report([n for n in POL["required_mechanisms"] if n != name]))
            self.assertTrue(self.judge(), name)
        (self.out / "macos_mechanisms.json").unlink()
        self.assertTrue(self.judge())

    def test_a_result_given_twice_fails_in_either_order(self):
        for first, second in (("FAIL", "PASS"), ("PASS", "FAIL"), ("PASS", "PASS"), ("SKIP", "PASS")):
            for name in ("macos_mechanisms", "app_smoke", "app_sandbox", "update"):
                required = POL[{"macos_mechanisms": "required_mechanisms"}.get(name, f"required_{name}")]
                rows = json.loads(report(required))["results"]
                rows[0]["status"] = first
                f = self.out / f"{name}.json"
                keep = f.read_text()
                f.write_text(json.dumps({"results": rows + [{"check": required[0], "status": second}]}))
                self.assertTrue(any("2 times" in x for x in self.judge()), (first, second, name))
                f.write_text(keep)
        self.assertEqual(self.judge(), [])

    def test_a_name_given_twice_inside_json_fails(self):
        f = self.out / "app_smoke.json"
        f.write_text(f.read_text().replace('"status": "PASS"', '"status": "FAIL", "status": "PASS"', 1))
        self.assertTrue(self.judge())
        good_output(self.tmp / "o2")
        self.out = self.tmp / "o2"
        r = self.out / "suite/results.jsonl"
        r.write_text(r.read_text().replace('"status": "pass"', '"status": "fail", "status": "pass"', 1))
        self.assertTrue(self.judge())

    def test_reports_that_contradict_themselves_fail(self):
        f = self.out / "update.json"
        good = json.loads(f.read_text())
        for extra in ({"passed": False}, {"passed": "yes"}, {"counts": {"PASS": 1, "FAIL": 0}}, {"counts": {"PASS": 7, "FAIL": 1}}):
            f.write_text(json.dumps({**good, **extra}))
            self.assertTrue(self.judge(), extra)
        f.write_text(json.dumps({**good, "passed": True, "counts": {"PASS": len(POL["required_update"]), "FAIL": 0}}))
        self.assertEqual(self.judge(), [])

    def test_a_test_given_twice_or_wrong_totals_fail(self):
        first = self.rows[0]
        for status in ("pass", "fail"):
            write_rows(self.out, [{**first, "status": status}] + self.rows)
            self.assertTrue(any("reported 2 times" in x for x in self.judge()), status)
        write_rows(self.out, self.rows)
        s = self.out / "suite/summary.json"
        s.write_text(json.dumps({**json.loads(s.read_text()), "counts": {"pass": len(self.rows), "fail": 1}}))
        self.assertTrue(any("contradict" in x for x in self.judge()))
        write_rows(self.out, [{**first, "module": "tests.test_else"}] + self.rows[1:])
        self.assertTrue(any("another module" in x for x in self.judge()))

    def test_the_app_sandbox_and_the_security_tests_must_pass_on_their_own(self):
        for name in POL["required_app_sandbox"]:
            (self.out / "app_sandbox.json").write_text(report(POL["required_app_sandbox"], **{name: "FAIL"}))
            self.assertTrue(any(x.startswith("app_sandbox: ") for x in self.judge()), name)
        (self.out / "app_sandbox.json").write_text(report(POL["required_app_sandbox"]))
        self.assertEqual(self.judge(), [])
        rows = self.rows[:len(POL["mandatory_modules"])]
        for changed in ([{**rows[0], "status": "fail"}] + rows[1:], rows[1:]):
            write_rows(self.out, changed, folder="security")
            self.assertTrue(any(x.startswith("security: ") for x in self.judge()))

    def test_security_checks_come_before_the_full_suite(self):
        text = (ROOT / ".circleci/macos.yml").read_text()
        order = [text.index(f"evidence.py run {s}\n") for s in POL["required_steps"]]
        self.assertEqual(order, sorted(order))
        for step in ("security", "suite"):  # neither may start after a failed check
            block = text[:text.index(f"evidence.py run {step}\n")].rsplit("- run:", 1)[1]
            self.assertNotIn("when:", block)

    def test_the_checks_use_one_python_folder_only(self):
        for f in (ROOT / "scripts/steps").glob("*.sh"):  # see dependencies.sh: a venv is a second folder in the sandbox rules
            code = "\n".join(x for x in f.read_text().splitlines() if not x.startswith("#"))
            self.assertNotIn("venv", code, f.name)

    def test_unknown_extra_step_fails(self):
        self.state["steps"]["mystery"] = {"status": "PASS"}
        self.assertTrue(self.judge())

    def test_only_native_apple_silicon_macos_is_accepted(self):
        self.assertEqual(ev.machine_problems(MAC), [])
        for k, v in (("system", "Linux"), ("architecture", "x86_64"), ("translated_by_rosetta", 1), ("arm64_hardware", None)):
            self.assertTrue(ev.machine_problems({**MAC, k: v}), k)

    def test_source_must_be_the_exact_clean_commit(self):
        sha = self.make()
        c = self.clone()
        self.assertEqual(ev.source_problems(c, sha), [])
        self.assertTrue(ev.source_problems(c, COMMIT))
        self.assertTrue(ev.source_problems(c, sha[:12]))
        (c / "backend/a.py").write_text("changed")
        self.assertTrue(ev.source_problems(c, sha))

    def test_checked_code_gets_no_token(self):
        env = {"CIRCLE_OIDC_TOKEN": "x", "CIRCLE_OIDC_TOKEN_V3": "x", "CIRCLE_CONTINUATION_KEY": "x", "MY_SECRET": "x", "PATH": "p"}
        with mock.patch.dict(os.environ, env, clear=True):
            self.assertEqual(ev.child_env(A="1"), {"PATH": "p", "A": "1"})


class RunTests(Repo):
    """The runner itself, with small stand-in steps."""

    def go(self, script, limit=30, again=False, **state):
        root = self.tmp / "root"
        (root / "scripts/steps").mkdir(parents=True, exist_ok=True)
        (root / "policy.json").write_text(json.dumps(POL))
        (root / "scripts/steps/dependencies.sh").write_text(script)
        work = self.tmp / "work"
        with mock.patch.multiple(ev, ROOT=root, OUT=root / "out", WORK=work, TREE=work / "t", STATE=work / "state.json",
                                 LIMITS={"dependencies": limit}), mock.patch("builtins.print"):
            ev.save({"steps": {}, **state})
            if again:
                ev.run("dependencies")
                (root / "scripts/steps/dependencies.sh").write_text("true")
            return ev.run("dependencies"), ev.load()["steps"].get("dependencies", {})

    def test_pass_failure_and_time_limit(self):
        self.assertEqual(self.go("true")[0], 0)
        rc, step = self.go("false\ntrue")
        self.assertEqual((rc, step["status"]), (1, "FAIL"))
        rc, step = self.go("sleep 60", limit=1)
        self.assertEqual((rc, step["status"]), (1, "FAIL"))
        self.assertIn("stopped after", step["problems"][0])

    def test_a_second_try_never_replaces_the_first_result(self):
        for script in ("false", "true"):
            rc, step = self.go(script, again=True)
            self.assertEqual((rc, step["status"]), (1, "FAIL"))

    def test_nothing_runs_on_a_refused_machine(self):
        self.assertEqual(self.go("true", begin_problems=["this is not macOS"]), (1, {}))

    def test_this_linux_machine_is_refused(self):
        if sys.platform == "darwin":
            self.skipTest("needs a system that is not macOS")
        work = self.tmp / "w"
        with mock.patch.multiple(ev, OUT=self.tmp / "o", WORK=work, TREE=work / "t", STATE=work / "s.json"), \
                mock.patch.dict(os.environ, {"TARGET_SHA": COMMIT}), mock.patch("builtins.print"):
            self.assertEqual(ev.begin(), 1)
            self.assertEqual(ev.finish(), 1)
            self.assertEqual(ev.begin(), 1)
            self.assertIn("begun twice", ev.load()["begin_problems"])
        self.assertEqual(json.loads((self.tmp / "o/evidence.json").read_text())["verdict"], "FAIL")


class IdentityTests(unittest.TestCase):
    def setUp(self):
        self.idc = identity_check
        u, c = "12345678-1234-4234-8234-123456789abc", self.idc.C
        repo, ref = "github.com/Boussenme/deciplain-macos-ci", "refs/heads/main"
        self.good = {"iss": f"https://oidc.circleci.com/org/{u}", "aud": ["sigstore"], "exp": 2, "iat": 1,
                     "sub": f"org/{u}/project/{u}/user/{u}", c + "context-ids": [], c + "ssh-rerun": False,
                     **{c + k: u for k in ("job-id", "org-id", "pipeline-definition-id", "pipeline-id", "project-id", "workflow-id")},
                     c + "vcs-origin": repo, c + "vcs-ref": ref}

    def test_only_ids_and_this_repository_are_accepted(self):
        self.assertEqual(self.idc.problems(self.good), [])
        for k, v in (("sub", "org/x/user/person@example.org"), ("email", "person@example.org"), ("aud", "other"),
                     (self.idc.C + "vcs-origin", "github.com/else/repo"), (self.idc.C + "ssh-rerun", True),
                     (self.idc.C + "project-id", "Some Name")):
            bad = self.idc.problems({**self.good, k: v})
            self.assertTrue(bad, k)
            self.assertNotIn("person", " ".join(bad))
        self.assertTrue(self.idc.problems({k: v for k, v in self.good.items() if not k.endswith("pipeline-definition-id")}))

    def test_an_unexpected_value_and_the_token_are_never_printed(self):
        body = base64.urlsafe_b64encode(json.dumps({**self.good, "email": "person@example.org"}).encode()).decode().rstrip("=")
        done = subprocess.CompletedProcess([], 0, stdout=f"head.{body}.signature", stderr="")
        with mock.patch.object(self.idc.subprocess, "run", return_value=done), \
                mock.patch("sys.stdout", new_callable=io.StringIO) as shown:
            self.assertEqual(self.idc.main(), 1)
        for secret in ("person", body, "signature"):
            self.assertNotIn(secret, shown.getvalue())


class GateTests(Repo):
    def setUp(self):
        super().setUp()
        src = self.tmp / "src"
        good_output(src)
        dmg = next(src.glob("*.dmg"))
        self.evidence = {
            "schema": "deciplain.external-ci/1", "provider": "CircleCI", "evidence_level": "ci", "verdict": "PASS", "problems": [],
            "repository": POL["canonical_repository"], "commit": COMMIT, "version": "1.2.3", "suite": "full",
            "harness": {"commit": HARNESS}, "machine": MAC,
            "circleci": {"pipeline_id": PIPE, "workflow_id": WF, "job_number": "7"},
            "steps": {s: {"status": "PASS"} for s in POL["required_steps"]},
            "packages": [{"name": dmg.name, "sha256": ev.sha256(dmg)}]}
        self.src = src
        self.wf = {"id": WF, "project_slug": SLUG, "name": "macos-arm64", "status": "success", "pipeline_id": PIPE}
        self.values = {"pipeline.id": PIPE, "pipeline.config.repository.url": POL["harness_repository"],
                       "pipeline.git.repo_url": POL["harness_repository"], "pipeline.config.sha": HARNESS,
                       "pipeline.git.revision": HARNESS}
        self.jobs = [{"name": "macos-arm64", "status": "success", "project_slug": SLUG, "job_number": 7}]
        self.detail = {"executor": {"resource_class": "m4pro-medium"}, "queued_at": "2026-12-23T10:00:00Z",
                       "started_at": "2026-12-23T10:00:05.5Z", "stopped_at": "2026-12-23T10:08:05.5Z"}
        self.workflows = [self.wf]
        self.pipelines, self.more = [{"id": PIPE, "number": 5}], {}
        self.drop, self.swap, self.runs = set(), {}, 0

    def seal(self):
        (self.src / "evidence.json").write_text(json.dumps(self.evidence))
        files = sorted(p for p in self.src.rglob("*") if p.is_file() and p.name != "SHA256SUMS")
        (self.src / "SHA256SUMS").write_text("".join(f"{ev.sha256(p)}  {p.relative_to(self.src).as_posix()}\n" for p in files))

    def get(self, url):
        a = gate.API
        table = {f"{a}/workflow/{WF}": self.wf, f"{a}/pipeline/{PIPE}/values": self.values,
                 f"{a}/workflow/{WF}/job": {"items": self.jobs, "next_page_token": None},
                 f"{a}/pipeline/{PIPE}/workflow": {"items": self.workflows, "next_page_token": None},
                 f"{a}/project/{SLUG}/pipeline": {"items": self.pipelines, "next_page_token": None},
                 f"{a}/project/{SLUG}/job/7": self.detail,
                 f"{a}/project/{SLUG}/7/artifacts": {"next_page_token": None, "items": [
                     {"path": p.relative_to(self.src).as_posix(), "url": f"https://x.circle-artifacts.com/{p.relative_to(self.src)}"}
                     for p in sorted(self.src.rglob("*")) if p.is_file() and p.name not in self.drop]}}
        table.update(self.more)
        if url in table:
            return json.dumps(table[url]).encode()
        name = url.removeprefix("https://x.circle-artifacts.com/")
        return self.swap.get(name) or (self.src / name).read_bytes()

    def verdict(self, commit=COMMIT, harness=HARNESS, seal=True, signed=False):
        if seal:
            self.seal()
        self.runs += 1
        args = types.SimpleNamespace(project=SLUG, workflow=WF, commit=commit, harness=harness, signed=signed,
                                     out=str(self.tmp / f"dl{self.runs}"))
        return gate.check(args, POL, self.get)

    def test_a_complete_run_for_the_commit_passes_as_circleci_evidence(self):
        r = self.verdict()
        self.assertEqual((r["passed"], r["problems"]), (True, []))
        self.assertIs(r["github_build_provenance"], False)
        self.assertIn("CircleCI", r["origin"])
        self.assertEqual(r["timing"], {"queued_seconds": 5.5, "run_seconds": 480.0, "credits_calculated": 1600})

    def test_another_commit_or_configuration_fails(self):
        self.assertFalse(self.verdict(commit="c" * 40)["passed"])
        self.assertFalse(self.verdict(commit=COMMIT[:12])["passed"])
        self.assertFalse(self.verdict(harness="c" * 40)["passed"])

    def test_every_status_except_success_fails(self):
        for status in ("canceled", "failed", "failing", "not_run", "on_hold", "running", "error", "unauthorized", None):
            self.wf["status"] = status
            self.assertFalse(self.verdict()["passed"], status)
        self.wf["status"] = "success"
        for status in ("not_run", "canceled", "blocked", "timedout", "infrastructure_fail", "retried"):
            self.jobs[0]["status"] = status
            self.assertFalse(self.verdict()["passed"], status)

    def test_a_contradicting_rerun_fails(self):
        for status in ("failed", "canceled", "running", "not_run"):
            self.workflows = [self.wf, {"id": "x", "name": "macos-arm64", "status": status}]
            self.assertFalse(self.verdict()["passed"], status)
        self.workflows = []
        self.assertFalse(self.verdict()["passed"])

    def test_a_contradicting_run_in_another_pipeline_fails(self):
        self.pipelines.append({"id": "p2", "number": 6})
        values = {"pipeline.parameters.target_sha": COMMIT, "pipeline.config.sha": HARNESS}
        def other(status, **change):
            self.more = {f"{gate.API}/pipeline/p2/values": {**values, **change},
                         f"{gate.API}/pipeline/p2/workflow": {"items": [{"name": "macos-arm64", "status": status}]}}
            return self.verdict()["passed"]
        for status in ("failed", "canceled", "running", "error"):
            self.assertFalse(other(status), status)
        self.assertTrue(other("success"))
        # another commit, or a run judged by an earlier configuration, says nothing about this one
        self.assertTrue(other("failed", **{"pipeline.parameters.target_sha": "c" * 40}))
        self.assertTrue(other("failed", **{"pipeline.config.sha": "c" * 40}))

    def test_the_signature_must_come_from_the_signing_job(self):
        sign_id = "44444444-4444-4444-8444-444444444444"
        job = {"id": sign_id, "name": "sign", "status": "success", "job_number": 8}
        url = "https://x.circle-artifacts.com/sig"
        listing = f"{gate.API}/project/{SLUG}/8/artifacts"
        def signed_by(job_id):
            self.more = {listing: {"items": [{"path": gate.SIGNATURE, "url": url}]}, url: {"by": job_id}}
            with mock.patch.object(gate, "signer_job", lambda data: json.loads(data)["by"]):
                return self.verdict(signed=True)
        self.assertFalse(signed_by(sign_id)["passed"])  # no signing job at all
        self.jobs.append(job)
        r = signed_by(sign_id)
        self.assertEqual(r["problems"], [])
        self.assertTrue((self.tmp / f"dl{self.runs}" / gate.SIGNATURE).is_file())
        self.assertFalse(signed_by(self.wf["id"])["passed"])  # signed on another machine, such as the macOS one
        job["status"] = "failed"
        self.assertFalse(signed_by(sign_id)["passed"])

    def test_a_file_listed_twice_in_the_checksums_fails(self):
        self.seal()
        f = self.src / "SHA256SUMS"
        line = f.read_text().splitlines()[0]
        f.write_text("0" * 64 + line[64:] + "\n" + f.read_text())
        self.assertFalse(self.verdict(seal=False)["passed"])

    def test_missing_or_double_job_fails(self):
        one = self.jobs
        for jobs in ([], one + one, [{**one[0], "name": "decide"}]):
            self.jobs = jobs
            self.assertFalse(self.verdict()["passed"])

    def test_wrong_origin_fails(self):
        for table, key, value in ((self.wf, "project_slug", "circleci/other/project"), (self.wf, "name", "decide"),
                                  (self.values, "pipeline.config.repository.url", "https://github.com/other/deciplain-macos-ci"),
                                  (self.values, "pipeline.git.repo_url", None), (self.values, "pipeline.git.revision", "c" * 40),
                                  (self.detail, "executor", {"resource_class": "macos-self-hosted"})):
            old, table[key] = table[key], value
            self.assertFalse(self.verdict()["passed"], key)
            table[key] = old
        self.assertTrue(self.verdict()["passed"])

    def test_changed_missing_or_extra_files_fail(self):
        dmg = next(self.src.glob("*.dmg")).name
        self.swap = {dmg: b"another disk image"}
        self.assertFalse(self.verdict()["passed"])
        self.swap = {}
        for name in ("evidence.json", "SHA256SUMS", dmg, "results.jsonl", "app_smoke.json"):
            self.drop = {name}
            self.assertFalse(self.verdict()["passed"], name)
        self.drop = set()
        self.seal()
        (self.src / "extra.bin").write_bytes(b"x")
        self.assertFalse(self.verdict(seal=False)["passed"])

    def test_evidence_that_does_not_prove_enough_fails(self):
        good = copy.deepcopy(self.evidence)
        for key, value in (("verdict", "FAIL"), ("problems", ["x"]), ("suite", "mandatory"), ("provider", "GitHub Actions"),
                           ("evidence_level", "real-device"), ("machine", {**MAC, "architecture": "x86_64"}), ("steps", {}), ("steps", {**good["steps"], "extra": {"status": "PASS"}}),
                           ("repository", "https://github.com/other/deciplain"), ("packages", []),
                           ("circleci", {"pipeline_id": PIPE, "workflow_id": WF, "job_number": "8"})):
            self.evidence = {**copy.deepcopy(good), key: value}
            self.assertFalse(self.verdict()["passed"], key)

    def test_reports_are_judged_again(self):
        (self.src / "macos_mechanisms.json").write_text(report(POL["required_mechanisms"], keychain_round_trip="SKIP"))
        self.assertFalse(self.verdict()["passed"])

    def through_cli(self, damage=lambda folder: None):
        self.seal()
        self.jobs[0]["id"] = "33333333-3333-4333-8333-333333333333"
        test = self

        class FakeCli(gate.Cli):
            def run(self, *args):
                if args[0] == "api":
                    return test.get("https://circleci.com/" + args[1])
                test.assertEqual(args[:3], ("job", "artifact", test.jobs[0]["id"]))
                shutil.copytree(test.src, Path(args[4]) / "nested")
                damage(Path(args[4]) / "nested")
                return b""

        args = types.SimpleNamespace(project=SLUG, workflow=WF, commit=COMMIT, harness=HARNESS, signed=False, out=str(self.tmp / "cli"))
        return gate.check(args, POL, FakeCli(str(self.tmp / "work")))

    def test_reading_through_the_signed_in_cli(self):
        self.assertEqual(self.through_cli()["problems"], [])

    def test_a_damaged_download_fails(self):
        self.assertFalse(self.through_cli(lambda f: next(f.glob("*.dmg")).write_bytes(b"x"))["passed"])

    def test_a_missing_download_is_an_error(self):
        with self.assertRaises(ValueError):
            self.through_cli(lambda f: (f / "update.json").unlink())

    def test_only_circleci_addresses_over_https(self):
        for url in ("http://circleci.com/x", "https://evil.example/x", "https://circle-artifacts.com.evil.example/x", "file:///etc/passwd"):
            with self.assertRaises(ValueError, msg=url):
                gate.fetch(url)


class ConfigurationTests(unittest.TestCase):
    setup = (ROOT / ".circleci/config.yml").read_text()
    mac = (ROOT / ".circleci/macos.yml").read_text()

    def test_nothing_starts_by_itself_except_the_schedule(self):
        self.assertEqual(re.findall(r"^    when: (.*)$", self.setup, re.M),
                         ['pipeline.parameters.check_identity == true and pipeline.event.name != "schedule"',
                          'pipeline.parameters.run_macos == true or pipeline.event.name == "schedule"'])
        self.assertIsNone(re.search(r"(?m)^ {4}default: true$", self.setup))
        self.assertRegex(self.setup, r"run_macos:\n    description: .*\n    type: boolean\n    default: false\n")
        self.assertIn('when: pipeline.parameters.target_sha != ""', self.mac)
        self.assertNotIn("m4pro", self.setup)

    def test_signing_is_a_separate_job_that_only_a_person_can_ask_for(self):
        self.assertRegex(self.setup, r"  sign:\n    description: .*\n    type: boolean\n    default: false\n")
        self.assertIn("sign: {type: boolean, default: false}", self.mac)
        self.assertRegex(self.mac, r"- sign:\n {10}requires: \[macos-arm64\]\n {10}filters: pipeline\.parameters\.sign == true\n")
        mac_job = self.mac[self.mac.index("  macos-arm64:\n    macos:"):self.mac.index("  sign:\n    docker:")]
        self.assertNotIn("oidc", mac_job)
        self.assertNotIn("sign.py", mac_job)

    def test_the_github_job_has_no_right_to_write(self):
        text = (ROOT / ".github/workflows/tests.yml").read_text()
        self.assertEqual(re.findall(r"(?m)^ *permissions:\n((?: +[\w-]+: \w+\n)+)", text), ["  contents: read\n"])
        self.assertNotRegex(text, r"secrets\.|id-token|: write")

    def test_smallest_macos_machine_and_no_secret_or_third_party_code(self):
        self.assertEqual(re.findall(r"resource_class: (\S+)", self.mac), ["m4pro.medium", "small"])
        for text in (self.setup, self.mac):
            self.assertNotRegex(text, r"(?m)^orbs:|context:|\bsecrets?\.")

    def test_every_required_step_runs_in_order_and_the_verdict_always_comes(self):
        self.assertEqual(re.findall(r"evidence\.py run (\w+)", self.mac), POL["required_steps"])
        self.assertEqual(set(ev.LIMITS), set(POL["required_steps"]))
        self.assertEqual({p.stem for p in (ROOT / "scripts/steps").glob("*.sh")}, set(POL["required_steps"]))
        self.assertRegex(self.mac, r"when: always\n\s+command: python3 -I scripts/evidence\.py finish")
        self.assertNotRegex(self.mac, r"\|\| true")
        self.assertLess(sum(ev.LIMITS.values()), 65 * 60)

    def test_reviewed_skips_never_cover_the_macos_core(self):
        skipped = {t for tests in POL["reviewed_skips"].values() for t in tests}
        for name in ("keychain", "seatbelt", "macos"):
            hits = [t for t in skipped if name in t.lower()]
            self.assertEqual(hits, [], name)


if __name__ == "__main__":
    unittest.main()
