"""Refusal tests of scripts/check_handover.py with simulated data, and with the real cosign when COSIGN names it.

    COSIGN=/path/to/cosign python3 -m unittest discover -s tests
"""
import base64
import copy
import json
import os
import subprocess
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "tests")]
import check_handover as hand  # noqa: E402
import evidence as ev  # noqa: E402
import sign  # noqa: E402
from test_harness import HARNESS, MAC, PIPE, POL, WF, Repo, good_output  # noqa: E402

WHO = {"org_id": "0" * 8 + "-0000-4000-8000-" + "1" * 12, "project_id": "0" * 8 + "-0000-4000-8000-" + "2" * 12,
       "pipeline_definition_id": "0" * 8 + "-0000-4000-8000-" + "3" * 12}
JOB = "0" * 8 + "-0000-4000-8000-" + "4" * 12
API = "https://circleci.com/api/v2"
SIGNER = f"{API}/projects/{WHO['project_id']}/pipeline-definitions/{WHO['pipeline_definition_id']}"
ISSUER = f"https://oidc.circleci.com/org/{WHO['org_id']}"
# A stand-in for cosign: compares what it is asked for with what the simulated signature says.
COSIGN_STANDIN = """#!/usr/bin/env python3
import hashlib, json, sys
a = sys.argv[1:]
assert a[0] == "verify-blob" and len(a) == 8
o = dict(zip(a[1:7:2], a[2:7:2]))
s = json.load(open(o["--bundle"]))["messageSignature"]
ok = s == {"of": hashlib.sha256(open(a[7], "rb").read()).hexdigest(), "by": o["--certificate-identity"], "via": o["--certificate-oidc-issuer"]}
sys.exit(0 if ok else "Error: invalid signature")
"""
REAL = os.environ.get("COSIGN")


def fields(**change):
    f = {8: ISSUER, 9: SIGNER, 11: '""', 12: "github.com/Boussenme/deciplain-macos-ci", 14: "refs/heads/main",
         18: f"{API}/pipeline/{PIPE}/config", 21: f"https://app.circleci.com//workflow/{WF}/job/{JOB}",
         24: f"org/{WHO['org_id']}/project/{WHO['project_id']}/user/x"}
    f.update({int(k[1:]): v for k, v in change.items()})
    return {k: v for k, v in f.items() if v is not None}


class HandoverTests(Repo):
    def setUp(self):
        super().setUp()
        self.make()
        for m in POL["mandatory_modules"]:
            self.commit(m.replace(".", "/") + ".py")
        self.sha = self.commit("VERSION", "1.2.3\n")
        self.folder = self.tmp / "handover"
        rows = good_output(self.folder)
        extra = {r["module"] for r in rows} - set(POL["mandatory_modules"])
        for m in extra:
            self.sha = self.commit(m.replace(".", "/") + ".py")
        dmg = next(self.folder.glob("*.dmg"))
        self.evidence = {
            "schema": "deciplain.external-ci/1", "provider": "CircleCI", "evidence_level": "ci", "verdict": "PASS", "problems": [],
            "repository": POL["canonical_repository"], "commit": self.sha, "version": "1.2.3", "suite": "full",
            "harness": {"commit": HARNESS}, "machine": MAC,
            "circleci": {"pipeline_id": PIPE, "workflow_id": WF, "job_number": "7"},
            "steps": {s: {"status": "PASS"} for s in POL["required_steps"]},
            "packages": [{"name": dmg.name, "sha256": ev.sha256(dmg)}]}
        job = {"run_id": 1, "run_attempt": 1, "head_sha": self.sha, "status": "completed", "conclusion": "success",
               "runner_id": 9, "runner_name": "GitHub Actions 9", "steps": [{}]}
        self.jobs = [{**job, "id": i, "name": f"CI / Native checks and packages / {n}"}
                     for i, n in enumerate(POL["required_github_jobs"])]
        self.mac = {**job, "id": 99, "name": "CI / Native checks and packages / macOS arm64", "conclusion": "cancelled",
                    "runner_id": 0, "runner_name": "", "steps": []}  # exactly as GitHub reported it on 24 December 2026
        self.jobs.append(self.mac)
        (self.tmp / "identity.json").write_text(json.dumps(WHO))
        self.cosign = self.tmp / "cosign"
        self.cosign.write_text(COSIGN_STANDIN)
        self.cosign.chmod(0o755)
        self.seal()

    def certificate(self, values):
        conf = self.tmp / "c.cnf"
        conf.write_text("[req]\ndistinguished_name=d\n[d]\n[e]\n" + "".join(
            f"1.3.6.1.4.1.57264.1.{k}=ASN1:UTF8String:{v}\n" for k, v in values.items()))
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-subj", "/CN=t",
                        "-config", str(conf), "-extensions", "e", "-keyout", "/dev/null", "-outform", "DER",
                        "-out", str(self.tmp / "c.der")], check=True, capture_output=True)
        return (self.tmp / "c.der").read_bytes()

    def sums(self):
        files = sorted(p for p in self.folder.rglob("*") if p.is_file() and not p.name.startswith("SHA256SUMS"))
        (self.folder / "SHA256SUMS").write_text(
            "".join(f"{ev.sha256(p)}  {p.relative_to(self.folder).as_posix()}\n" for p in files))

    def sign(self, cert=None, by=SIGNER, via=ISSUER):
        (self.folder / hand.SIGNATURE).write_text(json.dumps({
            "mediaType": "x", "messageSignature": {"of": ev.sha256(self.folder / "SHA256SUMS"), "by": by, "via": via},
            "verificationMaterial": {"certificate": {"rawBytes": base64.b64encode(cert or self.certificate(fields())).decode()}}}))

    def seal(self):
        (self.folder / "evidence.json").write_text(json.dumps(self.evidence))
        self.sums()
        self.sign()

    def result(self, commit=None, harness=HARNESS, total=None, cosign=None):
        (self.tmp / "jobs.json").write_text(json.dumps({"total_count": len(self.jobs) if total is None else total, "jobs": self.jobs}))
        a = types.SimpleNamespace(folder=str(self.folder), commit=commit or self.sha, harness=harness, tree=str(self.origin),
                                  github_jobs=str(self.tmp / "jobs.json"), identity=str(self.tmp / "identity.json"),
                                  cosign=cosign or str(self.cosign))
        return hand.check(a, POL)

    def refused(self, text, **kw):
        bad, statement = self.result(**kw)
        self.assertIsNone(statement)
        self.assertTrue(any(text in b for b in bad), f"{text!r} not in {bad}")

    def test_a_complete_signed_run_is_accepted_and_never_called_github_provenance(self):
        bad, st = self.result()
        self.assertEqual(bad, [])
        self.assertEqual((st["built_by"], st["checked_by"], st["github_build_provenance"], st["commit"]),
                         ("CircleCI", "GitHub Actions", False, self.sha))
        self.assertIn("cancelled, not passed", st["why"])
        self.assertNotIn("slsa", hand.STATEMENT_TYPE)

    def test_changed_files_are_refused(self):
        next(self.folder.glob("*.dmg")).write_bytes(b"another image")
        self.refused("do not match the checksums")
        self.sums()  # the person who hands it over also "repairs" the checksums
        self.refused("signature is not valid")
        self.sign()  # even a valid signature does not help when the evidence names another image
        self.refused("disk image is missing or differs")

    def test_missing_extra_linked_or_oddly_named_files_are_refused(self):
        for name, text in (("SHA256SUMS", "missing: SHA256SUMS"), (hand.SIGNATURE, "missing: SHA256SUMS.sig"),
                           ("evidence.json", "missing: evidence.json"), ("update.json", "do not match the checksums")):
            data = (self.folder / name).read_bytes()
            (self.folder / name).unlink()
            self.refused(text)
            (self.folder / name).write_bytes(data)
        self.assertEqual(self.result()[0], [])
        (self.folder / "extra.txt").write_text("x")
        self.refused("do not match the checksums")
        (self.folder / "extra.txt").unlink()
        (self.folder / "link").symlink_to("/etc/hostname")
        self.refused("link or has an unsafe name")
        (self.folder / "link").unlink()
        (self.folder / "a b").write_text("x")
        self.refused("link or has an unsafe name")

    def test_a_second_result_in_the_same_handover_is_refused(self):
        for name in ("second/evidence.json", "old.sigstore.json"):
            p = self.folder / name
            p.parent.mkdir(exist_ok=True)
            p.write_text("{}")
            self.sums()
            self.sign()
            self.refused("a second result")
            p.unlink()

    def test_another_commit_version_or_configuration_is_refused(self):
        self.refused("another check configuration", harness="c" * 40)
        first = self.git("rev-parse", "HEAD~1")
        self.refused("evidence is for another commit", commit=first)
        self.refused("not the requested one", commit=first)
        (self.origin / "VERSION").write_text("1.2.4\n")
        self.refused("another version")
        self.refused("tracked source files were changed")

    def test_foreign_signatures_are_refused(self):
        other = "9" * 8 + WHO["project_id"][8:]
        self.sign(by=SIGNER.replace(WHO["project_id"], other))
        self.refused("signature is not valid")
        self.sign(by="somebody@example.invalid", via="https://accounts.google.com")
        self.refused("signature is not valid")
        for change in ({"f8": ISSUER[:-1] + "9"}, {"f9": SIGNER[:-1] + "9"}, {"f12": "github.com/other/deciplain-macos-ci"},
                       {"f14": "refs/heads/other"}, {"f18": f"{API}/pipeline/{WF}/config"},
                       {"f21": f"https://app.circleci.com//workflow/{PIPE}/job/{JOB}"}, {"f24": f"org/{other}/project/x/user/y"},
                       {"f8": None}, {"f18": None}, {"f21": None}):
            self.sign(self.certificate(fields(**change)))
            self.refused("certificate does not fit: field " + next(iter(change))[1:])

    def test_a_signing_job_opened_with_ssh_is_refused(self):
        for value in ("ssh-rerun", "anything"):
            self.sign(self.certificate(fields(f11=value)))
            self.refused("with SSH")
        self.sign(self.certificate(fields(f11=None)))
        self.assertEqual(self.result()[0], [])

    def test_a_damaged_certificate_is_never_a_pass(self):
        self.sign(self.certificate(fields())[:-200])
        with self.assertRaises(Exception):
            self.result()
        self.assertEqual(self.main_exit()[0], 1)

    def test_an_incomplete_identity_is_refused(self):
        for who in ({}, {**WHO, "org_id": ".*"}, {k: v for k, v in WHO.items() if k != "project_id"}):
            (self.tmp / "identity.json").write_text(json.dumps(who))
            self.refused("identity is not given completely")

    def test_failed_skipped_missing_or_repeated_checks_are_refused_even_when_signed(self):
        good = copy.deepcopy(self.evidence)
        for status in ("FAIL", "started", "SKIP", None):
            self.evidence["steps"]["security"] = {"status": status}
            self.seal()
            self.refused("step without a pass: security")
        self.evidence = copy.deepcopy(good)
        del self.evidence["steps"]["app_sandbox"]
        self.seal()
        self.refused("not exactly the required ones")
        self.evidence = good
        f = self.folder / "app_sandbox.json"
        report = json.loads(f.read_text())
        for change, text in ((report["results"][1:], "missing"), (report["results"] + [report["results"][0]], "reported 2 times")):
            f.write_text(json.dumps({"results": change}))
            self.seal()
            self.refused(text)

    def test_one_failed_test_or_a_smaller_suite_is_refused(self):
        f = self.folder / "security/results.jsonl"
        good = f.read_text()
        f.write_text(good.replace('"status": "pass"', '"status": "fail"', 1))
        self.seal()
        self.refused("fail: ")
        f.write_text(good)
        f = self.folder / "suite/results.jsonl"
        good = f.read_text()
        f.write_text(good.replace('"status": "pass"', '"status": "fail"', 1))
        self.seal()
        self.refused("fail: ")
        f.write_text(good)
        self.seal()
        self.sha = self.evidence["commit"] = self.commit("tests/test_new.py")
        for j in self.jobs:
            j["head_sha"] = self.sha
        self.seal()
        self.refused("test modules ran")  # compared with the release's own source

    def test_githubs_own_mac_result_always_counts(self):
        for change in ({"conclusion": "success", "runner_id": 5}, {"conclusion": "failure", "runner_id": 5}, {"conclusion": "failure"},
                       {"runner_id": 5}, {"runner_name": "GitHub Actions 5"}, {"steps": [{}]}, {"conclusion": "timed_out"},
                       {"conclusion": "skipped"}, {"conclusion": None, "status": "queued"}, {"conclusion": None, "status": "in_progress"},
                       {"status": "in_progress"}):
            self.jobs[-1] = {**self.mac, **change}
            self.refused("its own result counts")
            self.jobs[-1:] = [self.jobs[-1], {**self.mac, "id": 100, "run_attempt": 2}]  # a later cancelled attempt hides nothing
            self.refused("its own result counts")
            self.jobs.pop()
        self.jobs[-1:] = [self.mac, {**self.mac, "id": 100, "run_attempt": 2}]
        self.assertEqual(self.result()[0], [])
        self.jobs[-2:] = []
        self.refused("no Apple Silicon job")

    def test_every_other_github_job_must_pass_and_the_list_must_be_complete(self):
        for status in ("failure", "cancelled", "skipped", None):
            self.jobs[0]["conclusion"] = status
            self.refused("without a pass: " + POL["required_github_jobs"][0])
        self.jobs[0]["conclusion"] = "success"
        self.jobs.append({**self.jobs[0], "id": 200, "name": "Something new", "conclusion": "failure"})
        self.refused("Something new")
        self.jobs.pop()
        self.refused("incomplete", total=len(self.jobs) + 1)
        gone = self.jobs.pop(0)
        self.refused("missing")
        self.jobs.insert(0, {**gone, "head_sha": "c" * 40})
        self.refused("another commit")

    def main_exit(self):
        out = self.tmp / "statement.json"
        (self.tmp / "jobs.json").write_text(json.dumps({"total_count": len(self.jobs), "jobs": self.jobs}))
        p = subprocess.run([sys.executable, "-I", str(ROOT / "scripts/check_handover.py"), "--folder", str(self.folder),
                            "--commit", self.sha, "--harness", HARNESS, "--tree", str(self.origin), "--github-jobs",
                            str(self.tmp / "jobs.json"), "--identity", str(self.tmp / "identity.json"), "--cosign", str(self.cosign),
                            "--statement", str(out)], capture_output=True, text=True)
        return p.returncode, out.exists()

    def test_the_command_writes_a_statement_only_for_an_accepted_result(self):
        self.assertEqual(self.main_exit(), (0, True))
        (self.tmp / "statement.json").unlink()
        next(self.folder.glob("*.dmg")).write_bytes(b"x")
        self.assertEqual(self.main_exit(), (1, False))

    def test_only_a_complete_pass_of_this_very_run_gets_signed(self):
        (self.folder / hand.SIGNATURE).unlink()
        with mock.patch.dict(os.environ, {"HARNESS_SHA": HARNESS}):
            self.assertEqual(sign.ready(self.folder, WF, PIPE), [])
            for wf, pipe in ((PIPE, PIPE), (WF, WF), ("", "")):
                self.assertTrue(sign.ready(self.folder, wf, pipe))
            for key, value in (("verdict", "FAIL"), ("suite", "mandatory"), ("commit", None)):
                old = self.evidence[key]
                self.evidence[key] = value
                (self.folder / "evidence.json").write_text(json.dumps(self.evidence))
                self.sums()
                self.assertTrue(sign.ready(self.folder, WF, PIPE), key)
                self.evidence[key] = old
            (self.folder / "evidence.json").write_text(json.dumps(self.evidence))
            self.sums()
            next(self.folder.glob("*.dmg")).write_bytes(b"changed")
            self.assertTrue(sign.ready(self.folder, WF, PIPE))
        with mock.patch.dict(os.environ, {"HARNESS_SHA": "c" * 40}):
            self.assertTrue(sign.ready(self.folder, WF, PIPE))

    @unittest.skipUnless(REAL, "needs the real cosign (COSIGN)")
    def test_real_cosign_accepts_the_real_signature_and_refuses_everything_else(self):
        data = ROOT / "tests/data"  # cosign 3.1.7's own published checksums and signature: genuine, but not ours
        text, bundle = data / "foreign_signed.txt", data / "foreign_signed.txt.sigstore.json"

        def verify(blob, who, issuer):
            return subprocess.run([REAL, "verify-blob", "--bundle", str(bundle), "--certificate-identity", who,
                                   "--certificate-oidc-issuer", issuer, str(blob)], capture_output=True, timeout=120).returncode
        theirs = ("keyless@projectsigstore.iam.gserviceaccount.com", "https://accounts.google.com")
        self.assertEqual(verify(text, *theirs), 0)  # so a refusal below is not just a broken tool
        self.assertNotEqual(verify(text, SIGNER, ISSUER), 0)
        self.assertNotEqual(verify(bundle, *theirs), 0)
        (self.folder / hand.SIGNATURE).write_bytes(bundle.read_bytes())
        self.refused("signature is not valid", cosign=REAL)
        cert = base64.b64decode(json.loads(bundle.read_text())["verificationMaterial"]["certificate"]["rawBytes"])
        self.assertEqual(hand.certificate_fields(cert)[8], "https://accounts.google.com")


if __name__ == "__main__":
    unittest.main()
