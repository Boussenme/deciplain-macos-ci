"""Decides whether a CircleCI macOS run may count for one Deciplain release commit. It publishes nothing.

    python3 -I scripts/trust_gate.py --project SLUG --workflow WORKFLOW_ID --commit SHA --harness SHA --out NEW_DIR

Everything is read from CircleCI itself, never from files somebody hands over. The project is not public (CircleCI
shows the account name of whoever starts a run), so the signed-in CircleCI CLI does the reading; this script never
sees its token. For a public project, --anonymous reads over HTTPS without a login. The gate reads the project, the workflow, the job, its commit and its artifacts, then checks the evidence, every checksum
and the disk image. It passes only if every single point holds; anything missing, skipped, cancelled or unreadable
fails. The result says CircleCI. It must never be presented as GitHub build provenance.
"""
from __future__ import annotations

import argparse
import datetime
import json
import math
import re
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import evidence as ev  # noqa: E402  (the same judging code as in the run)

API = "https://circleci.com/api/v2"
ARTIFACT_HOST = re.compile(r"(?:[A-Za-z0-9-]+\.)*(?:circle-artifacts\.com|circleci\.com)")
CREDITS_PER_MINUTE = 200  # m4pro.medium, CircleCI price list, read 2026-12-23
MAX_BYTES = 200 * 2**20


class SameSiteRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        u = urllib.parse.urlsplit(newurl)
        if u.scheme != "https" or not ARTIFACT_HOST.fullmatch(u.hostname or ""):
            raise ValueError(f"redirect to another site refused: {u.hostname}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(url: str) -> bytes:
    u = urllib.parse.urlsplit(url)
    if u.scheme != "https" or not ARTIFACT_HOST.fullmatch(u.hostname or ""):
        raise ValueError(f"not a CircleCI address: {u.hostname}")
    req = urllib.request.Request(url, headers={"User-Agent": "ci-evidence-check", "Accept": "*/*"})
    with urllib.request.build_opener(SameSiteRedirects).open(req, timeout=120) as r:
        data = r.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("file too large")
    return data


class Cli:
    """Reads through `circleci`. Artifacts are downloaded once per job, then looked up by the address in the listing."""

    def __init__(self, folder: str):
        self.folder, self.files, self.jobs = Path(folder), {}, {}

    def run(self, *args) -> bytes:
        p = subprocess.run(["circleci", *args], capture_output=True, timeout=1500, stdin=subprocess.DEVNULL)
        if p.returncode:
            raise ValueError(f"circleci {args[0]} failed with exit code {p.returncode}")
        return p.stdout

    def __call__(self, url: str) -> bytes:
        if url in self.files:
            return self.files[url].read_bytes()
        if not url.startswith(API + "/"):
            raise ValueError("an artifact that is not in the job's own listing")
        data = self.run("api", "api/v2" + url.removeprefix(API))
        if url.partition("?")[0].endswith("/job"):
            self.jobs.update({str(j.get("job_number")): j["id"] for j in ev.strict_json(data)["items"]})
        if url.partition("?")[0].endswith("/artifacts"):
            number = url.partition("?")[0].split("/")[-2]
            where = self.folder / number
            if not where.exists():
                self.run("job", "artifact", self.jobs[number], "--output", str(where))
            for a in ev.strict_json(data)["items"]:
                hits = [p for p in where.rglob(Path(a["path"]).name) if p.as_posix().endswith("/" + a["path"])]
                if len(hits) != 1 or hits[0].is_symlink():
                    raise ValueError(f"{len(hits)} downloaded files for one artifact: {a['path']}")
                self.files[a["url"]] = hits[0]
        return data


def pages(get, url: str) -> list:
    items, token = [], ""
    for _ in range(20):
        d = ev.strict_json(get(url + (f"?page-token={urllib.parse.quote(token)}" if token else "")))
        items += d["items"]
        token = d.get("next_page_token") or ""
        if not token:
            return items
    raise ValueError("too many pages")


def seconds(a, b):
    f = lambda t: datetime.datetime.fromisoformat(t.replace("Z", "+00:00"))  # noqa: E731
    return round((f(b) - f(a)).total_seconds(), 1) if a and b else None


def same_repo(url: str, wanted: str) -> bool:
    norm = lambda x: re.sub(r"^(?:https://github\.com/|git@github\.com:)", "", x or "").removesuffix(".git").lower()  # noqa: E731
    return norm(url) == norm(wanted)


def check(args, pol: dict, get=fetch) -> dict:
    bad, out = [], Path(args.out)

    def need(ok, text):
        if not ok:
            bad.append(text)
        return bool(ok)

    need(ev.SHA.fullmatch(args.commit), "the release commit is not a full commit id")
    need(ev.SHA.fullmatch(args.harness), "the harness commit is not a full commit id")
    wf = ev.strict_json(get(f"{API}/workflow/{args.workflow}"))
    need(wf.get("id") == args.workflow, "CircleCI answered for another workflow")
    need(wf.get("project_slug") == args.project, "the workflow belongs to another project")
    need(wf.get("name") == "macos-arm64", "this is not the macOS workflow")
    need(wf.get("status") == "success", f"the workflow status is {wf.get('status')}")
    values = ev.strict_json(get(f"{API}/pipeline/{wf.get('pipeline_id')}/values"))
    need(values.get("pipeline.id") == wf.get("pipeline_id"), "CircleCI answered for another pipeline")
    need(same_repo(values.get("pipeline.config.repository.url"), pol["harness_repository"])
         and same_repo(values.get("pipeline.git.repo_url"), pol["harness_repository"]),
         "the check configuration did not come from the expected repository")
    need(values.get("pipeline.config.sha") == args.harness and values.get("pipeline.git.revision") == args.harness,
         "the check configuration is not the reviewed commit")
    jobs = [j for j in pages(get, f"{API}/workflow/{args.workflow}/job") if j.get("name") == "macos-arm64"]
    if not need(len(jobs) == 1, f"{len(jobs)} macOS jobs instead of one"):
        return {"passed": False, "problems": bad}
    job = jobs[0]
    need(job.get("status") == "success", f"the job status is {job.get('status')}")
    need(job.get("project_slug") == args.project, "the job belongs to another project")
    number = job.get("job_number")
    # A rerun creates another workflow in the same pipeline. If any of them did not succeed, the results contradict
    # each other, and a person has to look; a new pipeline is needed.
    others = [w for w in pages(get, f"{API}/pipeline/{wf.get('pipeline_id')}/workflow") if w.get("name") == "macos-arm64"]
    need(args.workflow in [w.get("id") for w in others], "the pipeline does not list this workflow")
    need(all(w.get("status") == "success" for w in others), "another macOS run of this pipeline did not succeed")
    detail = ev.strict_json(get(f"{API}/project/{args.project}/job/{number}"))
    klass = (detail.get("executor") or {}).get("resource_class") or ""
    need(re.match(r"m\d+pro[.-]", klass), f"the machine class is {klass or 'unknown'}")

    out.mkdir(parents=True)
    files = {}
    for a in pages(get, f"{API}/project/{args.project}/{number}/artifacts"):
        path = a["path"].removeprefix("out/").removeprefix("not-a-release/")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]*(?:/[A-Za-z0-9][A-Za-z0-9._+-]*)*", path) or path in files:
            bad.append("an artifact has an unsafe or repeated name")
            continue
        dst = out / path
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(get(a["url"]))
        files[path] = ev.sha256(dst)
    sums = {}
    if need("SHA256SUMS" in files and "evidence.json" in files, "the evidence or the checksums are missing"):
        for line in (out / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
            digest, _, name = line.partition("  ")
            need(name not in sums, f"a file is listed twice in the checksums: {name}")
            sums[name] = digest
        need(sums == {k: v for k, v in files.items() if k != "SHA256SUMS"}, "the files do not match the checksums")
        e = ev.strict_json((out / "evidence.json").read_text(encoding="utf-8"))
        need(e.get("schema") == "deciplain.external-ci/1" and e.get("provider") == "CircleCI", "unknown kind of evidence")
        need(e.get("evidence_level") == "ci", "the evidence level is wrong")
        need(e.get("verdict") == "PASS" and not e.get("problems"), "the run's own verdict is not PASS")
        need(e.get("commit") == args.commit, "the evidence is for another commit")
        need(same_repo(e.get("repository"), pol["canonical_repository"]), "the evidence is for another repository")
        need((e.get("harness") or {}).get("commit") == args.harness, "the evidence names another check configuration")
        ids = e.get("circleci") or {}
        need(ids.get("workflow_id") == args.workflow and ids.get("pipeline_id") == wf.get("pipeline_id")
             and str(ids.get("job_number")) == str(number), "the evidence belongs to another run")
        need(e.get("suite") == "full", "only the full test suite counts for a release")
        bad.extend(ev.machine_problems(e.get("machine") or {}))
        need(set(e.get("steps") or {}) == set(pol["required_steps"]), "the recorded steps are not exactly the required ones")
        for step in pol["required_steps"]:
            need(((e.get("steps") or {}).get(step) or {}).get("status") == "PASS", f"step without a pass: {step}")
        for name, required in (("macos_mechanisms", "required_mechanisms"), ("app_smoke", "required_app_smoke"),
                               ("app_sandbox", "required_app_sandbox"),
                               ("update", "required_update")):
            bad.extend(ev.report_problems(out / f"{name}.json", pol[required]))
        bad.extend(ev.suite_problems(out / "security", pol, "mandatory"))
        bad.extend(ev.suite_problems(out / "suite", pol, "mandatory"))  # judged again; the run compared the module count
        dmg = f"Deciplain-{e.get('version')}-macos-arm64-experimental.dmg"
        packages = e.get("packages") or []
        need([p.get("name") for p in packages] == [dmg] and files.get(dmg) == packages[0].get("sha256"),
             "the disk image is missing or differs from the evidence")
    run = seconds(detail.get("started_at"), detail.get("stopped_at"))
    return {"passed": not bad, "problems": bad, "commit": args.commit, "origin": "CircleCI hosted machine",
            "github_build_provenance": False, "project": args.project, "workflow": args.workflow, "job_number": number,
            "files": files,
            "timing": {"queued_seconds": seconds(detail.get("queued_at"), detail.get("started_at")), "run_seconds": run,
                       "credits_calculated": math.ceil(run * CREDITS_PER_MINUTE / 60) if run else None}}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    for k in ("project", "workflow", "commit", "harness", "out"):
        ap.add_argument(f"--{k}", required=True)
    ap.add_argument("--anonymous", action="store_true", help="public project: read without a login")
    a = ap.parse_args()
    if Path(a.out).exists():
        ap.error("--out must be a new folder")
    try:
        with tempfile.TemporaryDirectory() as tmp:
            result = check(a, ev.policy(), fetch if a.anonymous else Cli(tmp))
    except Exception as exc:  # unreadable or unreachable is never a pass
        result = {"passed": False, "problems": [f"not verifiable: {type(exc).__name__}: {exc}"]}
    print(json.dumps(result, indent=1))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
