"""Checks on a GitHub machine whether a CircleCI-built Apple Silicon disk image may stand in for GitHub's own. It has no
right to publish and publishes nothing.

    python3 -I scripts/check_handover.py --folder DIR --commit SHA --harness SHA --tree DECIPLAIN_SOURCE \\
        --github-jobs JOBS.json --identity IDENTITY.json --cosign PATH [--statement NEW_FILE]

--folder       what the owner handed over: the run's files, SHA256SUMS and SHA256SUMS.sigstore.json, nothing else
--github-jobs  every attempt of every job of the release commit's GitHub run (the REST API's jobs list, filter=all)
--identity     our CircleCI ids: {"org_id": ..., "project_id": ..., "pipeline_definition_id": ...}

The person who hands the files over is not trusted: CircleCI's signature must cover every file. What the signature
cannot show: Sigstore's certificate for CircleCI names the project, pipeline definition, repository, branch and run, but
not the commit of the check configuration. That commit is stated in the signed evidence only; scripts/trust_gate.py asks
CircleCI for it. Both checks are needed.
"""
from __future__ import annotations

import argparse
import base64
import json
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import evidence as ev  # noqa: E402  (the same judging code as in the run)

SIGNATURE = "SHA256SUMS.sigstore.json"
STATEMENT_TYPE = "https://deciplain.boussen.me/statements/external-build/v1"  # deliberately not SLSA build provenance
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]*(?:/[A-Za-z0-9][A-Za-z0-9._+-]*)*")
UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
SIGSTORE = "1.3.6.1.4.1.57264.1."
MAC_JOB = "macOS arm64"


def received(folder: Path) -> tuple:
    """Everything in the folder, by name. A link or an odd name is refused before anything is opened."""
    bad, files = [], {}
    if not folder.is_dir() or folder.is_symlink():
        return ["the folder is missing"], {}
    for p in sorted(folder.rglob("*")):
        name = p.relative_to(folder).as_posix()
        if p.is_symlink() or not (p.is_dir() or p.is_file()) or not NAME.fullmatch(name):
            bad.append("a file is a link or has an unsafe name")
        elif p.is_file():
            files[name] = p
    bad += [f"missing: {n}" for n in ("SHA256SUMS", SIGNATURE, "evidence.json") if n not in files]
    bad += [f"a second result: {n}" for n in files
            if n not in ("evidence.json", SIGNATURE) and n.endswith(("evidence.json", ".sigstore.json"))]
    return bad, files


# ---- the signature -------------------------------------------------------------------------------------------------

def der(data: bytes) -> list:
    """(tag, content) of each DER value in data. Only definite lengths, as DER requires."""
    out, i = [], 0
    while i < len(data):
        tag, n, i = data[i], data[i + 1], i + 2
        if n == 0x80 or tag & 31 == 31:
            raise ValueError("not DER")
        if n > 0x80:
            size = n & 127
            n, i = int.from_bytes(data[i:i + size], "big"), i + size
        if i + n > len(data):
            raise ValueError("cut short")
        out.append((tag, data[i:i + n]))
        i += n
    return out


def oid(raw: bytes) -> str:
    parts, n = [], 0
    for b in raw:
        n = n << 7 | b & 127
        if b < 128:
            parts.append(n)
            n = 0
    first = min(parts[0] // 40, 2)
    return ".".join(map(str, [first, parts[0] - 40 * first, *parts[1:]]))


def certificate_fields(cert: bytes) -> dict:
    """Sigstore's own fields (number -> text) of a certificate."""
    body = der(der(der(cert)[0][1])[0][1])
    found = {}
    for _, ext in der(der([c for t, c in body if t == 0xA3][0])[0][1]):
        parts = der(ext)
        name = oid(parts[0][1])
        if name.startswith(SIGSTORE):
            key, raw = int(name.removeprefix(SIGSTORE)), parts[-1][1]
            if key in found:
                raise ValueError("a certificate field appears twice")
            if key >= 8:  # from 8 on the value is a DER text; before that the bare text
                (tag, raw), = der(raw)
                if tag != 0x0C:
                    raise ValueError("a certificate field is not text")
            found[key] = raw.decode("utf-8")
    return found


def wanted_fields(who: dict, pol: dict, ids: dict) -> dict:
    api = "https://circleci.com/api/v2"
    definition = f"{api}/projects/{who['project_id']}/pipeline-definitions/{who['pipeline_definition_id']}"
    return {8: re.escape(f"https://oidc.circleci.com/org/{who['org_id']}"),
            9: re.escape(definition),
            12: "(?:https://)?" + re.escape(pol["harness_repository"].removeprefix("https://")),
            14: re.escape("refs/heads/main"),
            18: re.escape(f"{api}/pipeline/{ids.get('pipeline_id')}/config"),
            21: r"https://app\.circleci\.com/+workflow/" + re.escape(str(ids.get("workflow_id"))) + "/job/" + UUID.pattern,
            24: re.escape(f"org/{who['org_id']}/project/{who['project_id']}/") + ".+"}


def signature_problems(files: dict, who: dict, pol: dict, ids: dict, cosign: str) -> list:
    if set(who) != {"org_id", "project_id", "pipeline_definition_id"} or not all(UUID.fullmatch(str(v)) for v in who.values()):
        return ["our CircleCI identity is not given completely"]
    want = wanted_fields(who, pol, ids)
    # cosign checks the signature over SHA256SUMS, the certificate chain, Sigstore's public log and who signed.
    p = subprocess.run([cosign, "verify-blob", "--bundle", str(files[SIGNATURE]),
                        "--certificate-identity", f"https://circleci.com/api/v2/projects/{who['project_id']}"
                                                  f"/pipeline-definitions/{who['pipeline_definition_id']}",
                        "--certificate-oidc-issuer", f"https://oidc.circleci.com/org/{who['org_id']}",
                        str(files["SHA256SUMS"])], capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL)
    if p.returncode:
        why = (p.stderr.strip().splitlines() or [f"exit code {p.returncode}"])[0]
        return [f"the signature is not valid: {why[:300]}"]
    # Then the fields cosign does not compare: which run signed, from which branch, and whether by SSH.
    material = ev.strict_json(files[SIGNATURE].read_text(encoding="utf-8"))["verificationMaterial"]
    if set(material) - {"certificate", "tlogEntries", "timestampVerificationData"} or set(material["certificate"]) != {"rawBytes"}:
        return ["the signature file has an unexpected form"]
    have = certificate_fields(base64.b64decode(material["certificate"]["rawBytes"], validate=True))
    bad = [f"the signature's certificate does not fit: field {k}" for k, v in want.items() if not re.fullmatch(v, have.get(k, ""))]
    if have.get(11, "") not in ("", '""'):  # Sigstore writes "ssh-rerun" here
        bad.append("the signing job was started again with SSH, so a person could have changed it")
    return bad


# ---- GitHub's own run ----------------------------------------------------------------------------------------------

def github_problems(listing: dict, commit: str, required: list) -> list:
    """GitHub stays first. CircleCI may stand in only when GitHub never gave the Apple Silicon job a machine, in no
    attempt, while everything else passed. "Cancelled" stays cancelled: this never turns it into a pass."""
    jobs = listing["jobs"]
    if not jobs or listing.get("total_count") != len(jobs) or len({j["id"] for j in jobs}) != len(jobs):
        return ["the list of GitHub's jobs is incomplete"]
    if len({j["run_id"] for j in jobs}) != 1 or any(j["head_sha"] != commit for j in jobs):
        return ["GitHub's jobs belong to another commit or to several runs"]
    bad, last = [], {}
    for j in sorted(jobs, key=lambda j: j["run_attempt"]):
        last[j["name"].split(" / ")[-1]] = j
    macs = [j for j in jobs if j["name"].split(" / ")[-1] == MAC_JOB]
    if not macs:
        bad.append("GitHub's run has no Apple Silicon job")
    for j in macs:
        if not (j["status"] == "completed" and j["conclusion"] == "cancelled"
                and not j["runner_id"] and not j["runner_name"] and not j["steps"]):
            bad.append(f"GitHub's Apple Silicon job got a machine or is not finished (attempt {j['run_attempt']}: "
                       f"{j['conclusion'] or j['status']}); its own result counts")
    for name in required:
        result = (last.get(name) or {}).get("conclusion", "missing")
        if result != "success":
            bad.append(f"GitHub's job without a pass: {name}: {result}")
    bad += [f"GitHub's job failed: {n}: {j['conclusion']}" for n, j in last.items()
            if n not in required and n != MAC_JOB and j["conclusion"] not in ("success", "skipped", None)]
    return bad


# ---- all together --------------------------------------------------------------------------------------------------

def check(a, pol: dict) -> tuple:
    bad, files = received(Path(a.folder))
    if bad:
        return bad, None
    evidence = ev.strict_json(files["evidence.json"].read_text(encoding="utf-8"))
    ids = evidence.get("circleci") or {}
    bad = signature_problems(files, ev.strict_json(Path(a.identity).read_text(encoding="utf-8")), pol, ids, a.cosign)
    sums = {n: ev.sha256(p) for n, p in files.items() if n not in ("SHA256SUMS", SIGNATURE)}
    bad += ev.checksum_problems(Path(a.folder), sums)
    bad += [f"source: {p}" for p in ev.source_problems(Path(a.tree), a.commit)]
    bad += ev.release_problems(Path(a.folder), sums, pol, a.commit, a.harness, Path(a.tree))
    bad += github_problems(ev.strict_json(Path(a.github_jobs).read_text(encoding="utf-8")), a.commit, pol["required_github_jobs"])
    if bad:
        return bad, None
    return [], {"built_by": "CircleCI", "checked_by": "GitHub Actions", "github_build_provenance": False,
                "evidence_level": "ci", "commit": a.commit, "version": evidence["version"],
                "check_configuration": {"repository": pol["harness_repository"], "commit": a.harness},
                "circleci_workflow": ids["workflow_id"], "packages": evidence["packages"],
                "evidence_sha256": sums["evidence.json"], "signature_sha256": ev.sha256(files[SIGNATURE]),
                "why": "GitHub had no free Apple Silicon machine for this commit; its job was cancelled, not passed."}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    for k in ("folder", "commit", "harness", "tree", "github-jobs", "identity", "cosign"):
        ap.add_argument(f"--{k}", required=True)
    ap.add_argument("--statement", help="new file for the statement's content, written only when everything holds")
    a = ap.parse_args()
    try:
        bad, statement = check(a, ev.policy())
    except Exception as exc:  # unreadable is never a pass
        bad, statement = [f"not verifiable: {type(exc).__name__}: {exc}"], None
    if a.statement and statement:
        with open(a.statement, "x", encoding="utf-8") as fh:
            fh.write(json.dumps(statement, indent=1) + "\n")
    print(json.dumps({"accepted": not bad, "problems": bad, "statement_type": STATEMENT_TYPE, "statement": statement}, indent=1))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
