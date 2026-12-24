"""Signs SHA256SUMS of a passed macOS run with CircleCI's short-lived identity (Sigstore, no stored key).

Runs in a separate Linux job after the macOS job and runs nothing that the macOS job produced. The macOS machine might be
able to get the same identity, so trust_gate.py --signed asks CircleCI whether this job made the signature. The signature appears in Sigstore's public log and can never be removed there. The log
shows ids, this repository and its branch; the job stops first if the identity holds anything else.
"""
from __future__ import annotations

import hashlib
import os
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import evidence as ev  # noqa: E402
import identity_check  # noqa: E402

COSIGN = "https://github.com/sigstore/cosign/releases/download/v3.1.7/cosign-linux-amd64"
COSIGN_SHA256 = "51c91de4d1a42872db0067b48518175e8cb08f6c1d53c21bdc8cb1c552f53afe"


def ready(folder: Path, workflow: str, pipeline: str) -> list:
    """Only a complete pass of this very workflow gets a signature."""
    if (folder / "SHA256SUMS.sigstore.json").exists():
        return ["already signed"]
    files = {p.relative_to(folder).as_posix(): ev.sha256(p) for p in folder.rglob("*") if p.is_file() and p.name != "SHA256SUMS"}
    e = ev.strict_json((folder / "evidence.json").read_text(encoding="utf-8"))
    ids = e.get("circleci") or {}
    bad = [] if (ids.get("workflow_id"), ids.get("pipeline_id")) == (workflow, pipeline) and workflow else ["the evidence is of another run"]
    return bad + ev.checksum_problems(folder, files) + ev.release_problems(
        folder, files, ev.policy(), e.get("commit") or "", os.environ.get("HARNESS_SHA", ""))


def tool(folder: Path) -> str:
    with urllib.request.urlopen(COSIGN, timeout=300) as r:
        data = r.read()
    if hashlib.sha256(data).hexdigest() != COSIGN_SHA256:
        raise SystemExit("cosign does not have the reviewed checksum")
    path = folder / "cosign"
    path.write_bytes(data)
    path.chmod(0o700)
    return str(path)


def main() -> int:
    folder = Path(sys.argv[1])
    bad = ready(folder, os.environ.get("CIRCLE_WORKFLOW_ID", ""), os.environ.get("PIPELINE_ID", ""))
    if bad:
        print("not signed:", *bad, sep="\n  ")
        return 1
    with tempfile.TemporaryDirectory() as tmp:
        cosign = tool(Path(tmp))
        p = subprocess.run(["circleci", "run", "oidc", "get", "--claims", '{"aud": "sigstore"}'], capture_output=True, text=True,
                           timeout=60, stdin=subprocess.DEVNULL)
        bad = identity_check.problems(identity_check.claims_of(p.stdout)) if p.returncode == 0 else ["CircleCI gave no identity"]
        if bad:
            print("not signed:", *bad, sep="\n  ")
            return 1
        token = Path(tmp) / "identity"
        token.touch(mode=0o600)
        token.write_text(p.stdout.strip(), encoding="utf-8")
        return subprocess.run([cosign, "sign-blob", "--yes", "--oidc-disable-ambient-providers", "--identity-token", str(token),
                               "--bundle", str(folder / "SHA256SUMS.sigstore.json"), str(folder / "SHA256SUMS")],
                              timeout=300, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL).returncode


if __name__ == "__main__":
    sys.exit(main())
