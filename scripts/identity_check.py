"""Shows what CircleCI says about this project in the short-lived identity token that Sigstore would accept, and what of
it would become public for ever in Sigstore's log. Runs inside a CircleCI job. It signs nothing, sends the token nowhere
and never prints it. It fails if a claim holds anything but a known kind of value, so that a name or an e-mail address
cannot go unnoticed.
"""
from __future__ import annotations

import base64
import json
import re
import subprocess
import sys

ID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
REPO = r"github\.com/Boussenme/deciplain-macos-ci"
REF = r"refs/heads/main"
C = "oidc.circleci.com/"
KNOWN = {
    "iss": rf"https://oidc\.circleci\.com(?:/org/{ID})?", "aud": r"sigstore", "exp": r"\d+", "iat": r"\d+", "nbf": r"\d+",
    "jti": ID, "sub": rf"org/{ID}/project/{ID}/user/{ID}(?:/vcs-origin/{REPO}/vcs-ref/{REF})?",
    **{C + k: ID for k in ("job-id", "org-id", "pipeline-definition-id", "pipeline-id", "project-id", "workflow-id")},
    **{C + k: REPO for k in ("checkout-source", "config-source", "vcs-origin")},
    **{C + k: REF for k in ("checkout-ref", "config-ref", "vcs-ref")},
    C + "context-ids": r"", C + "ssh-rerun": r"false",
}
# From Sigstore's own settings for CircleCI (sigstore/fulcio, config/identity/config.yaml), read on 24 December 2026.
PUBLIC = ("iss", "sub", *(C + k for k in ("pipeline-id", "project-id", "pipeline-definition-id", "workflow-id", "job-id",
                                          "ssh-rerun", "vcs-ref", "vcs-origin")))


def claims_of(token: str) -> dict:
    part = token.strip().split(".")
    if len(part) != 3:
        raise ValueError("this is not an identity token")
    return json.loads(base64.urlsafe_b64decode(part[1] + "=" * (-len(part[1]) % 4)))


def text(value) -> str:
    if isinstance(value, bool):
        return str(value).lower()
    return ",".join(map(text, value)) if isinstance(value, list) else str(value)


def problems(claims: dict) -> list:
    """Names of claims only, never an unexpected value."""
    bad = [f"unexpected claim: {re.sub(r'[^A-Za-z0-9_./-]', '?', str(k))[:80]}" for k in claims if k not in KNOWN]
    bad += [f"unexpected kind of value: {k}" for k, v in claims.items() if k in KNOWN and not re.fullmatch(KNOWN[k], text(v))]
    return bad + [f"missing, but Sigstore needs it: {k}" for k in PUBLIC if k not in claims]


def main() -> int:
    p = subprocess.run(["circleci", "run", "oidc", "get", "--claims", '{"aud": "sigstore"}'], capture_output=True, text=True,
                       timeout=60, stdin=subprocess.DEVNULL)
    if p.returncode:
        print(f"CircleCI gave no token (exit code {p.returncode})")
        return 1
    claims = claims_of(p.stdout)
    bad = problems(claims)
    for k in sorted(claims):
        fine = k in KNOWN and re.fullmatch(KNOWN[k], text(claims[k]))
        print(f"{'PUBLIC ' if k in PUBLIC else 'private'} {k if k in KNOWN else '(unknown claim)'} = "
              f"{text(claims[k]) or '(empty)' if fine else '(not shown)'}")
    print(*(bad or ["only the known claims, and only numbers, ids, this repository and its main branch"]), sep="\n")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
