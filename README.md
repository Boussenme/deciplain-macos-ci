# Deciplain macOS checks

Runs [Deciplain](https://github.com/Boussenme/deciplain)'s tests and builds its app on a real Apple Silicon machine at
CircleCI, for one exact commit. GitHub Actions stays the main CI (Windows, Linux, macOS on Intel). This is an extra
source of evidence, because GitHub's free Apple Silicon machines are sometimes unavailable for hours.

**Nothing here is a download.** Official downloads are only on Deciplain's
[Releases page](https://github.com/Boussenme/deciplain/releases).

## Why a separate repository

CircleCI's GitHub App asks for write access to contents, issues, pull requests and commit statuses of every repository
it is installed on. Deciplain is public, so the checks only need to download it. CircleCI is therefore installed on this
small repository only and has no access to Deciplain's own repository, tags or releases. A change in Deciplain also
cannot change the rules it is judged by.

## When it runs

| Situation | What happens |
|---|---|
| A push here or to Deciplain | Nothing. |
| By hand: **Trigger Pipeline** with `run_macos` = `true` | A run for `commit` (a full commit id, tag or branch; empty = head of `main`). |
| Schedule (**not switched on**; once a day if it is) | A small Linux job compares `main` with the last commit that passed. It starts a run only if a file changed that matters for macOS. |

Documentation, styling, website and Windows-only changes never start a scheduled run (`unrelated_to_macos` in
`policy.json`). Any other file does, including one the list does not know. A release candidate changes `VERSION`, so it
always does. "No run needed" is not a macOS pass.

## What a run does

One job on `m4pro.medium`, macOS 15:

1. checks that the machine is native Apple Silicon macOS and the source is exactly the requested commit, from a branch or
   tag of the canonical repository;
2. builds the interface, and downloads the exact Python that Deciplain's app ships (checked against its SHA-256). The
   machine's own Python loads libraries from Homebrew's folder, which Deciplain's sandbox correctly refuses to read;
3. checks the Keychain round trip, local socket identity, process and lock behaviour, and both Seatbelt sandboxes with
   Deciplain's own `macos_smoke.py`;
4. builds the app and disk image with Deciplain's own `build_app.sh`, starts, checks and stops the app, and checks both
   sandboxes again with the Python inside the app;
5. runs the mandatory security and platform tests (connected accounts, sign-in, pairing, API security, sandboxes);
6. runs the full test suite. Steps 5 and 6 start only if everything before them passed;
7. replaces the app while it runs, and writes `evidence.json` and `SHA256SUMS`.

The job fails if anything is missing, skipped, stopped, failed, reported twice or contradictory. Some tests do not apply to macOS or to the public
source. Each is listed with its reason in `policy.json` (`reviewed_skips`); a skip that is not listed fails the run.
Connected-account tests that need Linux's bubblewrap are among them, so they are not covered here.

## Using a run for a release

```sh
python3 -I scripts/trust_gate.py --project SLUG --workflow WORKFLOW_ID --commit RELEASE_COMMIT --harness THIS_REPO_COMMIT --out NEW_FOLDER
```

The gate reads everything from CircleCI itself, through the signed-in `circleci` command, because this project's runs are
not public. It never reads or prints the token. It passes only if the run is from this project, this
reviewed configuration and that exact commit, on an Apple Silicon machine, with the full suite, every check passed and
every checksum correct. It publishes nothing.

- If a run was repeated inside one pipeline and any try did not succeed, the gate refuses it. Start a new pipeline.
- The result is **CircleCI evidence**, level `ci`. It is not a test on a person's Mac.
- A disk image built here must not get GitHub's build provenance attestation: GitHub did not build it. Deciplain's
  `release.yml` attests every disk image it publishes, so today the official one must still come from GitHub Actions.
- CircleCI keeps artifacts for at most 30 days. Save the gate's folder with the release records.

## Prepared, not in use: a signed hand-over to GitHub

Meant for one case only: GitHub never gave its Apple Silicon job a machine, and everything else passed there.

1. A run with `sign` = `true` adds a separate Linux job. It judges the evidence again and signs `SHA256SUMS` with
   CircleCI's short-lived identity through Sigstore. No key is stored. **Every signature stays in a public log for ever**,
   with ids and this repository's address.
2. `trust_gate.py --signed` checks the run as above, fetches the signature and checks that the signing job made it.
3. `check_handover.py` runs on a GitHub machine without any right to publish. It trusts nobody who hands files over: the
   signature must cover every file, the evidence is judged again against the release's own source, and GitHub's own job
   list must show that its Apple Silicon job was cancelled without ever getting a machine. It stays "cancelled".

Known limits: Sigstore's certificate for CircleCI does not name the commit of this repository. Only step 2 can check it,
because it asks CircleCI. The signature shows where a file comes from, not that it is free of faults.

## Cost

Free plan, no payment card. A macOS minute costs 200 credits, and the plan gives 30,000 credits a month, so at most
150 minutes. Every step has a time limit. When the credits are used up, wait for the next month; do not buy more.

## Tests of this repository

`python3 -m unittest discover -s tests` runs on any system with simulated data. It proves nothing about macOS.
