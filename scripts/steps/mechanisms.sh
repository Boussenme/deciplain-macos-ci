# Deciplain's own macOS smoke check: peer credentials, process and lock behaviour, links, a Keychain round trip and
# both Seatbelt sandboxes. No model or agent runs.
cd "$TREE"
"$WORK/venv/bin/python" -I tools/platform_smoke/macos_smoke.py --evidence ci
cp tools/platform_smoke/macos_smoke_report_*.json "$OUT/macos_mechanisms.json"
