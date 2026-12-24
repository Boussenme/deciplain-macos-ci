# Deciplain's own macOS smoke check: peer credentials, process and lock behaviour, links, a Keychain round trip and
# both Seatbelt sandboxes. No model or agent runs.
cd "$TREE"
rc=0
"$WORK/runtime/python/bin/python3" -I tools/platform_smoke/macos_smoke.py --evidence ci || rc=$?
cp tools/platform_smoke/macos_smoke_report_*.json "$OUT/macos_mechanisms.json"  # kept and shown when it failed too
cat "$OUT/macos_mechanisms.json"
exit "$rc"
