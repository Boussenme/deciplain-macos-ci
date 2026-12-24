# Both Seatbelt sandboxes, checked with the Python and the code inside the app that app_smoke took out of the disk image.
cd "$TREE"
"$WORK/app/Deciplain.app/Contents/Resources/python/bin/python3" -I -B -X utf8 packaging/macos/sandbox_test.py \
	--report "$OUT/app_sandbox.json"
