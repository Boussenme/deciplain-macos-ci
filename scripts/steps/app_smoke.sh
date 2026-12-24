# The app is taken out of the disk image, as a user does, and started, checked and stopped with its own Python.
cd "$TREE"
MNT=$(mktemp -d)
hdiutil attach -nobrowse -readonly -mountpoint "$MNT" "$OUT"/Deciplain-*-macos-arm64-experimental.dmg
trap 'hdiutil detach "$MNT" >/dev/null 2>&1 || true' EXIT
rm -rf "$WORK/app"; mkdir -p "$WORK/app"
cp -R "$MNT/Deciplain.app" "$WORK/app/"
APP=$WORK/app/Deciplain.app
codesign --verify --deep --strict "$APP"
test "$(lipo -archs "$APP/Contents/Resources/python/bin/python3")" = arm64
"$WORK/runtime/python/bin/python3" -B packaging/common/smoke_test.py --python "$APP/Contents/Resources/python/bin/python3" \
	--app "$APP/Contents/Resources/app" --launcher "$APP/Contents/MacOS/Deciplain" --report "$OUT/app_smoke.json"
