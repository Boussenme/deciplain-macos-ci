cd "$TREE"
OLD=$WORK/app/Deciplain.app; NEW=$WORK/new/Deciplain.app
rm -rf "$WORK/new"; mkdir -p "$WORK/new"; cp -R "$OLD" "$NEW"
echo "# update test" >> "$NEW/Contents/Resources/app/backend/platform_support/capabilities.py"
"$WORK/runtime/python/bin/python3" -B packaging/common/update_test.py \
	--old-python "$OLD/Contents/Resources/python/bin/python3" --old-app "$OLD/Contents/Resources/app" \
	--new-python "$NEW/Contents/Resources/python/bin/python3" --new-app "$NEW/Contents/Resources/app" \
	--report "$OUT/update.json"
