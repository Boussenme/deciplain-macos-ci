cd "$TREE"
sh packaging/macos/build_app.sh . "$OUT" arm64 "$(tr -d ' \n' < VERSION)"
