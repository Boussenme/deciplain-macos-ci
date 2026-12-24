# Python with its packages in a private folder; Node 20 as in Deciplain's own workflows when the image can provide it.
# The checks run on the Python that Deciplain ships in its Mac app: the same archive, version and SHA-256, read from
# its own build script. The image's Python (pyenv) needs Homebrew's libraries, and the Seatbelt sandbox rightly refuses
# to read Homebrew's folders, so model code could not start there.
# The packages go into that Python itself, as in the app, not into a venv: a venv is a second folder in the home folder that
# the sandbox must read, and a security test rightly fails when the sandbox rules name a home folder it does not expect.
B=$TREE/packaging/macos/build_app.sh
value() { sed -n "s/^$1=\([A-Za-z0-9._-]*\)\$/\1/p" "$B"; }
TAG=$(value PBS_TAG); PYV=$(value PY)
SHA=$(sed -n 's/^[[:space:]]*arm64) TRIPLE=aarch64-apple-darwin; SHA=\([0-9a-f]\{64\}\) ;;$/\1/p' "$B")
[ -n "$TAG" ] && [ -n "$PYV" ] && [ "${#SHA}" = 64 ] || { echo "cannot read the pinned Python from build_app.sh"; exit 1; }
curl -fsSL --retry 3 -o "$WORK/python.tar.gz" \
	"https://github.com/astral-sh/python-build-standalone/releases/download/$TAG/cpython-$PYV%2B$TAG-aarch64-apple-darwin-install_only.tar.gz"
echo "$SHA  $WORK/python.tar.gz" | shasum -a 256 -c -
mkdir -p "$WORK/runtime"; tar -xzf "$WORK/python.tar.gz" -C "$WORK/runtime"
"$WORK/runtime/python/bin/python3" -c 'import sys; print(sys.version); sys.exit(sys.version_info[:2] != (3, 13))'
"$WORK/runtime/python/bin/python3" -I -m pip install --disable-pip-version-check --no-input -r "$TREE/requirements.txt"
for d in "${NVM_DIR:-$HOME/.nvm}" /opt/homebrew/opt/nvm /usr/local/opt/nvm; do
	if [ -s "$d/nvm.sh" ]; then
		set +eu; . "$d/nvm.sh"; nvm install 20; NODE=$(nvm which 20); set -eu
		[ -x "$NODE" ] && ln -sfn "$(dirname "$NODE")" "$WORK/node"
		break
	fi
done
[ -e "$WORK/node" ] || ln -sfn "$(dirname "$(command -v node)")" "$WORK/node"
"$WORK/node/node" --version | tee "$WORK/node-version"
