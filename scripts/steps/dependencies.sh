# Python packages in a private environment; Node 20 as in Deciplain's own workflows when the image can provide it.
PY=
for p in python3 python3.13 "$HOME"/.pyenv/versions/3.13*/bin/python3 /opt/homebrew/bin/python3.13; do
	if "$p" -c 'import sys; sys.exit(sys.version_info[:2] != (3, 13))' 2>/dev/null; then PY=$p; break; fi
done
[ -n "$PY" ] || { echo "Python 3.13 is not on this machine"; exit 1; }
"$PY" -m venv "$WORK/venv"
"$WORK/venv/bin/python" -m pip install --disable-pip-version-check --no-input -r "$TREE/requirements.txt"
for d in "${NVM_DIR:-$HOME/.nvm}" /opt/homebrew/opt/nvm /usr/local/opt/nvm; do
	if [ -s "$d/nvm.sh" ]; then
		set +eu; . "$d/nvm.sh"; nvm install 20; NODE=$(nvm which 20); set -eu
		[ -x "$NODE" ] && ln -sfn "$(dirname "$NODE")" "$WORK/node"
		break
	fi
done
[ -e "$WORK/node" ] || ln -sfn "$(dirname "$(command -v node)")" "$WORK/node"
"$WORK/node/node" --version | tee "$WORK/node-version"
