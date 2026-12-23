# Python packages in a private environment; Node 20 as in Deciplain's own workflows when the image can provide it.
python3 -c 'import sys; assert sys.version_info[:2] == (3, 13), sys.version'
python3 -m venv "$WORK/venv"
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
