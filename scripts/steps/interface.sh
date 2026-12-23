cd "$TREE/frontend"
PATH="$WORK/node:$PATH"; export PATH
npm ci --no-audit --no-fund
npm run build
