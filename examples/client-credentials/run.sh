#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

CONTAINER=${CONTAINER:-podman}
IDP_BIN=${IDP_BIN:-basic-oauth2-server}
IDP_PORT=${IDP_PORT:-18081}
RUN=.run

rm -rf "$RUN"
mkdir -p "$RUN/config" "$RUN/data" "$RUN/state"
export XDG_CONFIG_HOME="$PWD/$RUN/config"
export XDG_DATA_HOME="$PWD/$RUN/data"
export XDG_STATE_HOME="$PWD/$RUN/state"
export APP_KEY="${APP_KEY:-0123456789012345678901234567890123456789}"

"$IDP_BIN" clients create --client-id machine \
  --client-secret base64:bWFjaGluZS1zZWNyZXQ= --scope read

"$IDP_BIN" serve --host 127.0.0.1 --port "$IDP_PORT" \
  --hs256-signing-secret dev=base64:MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE= \
  > "$RUN/server.log" 2>&1 &
SERVER_PID=$!
trap 'kill "$SERVER_PID" 2>/dev/null || true' EXIT

for _ in $(seq 1 100); do
  if curl -fsS "http://127.0.0.1:$IDP_PORT/health" > /dev/null 2>&1; then
    break
  fi
  sleep 0.1
done
curl -fsS "http://127.0.0.1:$IDP_PORT/health" > /dev/null

"$CONTAINER" build -t basic-oauth2-server-client-credentials .
"$CONTAINER" run --rm --network host \
  -e "ISSUER=http://127.0.0.1:$IDP_PORT" \
  -e CLIENT_ID=machine \
  -e CLIENT_SECRET=machine-secret \
  basic-oauth2-server-client-credentials
