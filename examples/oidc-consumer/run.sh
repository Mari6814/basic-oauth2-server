#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

CONTAINER=${CONTAINER:-podman}
IDP_BIN=${IDP_BIN:-basic-oauth2-server}
IDP_PORT=${IDP_PORT:-18080}
KEY=${KEY:-../../tests/keys/rsa-private.pem}
RUN=.run

rm -rf "$RUN"
mkdir -p "$RUN/config" "$RUN/data" "$RUN/state"
export XDG_CONFIG_HOME="$PWD/$RUN/config"
export XDG_DATA_HOME="$PWD/$RUN/data"
export XDG_STATE_HOME="$PWD/$RUN/state"
export APP_KEY="${APP_KEY:-0123456789012345678901234567890123456789}"

"$IDP_BIN" users create -u alice -p secret
"$IDP_BIN" clients create --client-id oidc-app --public --algorithm RS256 \
  --oidc --scope openid --scope profile \
  --redirect-uri http://127.0.0.1:9999/callback

"$IDP_BIN" serve --host 127.0.0.1 --port "$IDP_PORT" --rsa-key "main=$KEY" \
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

"$CONTAINER" build -t basic-oauth2-server-oidc-consumer .
"$CONTAINER" run --rm --network host \
  -e "ISSUER=http://127.0.0.1:$IDP_PORT" basic-oauth2-server-oidc-consumer
