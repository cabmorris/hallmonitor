#!/usr/bin/env bash
# Builds the Docker image, starts every example configuration and checks what
# the application receives. Needs Docker and Go.
set -euo pipefail
cd "$(dirname "$0")"

work="$(mktemp -d)"
export KEYS="$work/keys"
mkdir "$KEYS"
compose() { docker compose -f compose.yaml "$@"; }
cleanup() {
  status=$?
  [ "$status" = 0 ] || compose logs --tail 40 || true
  compose down --volumes --timeout 1 >/dev/null 2>&1 || true
  rm -rf "$work"
  exit "$status"
}
trap cleanup EXIT

docker build --quiet --tag hallmonitor:test ../.. &
build=$!
go build -o "$work/sign" ../../cmd/hallmonitor-sign
"$work/sign" keygen -out "$work/key.pem" >/dev/null
"$work/sign" directory -key "$work/key.pem" >"$KEYS/keys.json"
chmod 755 "$work" "$KEYS"
chmod 644 "$KEYS/keys.json"
wait "$build"
compose up --detach --quiet-pull

# An address that OpenAI publishes for ChatGPT-User.
openai="$(curl -fsS -m 20 https://openai.com/chatgpt-user.json | grep -oE '"ipv4Prefix": *"[0-9.]+' | awk -F'"' 'NR == 1 { print $NF }')"

failures=0
fail() { echo "FAIL $1"; failures=$((failures + 1)); }
# expect NAME PATTERN checks the response in $out.
expect() { grep -qiE "$2" <<<"$out" || { fail "$1: no match for $2"; echo "$out"; }; }
reject() { ! grep -qiE "$2" <<<"$out" || { fail "$1: unexpected match for $2"; echo "$out"; }; }
address() { compose port "$1" "$2"; }

for target in hallmonitor-proxy:8080 nginx:80 envoy:80 caddy:80 traefik:80; do
  name="${target%:*}"
  url="http://$(address "$name" "${target#*:}")/a%2Fb?q=1"
  for _ in $(seq 60); do
    curl -fsS -o /dev/null -H 'Host: site.example' "$url" 2>/dev/null && break
    sleep 0.5
  done

  out="$(curl -sS -H 'Host: site.example' -H 'Hallmonitor-Status: verified' -H 'Hallmonitor-Agent-Id: forged' -H 'Hallmonitor-Claimed-Agent-Id: forged' -H 'Hallmonitor_Status: forged' "$url")"
  expect "$name unknown" '^Hallmonitor-Status: unknown'
  reject "$name unknown" 'forged|Hallmonitor-Status: verified|X-Original-'

  # The test host is a trusted proxy, so its X-Forwarded-For counts where the
  # proxy keeps it. Caddy and Traefik replace it. X-Original-Addr never counts.
  case "$name" in
    caddy | traefik) listed=address_unknown other=address_unknown ;;
    *) listed= other=address_not_listed ;;
  esac
  visit() { curl -sS -A 'ChatGPT-User/1.0' -H 'Host: site.example' -H "X-Original-Addr: $openai" -H "X-Forwarded-For: $1" "$url"; }
  for _ in $(seq 30); do # the list loads in the background
    out="$(visit "$openai")"
    grep -q 'list_unavailable' <<<"$out" || break
    sleep 0.5
  done
  if [ -z "$listed" ]; then
    expect "$name listed address" '^Hallmonitor-Status: verified'
    expect "$name listed address" '^Hallmonitor-Method: published-ip'
    expect "$name listed address" '^Hallmonitor-Agent-Id: openai.com/ChatGPT-User'
  else
    expect "$name replaced address" "^Hallmonitor-Reason: $listed"
  fi
  out="$(visit 1.1.1.1)"
  expect "$name other address" '^Hallmonitor-Status: unverified'
  expect "$name other address" "^Hallmonitor-Reason: $other"
  expect "$name other address" '^Hallmonitor-Claimed-Agent-Id: openai.com/ChatGPT-User'

  sign=("$work/sign" send -key "$work/key.pem" -agent https://agent.example/keys -H 'Host: site.example')
  out="$("${sign[@]}" -cover @method -cover @path -cover @query -cover @target-uri "$url")"
  expect "$name signed" '^HTTP/1.1 200'
  expect "$name signed" '^Hallmonitor-Status: verified'
  expect "$name signed" '^Hallmonitor-Agent-Id: https://agent.example/keys'
  expect "$name signed" '^GET /a%2Fb\?q=1 '

  out="$("${sign[@]}" -H 'X-Note: before' -cover x-note "$url")"
  expect "$name covered header" '^Hallmonitor-Status: verified'

  "$work/sign" sign -key "$work/key.pem" -agent https://agent.example/keys -H 'Host: other.example' "$url" |
    grep -v '^Host:' >"$work/headers"
  out="$(curl -sS -i -H 'Host: site.example' -H "@$work/headers" "$url")"
  expect "$name tampered" '^HTTP/1.1 200'
  expect "$name tampered" '^Hallmonitor-Status: unverified'
  expect "$name tampered" '^Hallmonitor-Reason: bad_signature'
  expect "$name tampered" '^Hallmonitor-Claimed-Agent-Id: https://agent.example/keys'
  reject "$name tampered" '^Hallmonitor-Agent-Id: https'

  out="$(curl -sS -i -X POST --data body -H 'Host: site.example' "$url")"
  expect "$name with a body" '^HTTP/1.1 200'
  expect "$name with a body" '^Content-Length: 4'

  "$work/sign" sign -key "$work/key.pem" -agent https://agent.example/keys -method POST -H 'Host: site.example' \
    -H 'Content-Length: 4' -cover content-length "$url" | grep -vE '^(Host|Content-Length):' >"$work/headers"
  out="$(curl -sS -i -X POST --data body -H 'Host: site.example' -H "@$work/headers" "$url")"
  expect "$name signed body" '^Hallmonitor-Status: verified'
  echo "done $name"
done

admin="http://$(address hallmonitor-proxy 9090)"
# Ready means that every registry agent's keys have been requested. An agent that
# does not answer takes 5 seconds.
for _ in $(seq 60); do
  curl -fsS -o /dev/null "$admin/readyz" 2>/dev/null && break
  sleep 0.5
done
out="$(curl -sS "$admin/readyz" "$admin/metrics")"
expect metrics '^ready'
expect metrics '^hallmonitor_requests_total\{status="verified",reason=""\} [1-9]'

# With Hall Monitor down, requests still arrive, and forged headers do not.
compose stop --timeout 1 hallmonitor-nginx hallmonitor-envoy >/dev/null 2>&1
for name in nginx envoy; do
  out="$(curl -sS -i -H 'Host: site.example' -H 'Hallmonitor-Status: verified' -H 'Hallmonitor_Status: verified' -H 'Hallmonitor-Claimed-Agent-Id: forged' "http://$(address "$name" 80)/")"
  expect "$name without Hall Monitor" '^HTTP/1.1 200'
  reject "$name without Hall Monitor" '^Hallmonitor[-_]'
  echo "done $name without Hall Monitor"
done

[ "$failures" = 0 ] || { echo "$failures checks failed" >&2; exit 1; }
echo "all examples work"
