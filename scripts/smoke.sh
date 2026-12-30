#!/usr/bin/env bash
# Smoke-test the CLI against the real Censys API.
#
# The unit tests run against stubs, so they prove the request and response
# handling but not that the live API still answers the way the stubs assume.
# This is the check that does. It needs a token:
#
#   export CENSYS_TOKEN=...            # a Personal Access Token is enough to start
#   export CENSYS_ORG=...              # optional; search and cert-hosts need it
#   scripts/smoke.sh
#
# Each command is reported as one of:
#   ok      it ran and produced output
#   empty   it ran cleanly but returned nothing
#   plan    the API refused it (401/403/422), which on a free account usually
#           means the endpoint needs a paid plan, not that the CLI is wrong
#   FAIL    anything else: a parse error, a timeout, a bad flag. Look at these.
#
# Everything is read-only except rescan, which costs credits and is skipped
# unless SMOKE_RESCAN=1. Commands that write (tags, comments, collections,
# discover, censeye) are never run here. Targets are well-known public hosts. Every host,
# enrichment and DNS call spends credits or counts against a daily limit, so
# expect a few credits to go.
set -uo pipefail

cd "$(dirname "$0")/.."
: "${CENSYS_TOKEN:?set CENSYS_TOKEN to run the smoke test}"

# Which binary to test: BIN if set, else a prebuilt one in ./bin for this
# system (what the test bundle ships), else build from source.
bin="${BIN:-}"
if [ -z "$bin" ]; then
	os="$(uname -s | tr '[:upper:]' '[:lower:]')"
	arch="$(uname -m)"
	case "$arch" in x86_64) arch=amd64 ;; aarch64) arch=arm64 ;; esac
	if [ -x "bin/censys_go-$os-$arch" ]; then
		bin="bin/censys_go-$os-$arch"
	elif command -v go >/dev/null 2>&1 && [ -f main.go ]; then
		bin="$(mktemp -d)/censys_go"
		go build -o "$bin" . || exit 1
	else
		echo "no usable binary: expected bin/censys_go-$os-$arch (executable)." >&2
		echo "On WSL, unpack inside the Linux filesystem (~), not under /mnt/c, or run: chmod +x bin/*" >&2
		exit 1
	fi
fi
bin="$(cd "$(dirname "$bin")" && pwd)/$(basename "$bin")"

since="$(date -u -d '7 days ago' +%F 2>/dev/null || date -u -v-7d +%F)"
ip="${SMOKE_IP:-1.1.1.1}"
name="${SMOKE_NAME:-example.com}"
failures=0

run() {
	local label="$1"
	shift
	local out err code
	out="$(mktemp)"
	err="$(mktemp)"
	"$bin" --quiet --timeout 90s "$@" >"$out" 2>"$err"
	code=$?
	if [ $code -eq 0 ] && [ -s "$out" ]; then
		printf '  ok     %s\n' "$label"
	elif [ $code -eq 0 ]; then
		printf '  empty  %s\n' "$label"
	elif grep -Eq 'HTTP (401|403|422)|[Ff]orbidden|[Uu]nauthori[sz]ed|Missing organization|needs an organization ID' "$err"; then
		printf '  plan   %s: %s\n' "$label" "$(head -1 "$err")"
	else
		printf '  FAIL   %s: %s\n' "$label" "$(head -1 "$err")"
		failures=$((failures + 1))
	fi
	rm -f "$out" "$err"
}

echo "Smoke test against the live API (host $ip, name $name)"
# A real certificate to look up: the first one the host serves.
cert="$("$bin" --quiet host "$ip" 2>/dev/null | head -1 | sed -n 's/.*"cert_sha256":"\([0-9a-f]\{64\}\)".*/\1/p')"

run "credits"                 credits
run "account"                 account
run "host"                    host "$ip"
run "enrich"                  enrich "$ip"
run "timeline"                timeline "$ip" --since "$since"
run "service-history"         service-history "$ip" --since "$since" --pages 1
run "dns (name)"              dns "$name" --pages 1
run "dns (address)"           dns "$ip" --pages 1
run "webprop-timeline"        webprop-timeline "$name:443" --since "$since"
run "webprop"                 webprop "$name:443"
run "host-diff"               host-diff "$ip" --since "$since"
run "convert-query"           convert-query 'services.port: 22'
run "collections list"        collections list
run "tags list"               tags list
run "comments list"           comments list
run "threats"                 threats
run "members"                 members
if [ -n "$cert" ]; then
	run "cert"                cert "$cert"
	run "cert --pem"          cert --pem "$cert"
	run "cert (batch)"        cert "$cert" "$cert"
else
	echo "  skip   cert (no certificate found on $ip)"
fi
run "search"                  search -q 'host.services.port=22' --pages 1
run "search --full"           search 'host.services.port=22' --page-size 1 --full
run "search --fields"         search 'host.services.port=22' --page-size 1 --fields host.ip,host.services.software.version
run "search (certificates)"   search "cert.names: \"$name\"" --page-size 1
run "search (web properties)" search "web.hostname: \"$name\"" --page-size 1
run "view"                    view "$ip"
run "subdomains"              subdomains "$name"
run "hnri"                    hnri "$ip"
run "aggregate"               aggregate -q 'host.services.port=22' --field host.location.country

if [ "${SMOKE_RESCAN:-0}" = 1 ]; then
	run "rescan"              rescan "$ip:443" --protocol http
else
	echo "  skip   rescan (costs credits; set SMOKE_RESCAN=1)"
fi

echo
if [ $failures -eq 0 ]; then
	echo "No failures. 'plan' lines mean the account cannot use that endpoint, not that the CLI is broken."
else
	echo "$failures command(s) FAILED. Those are the ones worth reporting."
	exit 1
fi
