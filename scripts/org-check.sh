#!/usr/bin/env bash
# Check every command that needs an organization against the live API and keep
# the raw output, so a failure can be read, shared and fixed afterwards.
#
# smoke.sh says whether a command worked. This keeps what each one printed.
#
#   export CENSYS_TOKEN=...
#   export CENSYS_ORG=...
#   scripts/org-check.sh                 # read-only commands only
#   ORG_WRITE=1 scripts/org-check.sh     # also create, use and delete throwaway objects
#
# Output goes to ./org-check-out/<name>.out (results, stdout) and <name>.err
# (status lines and errors, stderr), plus summary.txt. Nothing here prints the
# token. The files do contain your organization's data, so read them before
# sharing them.
#
# Costs: search, aggregate and host spend a few credits. rescan and discover
# are skipped unless ORG_SCAN=1, because each costs credits and starts a scan.
set -uo pipefail

cd "$(dirname "$0")/.."
: "${CENSYS_TOKEN:?set CENSYS_TOKEN}"
: "${CENSYS_ORG:?set CENSYS_ORG; this script is for the commands that need one}"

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

out="${OUT:-org-check-out}"
mkdir -p "$out"
: >"$out/summary.txt"

ip="${CHECK_IP:-1.1.1.1}"
name="${CHECK_NAME:-example.com}"
since="$(date -u -d '7 days ago' +%F 2>/dev/null || date -u -v-7d +%F)"
fails=0

# run NAME ARGS...: save stdout and stderr, then classify the outcome.
run() {
	local label="$1" file
	shift
	file="$out/$(printf '%s' "$label" | tr -c 'A-Za-z0-9._-' '_')"
	"$bin" --timeout 120s "$@" >"$file.out" 2>"$file.err"
	local code=$?
	local verdict
	if [ $code -eq 0 ] && [ -s "$file.out" ]; then
		verdict=ok
	elif [ $code -eq 0 ]; then
		verdict=empty
	elif grep -Eq 'HTTP (401|403|422)|[Ff]orbidden|[Uu]nauthori[sz]ed' "$file.err"; then
		verdict=plan
	else
		verdict=FAIL
		fails=$((fails + 1))
	fi
	printf '%-7s %s\n' "$verdict" "$label" | tee -a "$out/summary.txt"
}

# first_id FILE KEY: the first value of KEY in an ndjson result file.
first_id() { head -1 "$1" 2>/dev/null | jq -r --arg k "$2" '.[$k] // empty' 2>/dev/null; }

echo "Checking the org-only commands (results in $out/)"

run account              account
run members              members
run credits              credits
run enrich               enrich "$ip"
run dns-name             dns "$name" --pages 1
run dns-ip               dns "$ip" --pages 1
run dns-name-ranges      dns "$name" --ranges --pages 1
run service-history      service-history "$ip" --pages 1
run search               search -q 'host.services.port=22' --pages 1
run aggregate            aggregate -q 'host.services.port=22' --field host.location.country
run convert-query        convert-query 'services.port: 22' 'ipv4_host_count > 10'
run host-diff            host-diff "$ip" --since "$since"
run collections-list     collections list
run tags-list            tags list
run comments-list        comments list
run threats              threats
run censeye-list         censeye list
run value-counts         value-counts --where 'host.services.port=22'

# cert-hosts needs a real fingerprint: take one off the host.
cert="$("$bin" --quiet host "$ip" 2>/dev/null | jq -r '[.services[].cert_sha256 // empty][0] // empty' 2>/dev/null | head -1)"
if [ -n "$cert" ]; then
	run cert-hosts       cert-hosts "$cert" --pages 1
else
	echo "skip    cert-hosts (no certificate found on $ip)" | tee -a "$out/summary.txt"
fi

# Collections events and censeye need ids that already exist.
col="$(first_id "$out/collections-list.out" id)"
if [ -n "$col" ]; then
	run collections-get    collections get "$col"
	run collections-events collections events "$col" --pages 1
	run collections-search search -q 'host.services.port=22' --collection "$col" --pages 1
else
	echo "skip    collections get/events/search (no collection in the org)" | tee -a "$out/summary.txt"
fi

if [ "${ORG_WRITE:-0}" = 1 ]; then
	echo "Write cycle: creating throwaway objects and removing them again"
	stamp="censys_go-check-$(date +%s)"

	run tag-create       tags create --name "$stamp" --description "created by org-check.sh"
	tag="$(first_id "$out/tag-create.out" id)"
	if [ -n "$tag" ]; then
		run tag-get          tags get "$tag"
		run tag-assign       tags assign "$tag" "$ip"
		asg="$(first_id "$out/tag-assign.out" id)"
		run tag-assignments  tags assignments "$tag"
		run tag-update       tags update "$tag" --description "updated"
		[ -n "$asg" ] && run tag-unassign tags unassign "$tag" "$asg"
		run tag-delete       tags delete "$tag" --yes
	fi

	run comment-add      comments add "$ip" "$stamp: created by org-check.sh"
	cmt="$(first_id "$out/comment-add.out" id)"
	if [ -n "$cmt" ]; then
		run comment-list     comments list --asset "$ip"
		run comment-update   comments update "$cmt" "$stamp: updated"
		run comment-delete   comments delete "$cmt" --yes
	fi

	run collection-create collections create --name "$stamp" --query "host.services.port=443 and host.ip=\"$ip\""
	newcol="$(first_id "$out/collection-create.out" id)"
	if [ -n "$newcol" ]; then
		run collection-get    collections get "$newcol"
		run collection-events collections events "$newcol" --pages 1
		run collection-update collections update "$newcol" --description "updated"
		run collection-delete collections delete "$newcol" --yes
	fi
else
	echo "skip    write cycle (set ORG_WRITE=1 to create and delete throwaway objects)" | tee -a "$out/summary.txt"
fi

if [ "${ORG_SCAN:-0}" = 1 ]; then
	run rescan           rescan "$ip:443" --protocol http
	scan="$(first_id "$out/rescan.out" tracked_scan_id)"
	[ -n "$scan" ] && run scan-status scan-status "$scan"
	run discover         discover "$ip:8443"
	run censeye-run      censeye run "$ip" --wait 5m
else
	echo "skip    rescan, discover, censeye run (cost credits; set ORG_SCAN=1)" | tee -a "$out/summary.txt"
fi

echo
echo "Summary in $out/summary.txt; $fails FAIL."
echo "Read the .err file of every FAIL first. 'plan' means the account cannot use it."
[ "$fails" -eq 0 ]
