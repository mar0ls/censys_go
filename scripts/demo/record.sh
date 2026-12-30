#!/usr/bin/env bash
# Re-record the README GIFs from docs/demo/*.tape against the local mock API.
#
# Needs vhs (https://github.com/charmbracelet/vhs), which pulls in ttyd and
# ffmpeg. Nothing here talks to Censys: the data comes from scripts/demo/mockapi
# and is synthetic.
#
#   scripts/demo/record.sh              # every tape
#   scripts/demo/record.sh hunt         # one tape
set -euo pipefail

cd "$(dirname "$0")/../.."
command -v vhs >/dev/null || { echo "vhs is not installed: brew install vhs" >&2; exit 1; }

work="$(mktemp -d)"
trap 'kill "${mock_pid:-0}" 2>/dev/null || true; rm -rf "$work"' EXIT

go build -o "$work/censys_go" .
go build -o "$work/mockapi" ./scripts/demo/mockapi

"$work/mockapi" -addr 127.0.0.1:8099 >"$work/mock.log" 2>&1 &
mock_pid=$!
sleep 1

export PATH="$work:$PATH"
tapes=("$@")
if [ ${#tapes[@]} -eq 0 ]; then
	tapes=(explorer discover hunt enrich-dns rescan analyze team)
fi

for tape in "${tapes[@]}"; do
	echo "recording $tape"
	vhs "docs/demo/$tape.tape"
done
