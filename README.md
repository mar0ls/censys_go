# censys_go

[![CI](https://github.com/mar0ls/censys_go/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/mar0ls/censys_go/actions/workflows/ci.yml)
[![Release](https://github.com/mar0ls/censys_go/actions/workflows/release.yml/badge.svg)](https://github.com/mar0ls/censys_go/actions/workflows/release.yml)
[![Latest release](https://img.shields.io/github/v/release/mar0ls/censys_go?style=flat&logo=github&sort=semver)](https://github.com/mar0ls/censys_go/releases/latest)
[![Go version](https://img.shields.io/badge/go-1.26%2B-00ADD8?style=flat&logo=go)](https://golang.org/doc/install)
[![Docs](https://img.shields.io/badge/docs-generated-blueviolet?style=flat&logo=markdown)](docs/DOCUMENTATION.md)

**A fast, scriptable CLI for the Censys Platform API (v3).** Search the internet,
pivot from one artifact to the whole campaign, watch collections, tag and comment
on what you find, and pipe all of it into `jq`. Built on the official
[censys-sdk-go](https://github.com/censys/censys-sdk-go) (MIT).

<p align="center">
  <img src="docs/img/hunt.gif" alt="Searching for a C2 population, aggregating it by country, then pivoting from its certificate to every host that served it" width="820"/>
</p>

> **About the recordings.** Every GIF here is captured against a local mock of the
> API (`scripts/demo`), not against Censys. Addresses come from the RFC 5737
> documentation ranges and names end in `.test`, so nothing shown is a real host.
> Re-record them with `scripts/demo/record.sh`.

## Contents

[What it does](#what-it-does) · [Quick start](#quick-start) ·
[What your plan can use](#what-your-plan-can-use) · [Commands](#commands) ·
[Recipes](#recipes) · [Output](#output-and-pipelines) · [Security](#security) ·
[Limits and credits](#limits-and-credits) · [Coming from the Python package](#coming-from-the-python-censys-package) ·
[Development](#development)

## What it does

| Area | Commands |
|---|---|
| **Look up** | `host` (batched, CIDR, stdin), `webprop`, `cert` (batched, `--pem`), `enrich` |
| **Search** | `search`, `aggregate`, `convert-query` (legacy syntax to CenQL), all optionally inside a collection |
| **Pivot** | `cert-hosts`, `censeye`, `value-counts`, `dns` (both directions) |
| **History** | `timeline`, `webprop-timeline`, `service-history`, `host-diff` |
| **Act** | `rescan`, `discover`, `scan-status` |
| **Organize** | `collections`, `tags`, `comments` |
| **Threats** | `threats` |
| **Account** | `account`, `members`, `credits`, `config` |

It streams (results appear as they arrive), keeps stdout clean for data and puts
everything else on stderr, retries what the API says is retryable, and stops
cleanly on Ctrl+C with what it already wrote.

## Quick start

```bash
git clone https://github.com/mar0ls/censys_go.git && cd censys_go
make build                                    # produces ./censys_go
```

Tagged releases ship binaries for linux, darwin and windows (amd64, arm64) with a
`SHA256SUMS`, on the [releases page](https://github.com/mar0ls/censys_go/releases).
You need Go 1.26 or newer to build from source (the SDK requires it).

**1. Get a token.** Create a Personal Access Token under *Settings > Personal
Access Tokens* in your Censys account. A Free account is enough to start.

**2. Give it to the tool**, without putting it on a command line:

```bash
export CENSYS_TOKEN=censys_...                         # for this shell
echo "censys_..." | censys_go config set --token-stdin # or store it (file mode 0600)
censys_go config show                                  # where it comes from, token redacted
```

**3. Try it.**

```bash
censys_go host 1.1.1.1 --format table
censys_go cert --pem $(censys_go host 1.1.1.1 --quiet | jq -r '.services[0].cert_sha256')
censys_go account
```

Paid plans also have an **organization ID**: pass `--org ID` or set `CENSYS_ORG`.
Free accounts have none, and the endpoints that need one say so (see below).

Running `censys_go` with no command opens an interactive menu.

## What your plan can use

The Censys docs tie endpoints to plans, and most of the newer ones need an
organization. This table combines the plan rules from the
[get started page](https://docs.censys.com/reference/get-started) with what was
**checked live** using a Free token (no organization).

| Command | Needs an org | Plan, per the docs | Checked live (Free) |
|---|---|---|---|
| `host`, `webprop`, `cert`, `cert --pem` | no | Free and up | works |
| `timeline`, `webprop-timeline` | no | Free and up | works |
| `credits`, `account` | no | any (user wallet without an org) | works |
| `host-diff` | no | history depth follows the plan | `403`: no access to historical data |
| `enrich`, `dns`, `service-history` | yes | Global Data: Starter and up | `422 Missing organization ID` |
| `search`, `aggregate`, `convert-query` | yes | Global Data: Starter and up | `403` (UI only for Free) |
| `collections`, `tags`, `comments` | yes | Collections: Starter and up | `422 Missing organization ID` |
| `members` | yes | org admins | needs `--org` |
| `rescan` | yes | Search and Core, not Starter | not checked (10 credits) |
| `cert-hosts`, `threats`, `censeye`, `value-counts`, `discover` | yes | Core with the Adversary Investigation module | `422` / not checked |

When the API refuses a call, the error is followed by a `[Hint]` line that says
which of these is probably the reason.

## Commands

```
censys_go [flags] <command> [flags] [arguments]
```

### Look up

| Command | Purpose |
|---|---|
| `host [IP\|CIDR ...] [-f FILE] [--at T]` | Hosts by address; reads stdin with no arguments; one request per 100 |
| `webprop HOST:PORT ... [-f FILE] [--at T]` | Web properties, in batches |
| `cert SHA256 ... [-f FILE] [--pem]` | Certificates; `--pem` prints the certificate itself |
| `enrich [IP ...] [--fields F] [--exclude F]` | Location, ASN, labels, reputation, with no standard credits |

### Search and pivot

| Command | Purpose |
|---|---|
| `search -q QUERY [--pages N] [--collection ID]` | Run a CenQL query and stream hosts |
| `aggregate -q QUERY [--field F] [--collection ID]` | Bucket a query to see a distribution |
| `convert-query QUERY ... [-f FILE]` | Translate legacy Search queries into CenQL |
| `cert-hosts SHA256 [--since D] [--port N]` | Every host seen serving a certificate, even dark ones |
| `censeye run TARGET` | Find the rare attributes an asset shares with others |
| `value-counts --where F=V,F=V` | Test how many assets share chosen values before hunting with them |
| `dns NAME\|IP [--type A,MX] [--ranges]` | What a name resolved to, or which names pointed at an address |

<p align="center">
  <img src="docs/img/enrich-dns.gif" alt="enrich, dns by name, dns by address and service-history" width="820"/>
</p>

### History and change

| Command | Purpose |
|---|---|
| `timeline IP` / `webprop-timeline HOST:PORT` | Scan and certificate changes over a window |
| `service-history IP [--port N] [--protocol P]` | When each service was open, as time ranges |
| `host-diff IP [--since D] [--until D]` | Which services appeared, vanished or changed between two moments |

<p align="center">
  <img src="docs/img/analyze.gif" alt="convert-query, host-diff and censeye run" width="820"/>
</p>

### Act

| Command | Purpose |
|---|---|
| `rescan HOST:PORT [--protocol P]` | Live rescan of a service (IP) or web origin (hostname), 10 credits |
| `discover HOST:PORT` | Live discovery of a service not yet observed |
| `scan-status ID` | Follow either one; costs nothing |

<p align="center">
  <img src="docs/img/rescan.gif" alt="rescan followed by scan-status until it completes" width="820"/>
</p>

### Organize

| Command | Purpose |
|---|---|
| `collections list\|get\|create\|update\|delete\|events` | Saved queries Censys keeps current, and what changed in them |
| `tags list\|get\|create\|update\|delete\|assign\|assignments\|unassign\|bulk-assign\|operation` | Label assets, one at a time or by query |
| `comments list\|add\|update\|delete` | Notes on assets |

Destructive actions (`delete`) need `--yes`.

<p align="center">
  <img src="docs/img/team.gif" alt="collections list and events, tags assign, comments add" width="820"/>
</p>

### Account and setup

| Command | Purpose |
|---|---|
| `account` / `members` / `credits [--days N]` | Who you are, who else is in the org, what you have left |
| `config show\|path\|set\|clear` | See where credentials come from, store or remove them |
| `completion bash\|zsh\|fish` | Shell completion, generated from the command table |
| `threats [-q QUERY]` | Active threats Censys observes |

```bash
source <(censys_go completion bash)           # bash, in ~/.bashrc
source <(censys_go completion zsh)           # zsh, in ~/.zshrc
censys_go completion fish > ~/.config/fish/completions/censys_go.fish
```

### Global flags

| Flag | Default | Meaning |
|---|---|---|
| `--org` | env `CENSYS_ORG` | Organization ID |
| `--format` | `ndjson` | `ndjson`, `json`, `table`, `csv` |
| `--output` | `-` | Write results to a file instead of stdout |
| `--quiet` | off | Suppress the status stream on stderr |
| `--timeout` | `60s` | Budget for one API call, retries included |
| `--no-retry` | off | Attempt each call once |
| `--api-url` | | Point at a proxy or a capture |

Exit status: `0` success, `2` malformed command line, `130` interrupted, `1`
otherwise. An interrupt keeps what was already written.

## Recipes

Hunt a C2 population, then widen it from one certificate:

```bash
censys_go search -q 'host.services.port=9001 and host.services.software.product:"Team Server"' --pages 0 > c2.ndjson
censys_go cert-hosts 3fa1b2c4... --since 2026-01-01 --pages 3 --format csv > observed.csv
cut -d, -f1 observed.csv | tail -n +2 | sort -u | censys_go host > fleet.ndjson
```

Ask what an address shares with the rest of the internet, then test a pivot:

```bash
censys_go censeye run 198.51.100.7
censys_go value-counts --where 'host.services.jarm.fingerprint=07d14d...' -q 'host.location.country="NL"'
```

Enrich a list without spending credits, and keep only what you need:

```bash
censys_go enrich -f suspects.txt --fields services.port --format table
```

Was port 9001 open when the incident happened, and what changed since?

```bash
censys_go service-history 198.51.100.7 --port 9001 --since 2026-03-01 --until 2026-04-01
censys_go host-diff 198.51.100.7 --since 2026-03-01
```

Move old saved queries to CenQL, then turn one into a collection:

```bash
censys_go convert-query -f legacy.txt --format csv
censys_go collections create --name team-server-fleet --query 'host.services.port=9001'
censys_go collections events COLLECTION_ID --since 2026-05-01
```

Leave a trail on the asset:

```bash
censys_go tags create --name ir-42
censys_go tags assign TAG_ID 198.51.100.7
censys_go comments add 198.51.100.7 C2 panel, matches IR-42
```

Query syntax is CenQL, and every field carries its dataset prefix: a bare
`services.port` matches nothing, it has to be `host.services.port`. `:` is a
case-insensitive tokenized match and `=` is exact, so use `=` for fingerprints and
ports. Queries copied from the legacy syntax will not run as-is; use
`convert-query`.

## Output and pipelines

`ndjson` (the default) writes one JSON document per line: it streams, it survives
truncation, and `jq` and DuckDB read it directly. `json` writes one array.
`table` and `csv` project each result onto columns chosen for its kind; the JSON
formats always carry the full record. Long lists are truncated in the tabular
formats only.

Results go to stdout and diagnostics to stderr, so redirecting stdout gives a file
containing only data. `cert --pem` is the one exception to `--format`: PEM is not
a record, so it is written as is.

Censys answers for almost any address, so a record coming back does not mean the
host is live. Commands that fetch hosts report how many had no scanned services,
which usually means the target list was wrong rather than that the hosts are
quiet.

## Security

- **Tokens stay out of command lines.** `config set` reads the token from stdin
  and refuses `--token`, which would land in your shell history and process list.
  Tokens from the environment are never written to disk.
- **The stored file is `0600`** in a `0700` directory, and `config show` prints
  the token redacted.
- **Nothing is sent that you did not ask for.** There is no telemetry and no
  update check. Credentials go only to the API host.
- **Writes need confirmation.** Every `delete` requires `--yes`, and bulk work
  such as `tags bulk-assign` runs as a background operation you can inspect.
- **Inputs are bounded.** Input lines and PEM responses have size caps, batch
  sizes are checked before a request is made, and CIDR prefixes wider than 4096
  addresses are refused rather than expanded.
- **A corrupt config is never overwritten**, so a bad file cannot silently cost
  you a working setup.

## Limits and credits

From the Censys docs: concurrency is limited per organization (1 on Free and
Starter, 25 on Search and Core, `429` when exceeded) and requests per second per
client IP (25, `503` when exceeded). The client retries both with backoff, so
run one command at a time on a small plan.

| Action | Cost |
|---|---|
| `search` | 1 credit, plus 1 per extra page of 100 |
| `host` | 1 credit per asset |
| `cert-hosts` | **5 credits per page** of 100 |
| `rescan` | **10 credits** per scan, Enterprise |
| `enrich` | no standard credits; Core is capped at 20,000 calls a day |
| `scan-status`, `collections events` | no credits |

The rest are not stated in the SDK documentation; see the
[Censys credit page](https://docs.censys.com/docs/censys-credits) before a large
sweep. Commands that cost more than a lookup say so before they start, and
`credits` shows the balance first.

## Coming from the Python `censys` package?

The legacy `censys` package wraps the older Search v2 and ASM APIs, which Censys is
replacing with the Platform API this tool uses. The equivalent Python client for
the new API is [`censys-platform`](https://github.com/censys/censys-sdk-python).

| In the Python CLI | Here |
|---|---|
| `censys search` | `search` |
| `censys view` | `host`, `cert`, `webprop` |
| `censys account` | `account`, `credits` |
| `censys config` | `config` |
| hosts / certs bulk view | `host` and `cert` take a list, a file or stdin |
| comments, tags | `comments`, `tags` |
| (not there) | `enrich`, `dns`, `host-diff`, `censeye`, `value-counts`, `collections`, `rescan`, `convert-query`, shell completion |

ASM (Attack Surface Management) and the legacy v1 endpoints are out of scope.

## Development

```bash
make check      # gofmt, go vet, golangci-lint, go test -race
make test
```

Package documentation is generated from the doc comments:

```bash
python3 scripts/generate_docs.py    # writes docs/DOCUMENTATION.md
```

**Tests run against stubbed HTTP servers**, so they need no token. They prove the
request and response handling, not that the live API still answers the way the
stubs assume. For that, run the smoke test with a token:

```bash
export CENSYS_TOKEN=...             # and CENSYS_ORG=... if you have one
scripts/smoke.sh
```

It runs every read-only command against public hosts and reports each as `ok`,
`empty`, `plan` (the account cannot use that endpoint) or `FAIL`. It spends a few
credits; `rescan` is skipped unless `SMOKE_RESCAN=1`, and commands that write are
never run.

### Layout

| Path | Contents |
|---|---|
| `main.go` | Entry point, signal handling, exit codes |
| `internal/cli` | Flags, dispatch, one `cmd_*.go` per command group |
| `internal/censysx` | SDK facade: client, typed calls, pagination, error hints |
| `internal/render` | Streaming ndjson/json/table/csv writers and per-kind records |
| `internal/config` | Credential resolution and storage |
| `internal/hunt` | Target parsing: addresses, CIDR expansion, dedup |
| `internal/ui` | The interactive menu |
| `scripts/demo` | Mock API and VHS tapes that produce the GIFs |
| `scripts/smoke.sh` | Read-only check of every command against the live API |

Adding a command: write the call in `censysx`, a `Record` builder in `render`, a
`command` in the matching `cmd_*.go`, and tests for each. `censys_go completion`
and `--help` pick it up from the command table.

To re-record the GIFs: `brew install vhs`, then `scripts/demo/record.sh [tape]`.
It builds the binary, starts the mock on `127.0.0.1:8099` and runs each tape;
nothing is sent to Censys.

Cross-compile with `make linux linux-arm64 macos macos-arm64 windows` or
`make all-platforms`; `scripts/build.sh` and `scripts/build.ps1` do the same
without `make`.

## Contributing

Issues and pull requests welcome. Please include tests and run `make check`
before opening one.

## License

MIT
