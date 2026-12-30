# Censys-Go CLI

[![CI](https://github.com/mar0ls/censys_go/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/mar0ls/censys_go/actions/workflows/ci.yml)
[![Release](https://github.com/mar0ls/censys_go/actions/workflows/release.yml/badge.svg)](https://github.com/mar0ls/censys_go/actions/workflows/release.yml)
[![Latest release](https://img.shields.io/github/v/release/mar0ls/censys_go?style=flat&logo=github&sort=semver)](https://github.com/mar0ls/censys_go/releases/latest)
[![Go version](https://img.shields.io/badge/go-1.26%2B-00ADD8?style=flat&logo=go)](https://golang.org/doc/install)
[![Docs](https://img.shields.io/badge/docs-generated-blueviolet?style=flat&logo=markdown)](docs/DOCUMENTATION.md)

<div id="header" align="center">
    <img src="https://media3.giphy.com/media/v1.Y2lkPTc5MGI3NjExcnlxcXUxaHhsa2J0N3ZranM2a3RxaXUyaWRpZW96bHoxY2poaXJ3bCZlcD12MV9pbnRlcm5hbF9naWZfYnlfaWQmY3Q9Zw/q15lIdQWBYs7K/giphy.gif" width="200"/>
</div>

A command-line client for the Censys Platform API, built on the official
[censys-sdk-go](https://github.com/censys/censys-sdk-go) (MIT). It runs either as
subcommands you can put in a pipeline or as an interactive menu.

**Explore internet-wide scan data without leaving the terminal**: `censys_go tui`
opens a full-screen explorer for looking around, and the commands stream results
for everything you want to script.

<p align="center">
  <img src="docs/img/explorer.gif" alt="The explorer: running a query, adding a column, reading a complete record and exporting to CSV" width="860"/>
</p>

- **See the whole record, for every match.** Complete records of 100 hosts cost
  one credit, whether they come from a query or from your own list of addresses.
- **Pick exactly the fields you want** from about 4,500, on screen or with
  `--fields`, and export them as CSV, JSON, NDJSON or a table.
- **Feed anything back in.** Plain lists, CIDR ranges, CSV files and earlier
  exports all work as input.
- **Pivot in one key** from any value in a record to everything that shares it,
  and step back when it leads nowhere.
- **Find what is related**: subdomains, shared certificates, DNS history, and what
  changed on a host between two dates.
- **Built for pipes.** Results stream to stdout as they arrive, messages go to
  stderr, and Ctrl+C keeps what was already written.
- **Know the price first.** The explorer shows the credits you have left, and
  states the cost and asks before fetching a list or the rest of a query.

## Contents

[Quick start](#quick-start) · [The explorer](#the-explorer) · [Examples](#examples) ·
[Compared with the `censys` package](#compared-with-the-censys-package) ·
[Commands](#commands) · [Plans](#what-your-plan-can-use) ·
[Output](#output-and-pipelines) · [Limits and credits](#limits-and-credits) ·
[Security](#security) · [Development](#development)

## Quick start

**1. Install.** Download a binary for Linux, macOS or Windows from the
[releases page](https://github.com/mar0ls/censys_go/releases), or build it with
Go 1.26 or newer:

```bash
git clone https://github.com/mar0ls/censys_go.git && cd censys_go
make build                                    # produces ./censys_go
```

**2. Add your token.** Create a Personal Access Token under *Settings > Personal
Access Tokens* in your Censys account. Any one of these works:

```bash
export CENSYS_TOKEN=censys_... CENSYS_ORG=...          # for this shell
echo "censys_..." | censys_go config set --token-stdin # stored, file mode 0600
censys_go config import config.json                    # {"token": "...", "org_id": "..."}
```

The organization ID belongs to paid plans. A Free account has none and can still
look up hosts, web properties and certificates; [searching needs a paid
plan](#what-your-plan-can-use).

**3. Look around.**

```bash
censys_go view 1.1.1.1                                 # one complete record
censys_go tui 'host.services.port=22'                  # the explorer
```

> The recordings on this page run against a local mock of the API with made-up
> data: documentation addresses (RFC 5737) and names ending in `.test`.

## The explorer

Start it with `censys_go tui`, optionally followed by a query. Running `censys_go`
alone opens a menu that leads to it as well.

| | |
|---|---|
| <img src="docs/img/explorer-results.png" alt="A table of hosts matching a query"/> | <img src="docs/img/explorer-fields.png" alt="The field picker filtered to software version"/> |
| **Search or import.** Run a query, load a file, or type addresses. `n` loads the next page. | **Choose fields** with `f`. Type words to filter; each field shows its value in the current record. Changing fields costs nothing. |
| <img src="docs/img/explorer-record.png" alt="A complete host record as an indented tree"/> | <img src="docs/img/explorer-export.png" alt="The export form with the equivalent shell command"/> |
| **Read everything** with `enter`. `/` filters, `←` `→` move between records, `space` turns a field into a column. | **Export** with `e`: the loaded records or everything matching. It shows the command that repeats the export from a script. |

**Hunting works the way it does in the web interface**: follow a value, count, narrow
down, step back.

<p align="center">
  <img src="docs/img/explorer-report.png" alt="A report counting matching hosts by country" width="820"/>
</p>

- `p` on any line of a record **pivots**: it searches for everything sharing that
  value, be it a certificate, a JARM fingerprint, a banner or an SSH key.
- `r` **reports** how a field is distributed over everything the query matches.
  `enter` on a value narrows the query to it.
- `b` goes **back** to the previous results, and `/` opens the current query for
  editing.

By default an export holds the columns on screen, in that order, and the form
lists them. Switch *Content* to complete records for everything; use ndjson or json
for that, since csv and table are flat and get summary columns only. Country name,
country code and city are in every host export except one where you pick other fields.

An export replaces an existing file only after you confirm, and only once it is
complete. If it stops halfway, the records fetched so far are kept in a `.part`
file beside it.

## Examples

**Complete records for every host matching a query**

```bash
censys_go search 'host.services.software.product="openssh" and host.location.country="Poland"' \
  --pages 5 --full > hosts.ndjson
```

**A spreadsheet with only the columns you need**

```bash
censys_go fields software version              # find the field names, offline
censys_go search 'host.services.port=9001' --pages 0 --format csv --output hits.csv \
  --fields host.ip,host.location.country,host.services.port,host.services.software.version
```

**Use that file as the next input**

```bash
censys_go enrich -f hits.csv --format table    # no standard credits
```

**Map a domain, and check your own exposure**

<p align="center">
  <img src="docs/img/discover.gif" alt="subdomains, hnri, fields and search with chosen fields" width="820"/>
</p>

```bash
censys_go subdomains example.com --format csv  # DNS, web properties and certificates
censys_go hnri                                 # what your own address exposes
```

**Hunt a C2 population, then widen it from one certificate**

<p align="center">
  <img src="docs/img/hunt.gif" alt="Searching for a population, aggregating it by country, then pivoting from its certificate" width="820"/>
</p>

```bash
censys_go search 'host.services.port=9001 and host.services.software.product:"Team Server"' --pages 0 > c2.ndjson
censys_go cert-hosts 3fa1b2c4... --since 2026-01-01 --pages 3 --format csv > observed.csv
censys_go host -f observed.csv > fleet.ndjson
```

**Reconstruct what happened on a host**

```bash
censys_go service-history 198.51.100.7 --port 9001 --since 2026-03-01 --until 2026-04-01
censys_go host-diff 198.51.100.7 --since 2026-03-01
censys_go view 198.51.100.7 --at 2026-03-15 | jq '.services[].port'
```

**Ask what an address shares with the rest of the internet**

```bash
censys_go censeye run 198.51.100.7
censys_go value-counts --where 'host.services.jarm.fingerprint=07d14d...' -q 'host.location.country="NL"'
```

**Bring old queries along, and keep one current as a collection**

```bash
censys_go convert-query -f legacy.txt --format csv
censys_go collections create --name team-server-fleet --query 'host.services.port=9001'
censys_go collections events COLLECTION_ID --since 2026-05-01
```

**Leave a trail for the team**

```bash
censys_go tags create --name ir-42
censys_go tags assign TAG_ID 198.51.100.7
censys_go comments add 198.51.100.7 C2 panel, matches IR-42
```

### Writing queries

Queries are CenQL, and every field starts with its dataset: `host.`, `cert.` or
`web.`. A bare `services.port` is not a field; `host.services.port` is. `:` is a
case-insensitive match on words and `=` is exact, so use `=` for ports and
fingerprints. When a field name is wrong, the error suggests the right one.

## Compared with the `censys` package

The Python package [`censys`](https://pypi.org/project/censys/) and its command
line use the older Search v2 API, which Censys is replacing with the Platform API
used here. This compares the search commands of version 2.3.0:

| `censys` | `censys_go` | What is different |
|---|---|---|
| `search QUERY` | `search QUERY` | One query covers hosts, certificates and web properties; results stream instead of being collected first |
| `--index-type certificates` | a `cert.` query | No switch needed |
| `--fields`, `--pages`, `--open` | the same | `--fields` also sets table and CSV columns; every page is `--pages 0`, not `-1` |
| JSON output | `ndjson`, `json`, `table`, `csv` | |
| `view ID` | `view ID` | Also takes web properties, and tells the kinds apart by itself |
| `view --at-time` | `view --at` | |
| `subdomains` | `subdomains` | Adds DNS and web properties to certificates, and does not mistake `notexample.com` for a subdomain of `example.com` |
| `hnri` | `hnri` | Recognizes more risky services, accepts any address |
| `account`, `config` | `account`, `credits`, `config` | |
| field completion | field completion | In bash, zsh and fish |
| | `tui`, `enrich`, `dns`, `host-diff`, `service-history`, `censeye`, `collections`, `tags`, `comments`, `rescan`, ... | Not in the package's command line |

Where the package does more: it is also a Python library, and it covers Attack
Surface Management (ASM), which is out of scope here. For the Platform API in
Python, Censys publishes
[`censys-platform`](https://github.com/censys/censys-sdk-python).

## Commands

```
censys_go [flags] <command> [flags] [arguments]
```

### Look up

| Command | Purpose |
|---|---|
| `view IP\|SHA256\|HOST:PORT [--fields F] [--open]` | The complete record of one asset, whichever kind it is |
| `host [IP\|CIDR ...] [-f FILE] [--at T] [--full] [--fields F]` | Hosts by address; reads stdin with no arguments. A list leaves out addresses without scanned services unless you add `--unscanned` |
| `webprop HOST:PORT ... [-f FILE] [--at T]` | Web properties, in batches |
| `cert SHA256 ... [-f FILE] [--pem]` | Certificates; `--pem` prints the certificate itself |
| `enrich [IP ...] [--fields F] [--exclude F]` | Location, ASN, labels, reputation, with no standard credits |

### Search and pivot

| Command | Purpose |
|---|---|
| `search QUERY [--pages N] [--full] [--fields F] [--collection ID] [--open]` | Run a CenQL query and stream hosts, certificates and web properties |
| `subdomains DOMAIN [--pages N]` | Names under a domain, from DNS, web properties and certificates |
| `fields [WORD ...]` | Field names for queries and `--fields`; works offline |
| `aggregate QUERY [--field F] [--collection ID]` | Bucket a query to see a distribution |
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
| `hnri [IP]` | Services your own address exposes, riskiest first |
| `config show\|path\|set\|import\|clear` | See where credentials come from, store or remove them |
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

## What your plan can use

The Censys docs tie endpoints to plans, and most of the newer ones need an
organization. This table combines the plan rules from the
[get started page](https://docs.censys.com/reference/get-started) with what was
**checked live** using a Free token (no organization).

| Command | Needs an org | Plan, per the docs | Checked live (Free) |
|---|---|---|---|
| `host`, `webprop`, `cert`, `cert --pem` (and `view`, `hnri`, which use the same endpoints) | no | Free and up | works |
| `timeline`, `webprop-timeline` | no | Free and up | works |
| `credits`, `account` | no | any (user wallet without an org) | works |
| `host-diff` | no | history depth follows the plan | `403`: no access to historical data |
| `enrich`, `dns`, `service-history` | yes | Global Data: Starter and up | `422 Missing organization ID` |
| `search`, `aggregate`, `convert-query`, `subdomains`, `tui` | yes | Global Data: Starter and up | `search`: `403` (UI only for Free) |
| `collections`, `tags`, `comments` | yes | Collections: Starter and up | `422 Missing organization ID` |
| `members` | yes | org admins | needs `--org` |
| `rescan` | yes | Search and Core, not Starter | not checked |
| `cert-hosts`, `threats`, `censeye`, `value-counts`, `discover` | yes | Core with the Adversary Investigation module | `422` / not checked |

With an organization on a paid plan, everything in the table was checked live
except `discover`, and except what needs the Adversary Investigation module, where
only the refusal was seen (`cert-hosts`, `threats`, `censeye`, `value-counts`).
Collections accept only queries with a limited number of matches: one with 633 was
accepted and one with 22,517 refused.

When the API refuses a call, the error is followed by a `[Hint]` line that says
which of these is probably the reason.

## Output and pipelines

`ndjson` (the default) writes one JSON document per line: it streams, it survives
truncation, and `jq` and DuckDB read it directly. `json` writes one array.
`table` and `csv` project each result onto columns chosen for its kind; the JSON
formats carry more: a compact summary for hosts by default, and the complete
record with `--full` or `view`. Long lists are truncated in the default tabular
columns only. `--fields` picks exactly what is written, in every format; an object
such as `host.location` stands for everything in it.

Results go to stdout and diagnostics to stderr, so redirecting stdout gives a file
containing only data. With `--output`, a run that fails before producing anything
leaves the previous file alone. `cert --pem` is the one exception to `--format`:
PEM is not a record, so it is written as is.

Censys answers for almost any address, so a record coming back does not mean the
host is live. Commands that fetch hosts report how many had no scanned services;
a high number usually means the target list was wrong rather than that the hosts are
quiet.

CSV cells hold what the remote host sent, unchanged. Import a file with banners or
page titles into a spreadsheet as text, so that a cell starting with `=` is not run
as a formula. The `table` format and the explorer drop control characters.

## Limits and credits

From the Censys docs: concurrency is limited per organization (1 on Free and
Starter, 25 on Search and Core, `429` when exceeded) and requests per second per
client IP (25, `503` when exceeded). The client retries both with backoff, so
run one command at a time on a small plan.

| Action | Cost |
|---|---|
| `search`, `tui` queries and pivots | 1 credit per page of 100, with or without `--full` |
| `subdomains` | 2 credits, plus 1 per page of 100 certificates |
| `host` with a list, explorer imports | 1 credit per 100 addresses, scanned or not |
| `host` with one address, `--at` or `--no-batch`, or without an organization; `view` | 1 credit per address |
| `host --unscanned` with a list | as for a list, plus 1 credit per address without scanned services |
| `cert-hosts` | **5 credits per page** of 100 |
| `rescan` | **10 credits** per scan, Enterprise |
| `enrich` | no standard credits; Core is capped at 20,000 calls a day |
| `scan-status`, `collections events` | no credits |

The rest are not stated in the SDK documentation; see the
[Censys credit page](https://docs.censys.com/docs/censys-credits) before a large
sweep. Commands that cost more than a lookup say so before they start.

**How a list gets cheap.** Looking up 100 addresses costs 100 credits, including
those Censys knows nothing about. Searching for the same addresses costs 1 and
returns the same complete records, so that is what `host` and the explorer do. A
search does not return addresses without scanned services: they are counted and
left out, `enrich` shows their location and network for no standard credits, and
`--unscanned` looks them up anyway.

**What is left.** `credits` reports the balance. The explorer keeps it in the top
right corner, and at a terminal the commands that spend credits end with it.
Reading it is free, a charge takes a few seconds to show, and an organization's
balance is shared by all its members. Choosing other fields, reading records, going
back and exporting what is loaded cost nothing.

## Security

- **Tokens stay out of command lines.** `config set` reads the token from stdin
  and refuses `--token`, which would land in your shell history and process list.
  Tokens from the environment are never written to disk.
- **The stored file is `0600`** in a `0700` directory, and `config show` prints
  the token redacted.
- **Nothing is sent that you did not ask for.** There is no telemetry and no
  update check. Credentials go only to the API host. The one call elsewhere is
  `hnri` without an address, which asks `api.ipify.org` for your public address
  and carries no credentials.
- **Writes need confirmation.** Every `delete` requires `--yes`, and bulk work
  such as `tags bulk-assign` runs as a background operation you can inspect.
- **Inputs are bounded.** Input lines and PEM responses have size caps, batch
  sizes are checked before a request is made, and CIDR prefixes wider than 4096
  addresses are refused rather than expanded.
- **A corrupt config is never overwritten**, so a bad file cannot silently cost
  you a working setup. Only an explicit `config import` replaces it.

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
| `internal/hunt` | Target parsing: lists, CSV, JSON, CIDR expansion, dedup |
| `internal/ui` | The interactive menu |
| `internal/tui` | The full-screen explorer |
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

[MIT](LICENSE)
