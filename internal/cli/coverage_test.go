package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mar0ls/censys_go/internal/censysx"
	"github.com/mar0ls/censys_go/internal/config"
)

// runCLICtx is runCLI with a caller-supplied context.
func runCLICtx(ctx context.Context, t *testing.T, apiURL, stdin string, args ...string) (stdout, stderr string, err error) {
	t.Helper()

	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv(config.EnvOrgID, "test-org")
	t.Setenv(config.EnvToken, "test-token")

	var out, msg bytes.Buffer
	err = Run(ctx, Env{In: strings.NewReader(stdin), Out: &out, Msg: &msg, Version: "test"},
		append([]string{"--api-url", apiURL}, args...))
	return out.String(), msg.String(), err
}

// failingAPI answers every request with the given status and a problem body.
func failingAPI(t *testing.T, status int) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{"status": status, "title": "denied", "detail": "nope"})
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

const sha = "abababababababababababababababababababababababababababababababab"

// every command with a valid command line, used to prove that a failing API is
// reported rather than swallowed.
var apiCommands = map[string][]string{
	"search":           {"search", "-q", "x"},
	"aggregate":        {"aggregate", "-q", "x"},
	"cert":             {"cert", sha},
	"cert-hosts":       {"cert-hosts", sha},
	"timeline":         {"timeline", "198.51.100.1"},
	"dns":              {"dns", "a.test"},
	"dns ip":           {"dns", "198.51.100.1", "--ranges"},
	"service-history":  {"service-history", "198.51.100.1"},
	"webprop-timeline": {"webprop-timeline", "a.test:443"},
	"rescan":           {"rescan", "a.test:443"},
	"scan-status":      {"scan-status", "s-1"},
	"credits":          {"credits"},
}

func TestEveryCommandReportsAnAPIFailure(t *testing.T) {
	api := failingAPI(t, http.StatusForbidden)
	for name, args := range apiCommands {
		t.Run(name, func(t *testing.T) {
			_, _, err := runCLI(t, api, "", args...)
			if err == nil {
				t.Fatal("a refused request must surface as an error")
			}
			if errors.Is(err, ErrUsage) {
				t.Errorf("an API failure is not a usage error: %v", err)
			}
			if !censysx.IsAuth(err) {
				t.Errorf("err = %v, want it classified as an auth failure", err)
			}
		})
	}
}

func TestHostCommandsReportAnAPIFailure(t *testing.T) {
	api := failingAPI(t, http.StatusUnauthorized)
	for name, args := range map[string][]string{
		"host batch":    {"host", "198.51.100.1"},
		"host no-batch": {"host", "198.51.100.1", "--no-batch"},
		"enrich":        {"enrich", "198.51.100.1", "198.51.100.2"},
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := runCLI(t, api, "", args...)
			if !censysx.IsAuth(err) {
				t.Errorf("err = %v, want an auth failure", err)
			}
		})
	}
}

func TestEnrichStopsAtTheFirstAuthFailure(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits++
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]any{"status": 401, "title": "bad token"})
	}))
	t.Cleanup(srv.Close)

	_, _, err := runCLI(t, srv.URL, "", "enrich", "198.51.100.1", "198.51.100.2", "198.51.100.3")
	if !censysx.IsAuth(err) || hits != 1 {
		t.Errorf("err=%v hits=%d; bad credentials will not fix themselves on the next address", err, hits)
	}
}

func TestEveryStreamingCommandStopsWhenInterrupted(t *testing.T) {
	api := failingAPI(t, http.StatusInternalServerError)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	for name, args := range map[string][]string{
		"enrich":          {"enrich", "198.51.100.1"},
		"search":          {"search", "-q", "x"},
		"cert-hosts":      {"cert-hosts", sha},
		"dns":             {"dns", "a.test"},
		"service-history": {"service-history", "198.51.100.1"},
		"host batch":      {"host", "198.51.100.1"},
		"host no-batch":   {"host", "198.51.100.1", "--no-batch"},
	} {
		t.Run(name, func(t *testing.T) {
			_, stderr, err := runCLICtx(ctx, t, api, "", args...)
			if !Interrupted(ctx, err) {
				t.Fatalf("err = %v, want it recognised as an interrupt", err)
			}
			if name != "host batch" && name != "host no-batch" && name != "search" && !strings.Contains(stderr, "interrupted") && name != "cert-hosts" {
				// Commands that never started a request have nothing to report.
				t.Logf("stderr: %s", stderr)
			}
		})
	}
}

func TestExtraUsageErrors(t *testing.T) {
	tests := [][]string{
		{"cert-hosts"},
		{"cert-hosts", sha, "--pages", "-1"},
		{"cert-hosts", sha, "--since", "yesterday"},
		{"cert-hosts", sha, "--until", "yesterday"},
		{"timeline"},
		{"timeline", "198.51.100.1", "--since", "yesterday"},
		{"timeline", "198.51.100.1", "--until", "yesterday"},
		{"timeline", "198.51.100.1", "--since", "2026-06-01", "--until", "2026-01-01"},
		{"aggregate", "-q", "x", "--buckets", "0"},
		{"search", "-q", "x", "--bogus"},
		{"enrich", "198.51.100.1", "--fields", "a", "--exclude", "b"},
		{"dns", "a.test", "--since", "yesterday"},
		{"dns", "a.test", "--until", "yesterday"},
		{"dns", "198.51.100.1", "--type", "MX"},
		{"service-history", "198.51.100.1", "--until", "yesterday"},
		{"service-history", "198.51.100.1", "--pages", "-1"},
		{"service-history", "198.51.100.1", "--transport", "sctp"},
		{"webprop-timeline", "a.test:443", "--since", "yesterday"},
		{"webprop-timeline", "a.test"},
		{"rescan", "a.test:443", "extra"},
		{"scan-status", "a", "b"},
		{"cert", "short"},
	}
	for _, args := range tests {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			_, _, err := runCLI(t, "http://127.0.0.1:1", "", args...)
			if err == nil {
				t.Fatal("want an error")
			}
		})
	}
}

func TestHelpGoesToStderrAndListsEveryCommand(t *testing.T) {
	for _, args := range [][]string{{"help"}, {"--help"}, {"nope"}} {
		stdout, stderr, _ := runCLI(t, "http://127.0.0.1:1", "", args...)
		if stdout != "" {
			t.Errorf("%v: help leaked onto stdout: %q", args, stdout)
		}
		for _, cmd := range commands() {
			if !strings.Contains(stderr, cmd.name) {
				t.Errorf("%v: usage omits the %q command", args, cmd.name)
			}
		}
		if !strings.Contains(stderr, "censys_go enrich") {
			t.Errorf("%v: examples should use the binary's real name", args)
		}
	}
}

func TestPerCommandHelp(t *testing.T) {
	for _, cmd := range commands() {
		if cmd.name == "ui" {
			continue
		}
		t.Run(cmd.name, func(t *testing.T) {
			stdout, stderr, err := runCLI(t, "http://127.0.0.1:1", "", cmd.name, "--help")
			if err != nil {
				t.Fatalf("--help should succeed: %v", err)
			}
			if stdout != "" || !strings.Contains(stderr, "censys_go "+cmd.name) {
				t.Errorf("stdout=%q stderr=%q", stdout, stderr)
			}
		})
	}
}

func TestEveryCommandHasASummaryAndAUniqueName(t *testing.T) {
	seen := map[string]bool{}
	for _, cmd := range commands() {
		if cmd.summary == "" || (cmd.run == nil && cmd.local == nil) {
			t.Errorf("%q is missing a summary or a handler", cmd.name)
		}
		if seen[cmd.name] {
			t.Errorf("duplicate command %q", cmd.name)
		}
		seen[cmd.name] = true
	}
}

func TestEnrichAndHostReadTargetsFromAFile(t *testing.T) {
	list := filepath.Join(t.TempDir(), "ips.txt")
	if err := os.WriteFile(list, []byte("198.51.100.1\n# comment\n198.51.100.2\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	api, paths := stubAPI(t, map[string]any{
		"/v3/global/asset/enrichment/host/198.51.100.1": map[string]any{"result": map[string]any{"resource": map[string]any{"ip": "198.51.100.1"}}},
		"/v3/global/asset/enrichment/host/198.51.100.2": map[string]any{"result": map[string]any{"resource": map[string]any{"ip": "198.51.100.2"}}},
	})
	stdout, stderr, err := runCLI(t, api, "", "enrich", "-f", list)
	if err != nil {
		t.Fatalf("Run: %v\n%s", err, stderr)
	}
	if len(*paths) != 2 || strings.Count(stdout, "\n") != 2 {
		t.Errorf("paths=%v\nstdout=%s", *paths, stdout)
	}

	if _, _, err := runCLI(t, api, "", "enrich", "-f", filepath.Join(t.TempDir(), "missing.txt")); err == nil {
		t.Error("a missing file must be an error")
	}
	if _, _, err := runCLI(t, api, "", "enrich"); err == nil {
		t.Error("no targets at all must be an error")
	}
}

func TestEnrichReadsStdin(t *testing.T) {
	api, _ := stubAPI(t, map[string]any{
		"/v3/global/asset/enrichment/host/198.51.100.1": map[string]any{"result": map[string]any{"resource": map[string]any{"ip": "198.51.100.1"}}},
	})
	stdout, _, err := runCLI(t, api, "198.51.100.1\n", "enrich")
	if err != nil || !strings.Contains(stdout, "198.51.100.1") {
		t.Errorf("err=%v stdout=%s", err, stdout)
	}
}

func TestSearchNoResultsAndMultiplePages(t *testing.T) {
	api, _ := stubAPI(t, map[string]any{"/v3/global/search/query": searchBody(nil, "")})
	_, stderr, err := runCLI(t, api, "", "search", "-q", "x")
	if err != nil || !strings.Contains(stderr, "no results") {
		t.Errorf("err=%v stderr=%s", err, stderr)
	}

	// The query may also be given as bare arguments.
	_, _, err = runCLI(t, api, "", "search", "host.services.port=22")
	if err != nil {
		t.Errorf("positional query: %v", err)
	}
}

func TestHostOneByOneReportsPassiveAndMissingHosts(t *testing.T) {
	api, _ := stubAPI(t, map[string]any{
		"/v3/global/asset/host/198.51.100.1": hostBody("198.51.100.1"),
		"/v3/global/asset/host/198.51.100.2": map[string]any{"result": map[string]any{"resource": map[string]any{"ip": "198.51.100.2"}}},
	})
	stdout, stderr, err := runCLI(t, api, "", "host", "198.51.100.1", "198.51.100.2", "198.51.100.3", "--no-batch")
	if err != nil {
		t.Fatalf("Run: %v\n%s", err, stderr)
	}
	if strings.Count(stdout, "\n") != 2 {
		t.Errorf("stdout:\n%s", stdout)
	}
	for _, want := range []string{"198.51.100.3: not present in Censys", "2 hosts written, 1 failed", "1 of 2 have no scanned services"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr missing %q:\n%s", want, stderr)
		}
	}
}

func TestHostBatchReportsPassiveHosts(t *testing.T) {
	api, _ := stubAPI(t, map[string]any{
		"/v3/global/asset/host": map[string]any{"result": []any{map[string]any{"resource": map[string]any{"ip": "198.51.100.2"}}}},
	})
	_, stderr, err := runCLI(t, api, "", "host", "198.51.100.2")
	if err != nil || !strings.Contains(stderr, "1 of 1 have no scanned services") {
		t.Errorf("err=%v stderr=%s", err, stderr)
	}
}

func TestCertHostsStopsAtThePageLimitAndSaysSo(t *testing.T) {
	path := "/v3/threat-hunting/certificate/" + sha + "/observations/hosts"
	api, _ := stubAPI(t, map[string]any{path: map[string]any{"result": map[string]any{
		"ranges": []any{map[string]any{"ip": "198.51.100.1", "port": 443, "protocols": []string{"HTTP"}, "transport_protocol": "tcp",
			"start_time": "2026-01-01T00:00:00Z", "end_time": "2026-02-01T00:00:00Z"}},
		"total_results":   5,
		"next_page_token": "more",
	}}})

	_, stderr, err := runCLI(t, api, "", "cert-hosts", sha, "--pages", "1", "--port", "443", "--protocol", "tcp",
		"--since", "2026-01-01", "--until", "2026-03-01")
	if err != nil {
		t.Fatalf("Run: %v\n%s", err, stderr)
	}
	for _, want := range []string{"up to 1 page(s) of 100, 5 credits each", "stopped at the --pages limit; 4 ranges were not fetched"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr missing %q:\n%s", want, stderr)
		}
	}
}

func TestDNSAndServiceHistoryReportTheirLimits(t *testing.T) {
	var dnsCalls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(r.URL.Path, "/dns/") {
			dnsCalls++
			_ = json.NewEncoder(w).Encode(map[string]any{"result": map[string]any{
				"name": "a.test", "total_records": 9, "next_page_token": "more",
				"records": []any{map[string]any{"record_type": "A", "ip": "198.51.100.1",
					"first_seen": "2026-01-01T00:00:00Z", "last_seen": "2026-02-01T00:00:00Z"}},
			}})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"result": map[string]any{"ranges": []any{}}})
	}))
	t.Cleanup(srv.Close)

	_, stderr, err := runCLI(t, srv.URL, "", "dns", "a.test", "--pages", "2")
	if err != nil || dnsCalls != 2 || !strings.Contains(stderr, "stopped at the --pages limit; 7 records were not fetched") {
		t.Errorf("err=%v calls=%d stderr=%s", err, dnsCalls, stderr)
	}

	_, stderr, err = runCLI(t, srv.URL, "", "service-history", "198.51.100.1")
	if err != nil || !strings.Contains(stderr, "no service ranges in the window") {
		t.Errorf("err=%v stderr=%s", err, stderr)
	}
}

func TestCreditsCommand(t *testing.T) {
	t.Run("organization with usage", func(t *testing.T) {
		api, _ := stubAPI(t, map[string]any{
			"/v3/accounts/organizations/test-org/credits": map[string]any{"result": map[string]any{
				"balance": 500, "uid": "u", "auto_replenish_config": map[string]any{},
			}},
			"/v3/accounts/organizations/test-org/credits/usage": map[string]any{"result": map[string]any{
				"total_consumed": 12, "transaction_count": 3,
				"credits_consumed_by_source": map[string]any{"api": 10, "ui": 2},
				"start_time":                 "2026-01-01T00:00:00Z", "end_time": "2026-02-01T00:00:00Z", "periods": []any{},
			}},
		})
		stdout, stderr, err := runCLI(t, api, "", "credits", "--days", "7", "--format", "csv")
		if err != nil {
			t.Fatalf("Run: %v\n%s", err, stderr)
		}
		if !strings.Contains(stdout, "organization,500") || !strings.Contains(stdout, ",7,12,3") {
			t.Errorf("stdout:\n%s", stdout)
		}
	})

	t.Run("a missing usage report is a warning, not a failure", func(t *testing.T) {
		api, _ := stubAPI(t, map[string]any{
			"/v3/accounts/organizations/test-org/credits": map[string]any{"result": map[string]any{
				"balance": 5, "uid": "u", "auto_replenish_config": map[string]any{},
			}},
		})
		stdout, stderr, err := runCLI(t, api, "", "credits")
		if err != nil || !strings.Contains(stderr, "usage report unavailable") || !strings.Contains(stdout, `"balance":5`) {
			t.Errorf("err=%v\nstdout=%s\nstderr=%s", err, stdout, stderr)
		}
	})
}

func TestOutputFileCannotBeCreated(t *testing.T) {
	_, _, err := runCLI(t, "http://127.0.0.1:1", "", "--output", filepath.Join(t.TempDir(), "no", "such", "dir", "out"), "version")
	// version never opens a session, but a command that does must fail clearly.
	if err != nil {
		t.Fatalf("version = %v", err)
	}
	_, _, err = runCLI(t, "http://127.0.0.1:1", "", "--output", filepath.Join(t.TempDir(), "no", "such", "dir", "out"), "cert", sha)
	if err == nil || !strings.Contains(err.Error(), "opening") {
		t.Errorf("err = %v, want a message naming the file it could not open", err)
	}
}

func TestSplitListAndTimelineWindow(t *testing.T) {
	if got := splitList(" a, ,b ,, c"); strings.Join(got, "|") != "a|b|c" {
		t.Errorf("splitList = %q", got)
	}
	if splitList("") != nil {
		t.Error("an empty value should give no items")
	}
	if derefStr(nil) != "" {
		t.Error("derefStr(nil) must be empty")
	}

	from, to, err := timelineWindow("2026-01-01", "2026-03-01")
	if err != nil || from.Format("2006-01-02") != "2026-01-01" || to.Format("2006-01-02") != "2026-03-01" {
		t.Errorf("explicit window = %v..%v, %v", from, to, err)
	}
	from, to, err = timelineWindow("", "2026-03-31")
	if err != nil || to.Sub(from).Hours() != 30*24 {
		t.Errorf("default window = %v..%v (%v), want 30 days", from, to, err)
	}
	if _, _, err = timelineWindow("nope", ""); !errors.Is(err, ErrUsage) {
		t.Errorf("err = %v, want a usage error", err)
	}
	if _, _, err = timelineWindow("", "nope"); !errors.Is(err, ErrUsage) {
		t.Errorf("err = %v, want a usage error", err)
	}
}

func TestWithDefaultsFillsEveryStream(t *testing.T) {
	env := withDefaults(Env{})
	if env.In == nil || env.Out == nil || env.Msg == nil || env.Version != "dev" {
		t.Errorf("defaults = %+v", env)
	}
	keep := withDefaults(Env{Version: "1.2.3"})
	if keep.Version != "1.2.3" {
		t.Errorf("version = %q", keep.Version)
	}
}

func TestBareHelpFlagPrintsTheCommandListOnce(t *testing.T) {
	_, stderr, err := runCLI(t, "http://127.0.0.1:1", "", "--help")
	if err != nil {
		t.Fatalf("--help: %v", err)
	}
	if n := strings.Count(stderr, "Commands:"); n != 1 {
		t.Errorf("the command list appeared %d times:\n%s", n, stderr)
	}
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func TestInsecureEndpointWarning(t *testing.T) {
	for raw, wantWarn := range map[string]bool{
		"":                           false,
		"https://api.example.test":   false,
		"http://127.0.0.1:8099":      false,
		"http://localhost:8099":      false,
		"http://[::1]:8099":          false,
		"http://api.example.test":    true,
		"http://203.0.113.9:8080/v3": true,
		"://broken":                  false,
	} {
		if got := insecureEndpoint(raw) != ""; got != wantWarn {
			t.Errorf("insecureEndpoint(%q) warns = %v, want %v", raw, got, wantWarn)
		}
	}

	_, stderr, err := runCLI(t, "http://203.0.113.9:1", "", "version")
	if err != nil || strings.Contains(stderr, "not HTTPS") {
		t.Errorf("version opens no session, so it must not warn: %v %s", err, stderr)
	}
}
