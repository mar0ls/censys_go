package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func mixedSearch() map[string]any {
	return map[string]any{"/v3/global/search/query": map[string]any{"result": map[string]any{
		"total_hits": 3,
		"hits": []any{
			map[string]any{"host_v1": map[string]any{"resource": map[string]any{
				"ip": "198.51.100.1", "whois": map[string]any{"network": map[string]any{"name": "NET-RAW"}},
				"services": []any{map[string]any{"port": 443}, map[string]any{"port": 80}, map[string]any{"port": 443}},
			}}},
			map[string]any{"certificate_v1": map[string]any{"resource": map[string]any{"fingerprint_sha256": sha, "names": []any{"c.test"}}}},
			map[string]any{"webproperty_v1": map[string]any{"resource": map[string]any{"hostname": "w.test", "port": 443}}},
		},
	}}}
}

func TestSearchWritesEveryKindOfHit(t *testing.T) {
	api, _ := stubAPI(t, mixedSearch())
	out, msg, err := runCLI(t, api, "", "search", "anything")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(out, "\n") != 3 || !strings.Contains(out, sha) || !strings.Contains(out, "w.test") {
		t.Errorf("stdout = %s", out)
	}
	if !strings.Contains(msg, "3 results written") {
		t.Errorf("stderr = %s", msg)
	}
	if strings.Contains(out, "NET-RAW") {
		t.Error("the default output should be the summary")
	}
}

func TestSearchAllFieldsWritesTheCompleteRecord(t *testing.T) {
	api, _ := stubAPI(t, mixedSearch())
	out, _, err := runCLI(t, api, "", "search", "anything", "--all-fields")
	if err != nil || !strings.Contains(out, "NET-RAW") {
		t.Errorf("err = %v, stdout = %s", err, out)
	}
}

func TestSearchFieldsBecomeColumns(t *testing.T) {
	api, _ := stubAPI(t, mixedSearch())
	out, _, err := runCLI(t, api, "", "search", "x", "--fields", "host.ip,host.services.port,cert.names,web.port", "--format", "csv")
	want := "host.ip,host.services.port,cert.names,web.port\n198.51.100.1,\"443,80\",,\n,,c.test,\n,,,443\n"
	if err != nil || out != want {
		t.Errorf("err = %v, stdout = %q, want %q", err, out, want)
	}
}

func TestSearchRejectsBadFlagCombinations(t *testing.T) {
	for _, args := range [][]string{
		{"search", "x", "--fields", "host.ip", "--all-fields"},
		{"search", "x", "--page-size", "101"},
		{"view"}, {"view", "nonsense"}, {"view", sha, "--at", "2026-01-01"},
		{"subdomains"}, {"subdomains", "nodots"}, {"subdomains", "a.test", "--pages", "-1"},
		{"hnri", "nope"}, {"hnri", "192.0.2.1", "192.0.2.2"},
	} {
		if _, _, err := runCLI(t, "http://127.0.0.1:0", "", args...); !errors.Is(err, ErrUsage) {
			t.Errorf("%v: err = %v, want ErrUsage", args, err)
		}
	}
}

func TestAggregateTakesAPositionalQuery(t *testing.T) {
	api, paths := stubAPI(t, map[string]any{"/v3/global/search/aggregate": map[string]any{"result": map[string]any{"buckets": []any{}}}})
	if _, _, err := runCLI(t, api, "", "aggregate", "x"); err != nil || len(*paths) != 1 {
		t.Errorf("err = %v, paths = %v", err, *paths)
	}
}

func TestHostFullWritesTheCompleteRecord(t *testing.T) {
	api, _ := stubAPI(t, map[string]any{"/v3/global/asset/host": hostsBody("198.51.100.1")})
	out, _, err := runCLI(t, api, "", "host", "198.51.100.1", "--full")
	if err != nil || !strings.Contains(out, `"autonomous_system"`) {
		t.Errorf("err = %v, stdout = %s", err, out)
	}
}

func TestViewWorksOutTheKind(t *testing.T) {
	api, paths := stubAPI(t, map[string]any{
		"/v3/global/asset/host/198.51.100.1":      hostBody("198.51.100.1"),
		"/v3/global/asset/certificate/" + sha:     map[string]any{"result": map[string]any{"resource": map[string]any{"fingerprint_sha256": sha}}},
		"/v3/global/asset/webproperty/a.test:443": map[string]any{"result": map[string]any{"resource": map[string]any{"hostname": "a.test"}}},
	})
	for id, want := range map[string]string{
		"198.51.100.1": `"autonomous_system"`, strings.ToUpper(sha): sha, "a.test:443": `"hostname"`,
	} {
		if out, _, err := runCLI(t, api, "", "view", id); err != nil || !strings.Contains(out, want) {
			t.Errorf("view %s: err = %v, stdout = %s", id, err, out)
		}
	}
	if len(*paths) != 3 {
		t.Errorf("paths = %v", *paths)
	}
	if _, _, err := runCLI(t, api, "", "view", "198.51.100.9"); err == nil {
		t.Error("an unknown asset must fail")
	}
}

func TestOpenUsesTheBrowserInsteadOfTheAPI(t *testing.T) {
	var opened []string
	old := startBrowser
	startBrowser = func(u string) error { opened = append(opened, u); return nil }
	t.Cleanup(func() { startBrowser = old })

	api, paths := stubAPI(t, nil)
	for _, args := range [][]string{
		{"search", "host.ip=1", "--open"}, {"view", "198.51.100.1", "--open"}, {"hnri", "198.51.100.1", "--open"},
	} {
		if _, _, err := runCLI(t, api, "", args...); err != nil {
			t.Errorf("%v: %v", args, err)
		}
	}
	if len(opened) != 3 || len(*paths) != 0 {
		t.Errorf("opened = %v, API calls = %v", opened, *paths)
	}

	startBrowser = func(string) error { return errors.New("no display") }
	if _, _, err := runCLI(t, api, "", "search", "x", "--open"); err == nil || !strings.Contains(err.Error(), "https://platform.censys.io/search?q=x") {
		t.Errorf("err = %v, want one that carries the link", err)
	}
}

func TestSubdomainsCommand(t *testing.T) {
	api, _ := stubAPI(t, map[string]any{
		"/v3/global/search/aggregate": map[string]any{"result": map[string]any{"buckets": []any{map[string]any{"key": "www.a.test", "count": 1}}}},
		"/v3/global/search/query":     map[string]any{"result": map[string]any{"hits": []any{}, "total_hits": 0}},
	})
	out, msg, err := runCLI(t, api, "", "subdomains", "a.test", "--format", "csv")
	if err != nil || out != "name,sources\nwww.a.test,\"dns,web\"\n" || !strings.Contains(msg, "1 names under a.test") {
		t.Errorf("err = %v, stdout = %q, stderr = %s", err, out, msg)
	}
	if _, _, err := runCLI(t, failingAPI(t, 403), "", "subdomains", "a.test"); err == nil {
		t.Error("a refused lookup must fail")
	}
}

func TestHNRIFindsItsOwnAddress(t *testing.T) {
	lookup := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Error("the token was sent to the address lookup service")
		}
		_, _ = w.Write([]byte(`{"ip":"198.51.100.1"}`))
	}))
	t.Cleanup(lookup.Close)
	old := publicIPURL
	publicIPURL = lookup.URL
	t.Cleanup(func() { publicIPURL = old })

	api, _ := stubAPI(t, map[string]any{"/v3/global/asset/host/198.51.100.1": hostBody("198.51.100.1")})
	out, _, err := runCLI(t, api, "", "hnri", "--format", "csv")
	if err != nil || !strings.Contains(out, "medium,443") {
		t.Errorf("err = %v, stdout = %s", err, out)
	}
	if _, msg, err := runCLI(t, api, "", "hnri", "198.51.100.9"); err != nil || !strings.Contains(msg, "sees no services") {
		t.Errorf("unknown host: err = %v, stderr = %s", err, msg)
	}
}

func TestOutputFileSurvivesAFailedRun(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hits")
	for _, format := range []string{"ndjson", "json", "csv", "table"} {
		if err := os.WriteFile(path, []byte("previous results, longer than the new ones by a good margin"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, _, err := runCLI(t, failingAPI(t, 422), "", "search", "x", "--format", format, "--output", path)
		if got, _ := os.ReadFile(path); err == nil || !strings.HasPrefix(string(got), "previous") {
			t.Errorf("%s: err = %v, file = %q", format, err, got)
		}
	}

	fresh := filepath.Join(dir, "fresh")
	_, _, _ = runCLI(t, failingAPI(t, 422), "", "search", "x", "--output", fresh)
	if _, err := os.Stat(fresh); !os.IsNotExist(err) {
		t.Errorf("a failed run left a new empty file behind: %v", err)
	}

	api, _ := stubAPI(t, map[string]any{"/v3/global/search/query": searchBody([]string{"198.51.100.1"}, "")})
	if _, _, err := runCLI(t, api, "", "search", "x", "--output", path); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); !strings.HasPrefix(string(got), `{"ip"`) || strings.Contains(string(got), "margin") {
		t.Errorf("file = %q", got)
	}

	none, _ := stubAPI(t, map[string]any{"/v3/global/search/query": searchBody(nil, "")})
	if _, _, err := runCLI(t, none, "", "search", "x", "--format", "json", "--output", path); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); string(got) != "[\n]\n" {
		t.Errorf("an empty result must replace the file, got %q", got)
	}
}

func TestFieldsAreCheckedBeforeAnyRequest(t *testing.T) {
	api, paths := stubAPI(t, nil)
	for _, args := range [][]string{{"search", "x"}, {"host", "198.51.100.1"}, {"view", "198.51.100.1"}} {
		_, _, err := runCLI(t, api, "", append(args, "--fields", "services.port")...)
		if !errors.Is(err, ErrUsage) || !strings.Contains(err.Error(), "host.services.port") {
			t.Errorf("%v: err = %v, want a suggestion", args, err)
		}
	}
	if len(*paths) != 0 {
		t.Errorf("API calls = %v", *paths)
	}
}

func TestHostFieldsCutTheRecordDown(t *testing.T) {
	api, _ := stubAPI(t, map[string]any{"/v3/global/asset/host": hostsBody("198.51.100.1")})
	out, _, err := runCLI(t, api, "", "host", "198.51.100.1", "--fields", "host.ip,host.services.port")
	if want := `{"ip":"198.51.100.1","services":[{"port":443}]}` + "\n"; err != nil || out != want {
		t.Errorf("err = %v, stdout = %s", err, out)
	}
	// An object stands for everything below it.
	out, _, err = runCLI(t, api, "", "host", "198.51.100.1", "--fields", "host.location")
	if err != nil || !strings.Contains(out, "Poland") {
		t.Errorf("err = %v, stdout = %s", err, out)
	}
}

func TestFieldsCommandWorksWithoutCredentials(t *testing.T) {
	out, _, err := runCLI(t, "http://127.0.0.1:0", "", "fields", "jarm", "fingerprint")
	if err != nil || !strings.Contains(out, "host.services.jarm.fingerprint\n") || strings.Contains(out, "host.ip\n") {
		t.Errorf("err = %v, stdout = %s", err, out)
	}
	if _, _, err := runCLI(t, "http://127.0.0.1:0", "", "fields", "zzz"); err == nil {
		t.Error("no match must fail")
	}
}

func TestTableDropsTerminalEscapes(t *testing.T) {
	api, _ := stubAPI(t, map[string]any{"/v3/global/search/query": map[string]any{"result": map[string]any{"total_hits": 1, "hits": []any{
		map[string]any{"host_v1": map[string]any{"resource": map[string]any{"ip": "198.51.100.1", "services": []any{map[string]any{"banner": "a\x1b]0;x\x07\tb\nc"}}}}},
	}}}})
	out, _, err := runCLI(t, api, "", "search", "x", "--fields", "host.services.banner", "--format", "table")
	if err != nil || strings.ContainsAny(out, "\x1b\x07\t") || strings.Count(out, "\n") != 2 {
		t.Errorf("err = %v, stdout = %q", err, out)
	}
}

func TestTUINeedsATerminal(t *testing.T) {
	if _, _, err := runCLI(t, "http://127.0.0.1:0", "", "tui"); !errors.Is(err, ErrUsage) {
		t.Errorf("err = %v, want ErrUsage", err)
	}
}

func TestConfigImport(t *testing.T) {
	file := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(file, []byte(`{"token":" secret-token ","org_id":"o-1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out, msg, err := runCLI(t, "http://127.0.0.1:0", "", "config", "import", file)
	if err != nil || strings.Contains(out+msg, "secret-token") {
		t.Fatalf("err = %v, output = %s%s", err, out, msg)
	}
	saved := filepath.Join(os.Getenv("HOME"), ".censys", "config.json")
	info, err := os.Stat(saved)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("stored file: %v, %v", info, err)
	}
	if data, _ := os.ReadFile(saved); !strings.Contains(string(data), `"secret-token"`) {
		t.Errorf("stored = %s", data)
	}
	if err := os.WriteFile(file, []byte(`{"org_id":"o-1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runCLI(t, "http://127.0.0.1:0", "", "config", "import", file); err == nil {
		t.Error("a file without a token must be refused")
	}
}

func TestCertPEMForSeveralCertificates(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/x-pem-file")
		_, _ = w.Write([]byte("-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----"))
	}))
	t.Cleanup(srv.Close)
	out, _, err := runCLI(t, srv.URL, "", "cert", "--pem", sha, strings.Repeat("cd", 32))
	if err != nil || strings.Count(out, "-----END CERTIFICATE-----\n") != 2 {
		t.Errorf("err = %v, stdout = %q", err, out)
	}
	if _, _, err := runCLI(t, failingAPI(t, 404), "", "cert", "--pem", sha); err == nil {
		t.Error("a missing certificate must fail")
	}
}

func TestCertBatchFailure(t *testing.T) {
	if _, _, err := runCLI(t, failingAPI(t, 403), "", "cert", sha, strings.Repeat("cd", 32)); err == nil {
		t.Error("a refused batch must fail")
	}
}

func TestInterruptedCommandsReportTheInterrupt(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	api, _ := stubAPI(t, nil)
	for _, args := range [][]string{
		{"search", "x"}, {"host", "198.51.100.1"}, {"host", "198.51.100.1", "--no-batch"}, {"enrich", "198.51.100.1"},
		{"cert", sha, strings.Repeat("cd", 32)}, {"webprop", "a.test:443"}, {"subdomains", "a.test"},
		{"dns", "a.test"}, {"service-history", "198.51.100.1"}, {"cert-hosts", sha}, {"collections", "events", "c"},
	} {
		if _, _, err := runCLICtx(ctx, t, api, "", args...); !errors.Is(err, context.Canceled) {
			t.Errorf("%v: err = %v, want cancellation", args, err)
		}
	}
}

// A full disk or a closed pipe must not look like success.
func TestWriteFailuresAreReported(t *testing.T) {
	routes := mixedSearch()
	routes["/v3/global/asset/host"] = hostsBody("198.51.100.1")
	routes["/v3/global/asset/host/198.51.100.1"] = hostBody("198.51.100.1")
	routes["/v3/global/asset/certificate/"+sha] = map[string]any{"result": map[string]any{"resource": map[string]any{"fingerprint_sha256": sha}}}
	routes["/v3/global/search/aggregate"] = map[string]any{"result": map[string]any{"buckets": []any{map[string]any{"key": "www.a.test", "count": 1}}}}
	api, _ := stubAPI(t, routes)
	t.Setenv("CENSYS_ORG", "o")
	t.Setenv("CENSYS_TOKEN", "t")
	for _, args := range [][]string{
		{"search", "x"}, {"host", "198.51.100.1"}, {"host", "198.51.100.1", "--no-batch"}, {"view", "198.51.100.1"},
		{"hnri", "198.51.100.1"}, {"cert", sha}, {"aggregate", "x"}, {"subdomains", "a.test"}, {"fields", "jarm"},
	} {
		err := Run(context.Background(), Env{In: strings.NewReader(""), Out: brokenWriter{}, Msg: io.Discard},
			append([]string{"--api-url", api}, args...))
		if !errors.Is(err, errBroken) {
			t.Errorf("%v: err = %v, want the write failure", args, err)
		}
	}
}

var errBroken = errors.New("no space left")

type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, errBroken }

func TestPublicIPLookupFailures(t *testing.T) {
	old := publicIPURL
	t.Cleanup(func() { publicIPURL = old })
	for name, handler := range map[string]http.HandlerFunc{
		"status":  func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) },
		"garbage": func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html>")) },
		"no ip":   func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"ip":"nope"}`)) },
	} {
		srv := httptest.NewServer(handler)
		publicIPURL = srv.URL
		if _, _, err := runCLI(t, srv.URL, "", "hnri"); err == nil || !strings.Contains(err.Error(), "pass it as an argument") {
			t.Errorf("%s: err = %v", name, err)
		}
		srv.Close()
	}
	if _, _, err := runCLI(t, failingAPI(t, 403), "", "hnri", "198.51.100.1"); err == nil {
		t.Error("a refused lookup must fail")
	}
}

func TestUnknownKindsAreCounted(t *testing.T) {
	api, _ := stubAPI(t, map[string]any{"/v3/global/search/query": map[string]any{"result": map[string]any{
		"total_hits": 1, "hits": []any{map[string]any{"satellite_v1": map[string]any{}}}}}})
	_, msg, err := runCLI(t, api, "", "search", "x")
	if err != nil || !strings.Contains(msg, "1 results of a kind this version does not know") {
		t.Errorf("err = %v, stderr = %s", err, msg)
	}
}

// Completing the third field must keep the first two.
func TestBashCompletionOfAList(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not available")
	}
	var out bytes.Buffer
	if err := writeCompletion(&out, "bash", commands()); err != nil {
		t.Fatal(err)
	}
	complete := func(words string) string {
		script := out.String() + `
censys_go() { printf '%s\n' host.ip host.location.city host.location.country; }
COMP_WORDS=(censys_go ` + words + `); COMP_CWORD=$((${#COMP_WORDS[@]} - 1)); _censys_go; echo "${COMPREPLY[*]}"`
		got, err := exec.Command(bash, "-c", script).CombinedOutput() // #nosec G204 -- fixed binary, test-owned script
		if err != nil {
			t.Fatalf("%v\n%s", err, got)
		}
		return strings.TrimSpace(string(got))
	}
	if got := complete("search --fields host.ip,cert.names,host.location.co"); got != "host.ip,cert.names,host.location.country" {
		t.Errorf("list completion = %q", got)
	}
	if got := complete("host -f cmd_parity_t"); got != "cmd_parity_test.go" {
		t.Errorf("file completion = %q", got)
	}
}

func TestCompletionOffersFieldNames(t *testing.T) {
	for _, shell := range []string{"bash", "zsh", "fish"} {
		if out, _, err := runCLI(t, "http://127.0.0.1:0", "", "completion", shell); err != nil || !strings.Contains(out, "censys_go fields") {
			t.Errorf("%s: err = %v; the script does not complete field names", shell, err)
		}
	}
}
