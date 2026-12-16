package cli

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	fpA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	fpB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
)

func certResult(fp string) map[string]any {
	return map[string]any{"resource": map[string]any{"fingerprint_sha256": fp}}
}

func TestCertSingleAndBatch(t *testing.T) {
	api, paths := stubAPI(t, map[string]any{
		"/v3/global/asset/certificate/" + fpA: map[string]any{"result": certResult(fpA)},
		"/v3/global/asset/certificate":        map[string]any{"result": []any{certResult(fpA), certResult(fpB)}},
	})

	stdout, stderr, err := runCLI(t, api, "", "cert", fpA)
	if err != nil || !strings.Contains(stdout, fpA) || len(*paths) != 1 {
		t.Fatalf("single: err=%v paths=%v\n%s", err, *paths, stderr)
	}

	stdout, stderr, err = runCLI(t, api, "", "cert", fpA, fpB, fpA)
	if err != nil {
		t.Fatalf("batch: %v\n%s", err, stderr)
	}
	if strings.Count(stdout, "\n") != 2 || !strings.Contains(stderr, "2 certificates to fetch in 1 request(s)") ||
		!strings.Contains(stderr, "2 certificates written, 0 not present") {
		t.Errorf("stdout=%s\nstderr=%s", stdout, stderr)
	}
}

func TestCertReadsFingerprintsFromAFileAndStdin(t *testing.T) {
	api, _ := stubAPI(t, map[string]any{
		"/v3/global/asset/certificate": map[string]any{"result": []any{certResult(fpA), certResult(fpB)}},
	})
	list := filepath.Join(t.TempDir(), "fps.txt")
	if err := os.WriteFile(list, []byte("# the fleet\n"+fpA+"\n\n"+fpB+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if stdout, stderr, err := runCLI(t, api, "", "cert", "-f", list); err != nil || strings.Count(stdout, "\n") != 2 {
		t.Errorf("file: err=%v\n%s\n%s", err, stdout, stderr)
	}
	if stdout, _, err := runCLI(t, api, fpA+"\n"+fpB+"\n", "cert", "-f", "/dev/stdin"); err != nil && stdout == "" {
		t.Logf("stdin via /dev/stdin is platform-dependent: %v", err)
	}
	if _, _, err := runCLI(t, api, "", "cert", "-f", filepath.Join(t.TempDir(), "gone")); err == nil {
		t.Error("a missing file must be an error")
	}
}

func TestCertPEM(t *testing.T) {
	var path string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		w.Header().Set("Content-Type", "application/x-pem-file")
		_, _ = w.Write([]byte(pem))
	}))
	t.Cleanup(srv.Close)

	stdout, stderr, err := runCLI(t, srv.URL, "", "cert", "--pem", fpA, "--format", "csv")
	if err != nil {
		t.Fatalf("Run: %v\n%s", err, stderr)
	}
	if stdout != pem || !strings.HasSuffix(path, fpA+"/raw") {
		t.Errorf("PEM must be written verbatim whatever --format says: %q (path %s)", stdout, path)
	}

	if _, _, err := runCLI(t, failingAPI(t, 404), "", "cert", "--pem", fpA); err == nil {
		t.Error("a failing lookup must be an error")
	}
}

func TestWebPropBatch(t *testing.T) {
	api, paths := stubAPI(t, map[string]any{
		"/v3/global/asset/webproperty": map[string]any{"result": []any{
			map[string]any{"resource": map[string]any{
				"hostname": "a.test", "port": 443, "scan_time": "2026-01-01T00:00:00Z",
				"software": []any{map[string]any{"vendor": "nginx", "product": "nginx"}},
				"labels":   []any{map[string]any{"value": "login-page"}},
				"cert":     map[string]any{"fingerprint_sha256": fpA},
				"vulns":    []any{map[string]any{}, map[string]any{}},
			}},
		}},
	})

	stdout, stderr, err := runCLI(t, api, "", "webprop", "a.test:443", "b.test:443", "--format", "csv", "--at", "2026-01-01")
	if err != nil {
		t.Fatalf("Run: %v\n%s", err, stderr)
	}
	for _, want := range []string{"a.test,443", "nginx nginx", "login-page", fpA, ",2,2026-01-01T00:00:00Z"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout missing %q:\n%s", want, stdout)
		}
	}
	if !strings.Contains(stderr, "1 web properties written, 1 not present") || len(*paths) != 1 {
		t.Errorf("stderr=%s paths=%v", stderr, *paths)
	}
}

func TestWebPropUsageErrors(t *testing.T) {
	for _, args := range [][]string{
		{"webprop"},
		{"webprop", "no-port"},
		{"webprop", "a.test:443", "--at", "yesterday"},
	} {
		if _, _, err := runCLI(t, "http://127.0.0.1:1", "", args...); !errors.Is(err, ErrUsage) {
			t.Errorf("%v: err = %v, want a usage error", args, err)
		}
	}
	if _, _, err := runCLI(t, "http://127.0.0.1:1", "", "convert-query"); err == nil {
		t.Error("convert-query with no input must be an error")
	}
	if _, _, err := runCLI(t, failingAPI(t, 403), "", "webprop", "a.test:443"); err == nil {
		t.Error("a refused request must be an error")
	}
}

func TestHostDiffCommand(t *testing.T) {
	var queries []string
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		queries = append(queries, r.URL.RawQuery)
		w.Header().Set("Content-Type", hostMediaType)
		services := []any{map[string]any{"port": 22, "transport_protocol": "tcp"}}
		if n > 0 {
			services = append(services, map[string]any{"port": 9001, "transport_protocol": "tcp", "protocol": "UNKNOWN"})
		}
		n++
		_, _ = w.Write([]byte(`{"result":{"resource":` + mustJSON(map[string]any{"ip": "198.51.100.1", "services": services}) + `}}`))
	}))
	t.Cleanup(srv.Close)

	stdout, stderr, err := runCLI(t, srv.URL, "", "host-diff", "198.51.100.1", "--since", "2026-01-01", "--until", "2026-01-08", "--format", "csv")
	if err != nil {
		t.Fatalf("Run: %v\n%s", err, stderr)
	}
	if !strings.Contains(stdout, "added,9001,tcp,UNKNOWN") || !strings.Contains(stderr, "1 changes between 2026-01-01 and 2026-01-08") {
		t.Errorf("stdout=%s\nstderr=%s", stdout, stderr)
	}
	if len(queries) != 2 || !strings.Contains(queries[0], "at_time=2026-01-01") || !strings.Contains(queries[1], "at_time=2026-01-08") {
		t.Errorf("queries = %v", queries)
	}

	// Defaults: a week back, to now; identical snapshots are a clean "no changes".
	same := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", hostMediaType)
		_, _ = w.Write([]byte(`{"result":{"resource":{"ip":"198.51.100.1"}}}`))
	}))
	t.Cleanup(same.Close)
	_, stderr, err = runCLI(t, same.URL, "", "host-diff", "198.51.100.1")
	if err != nil || !strings.Contains(stderr, "no service changes between") || !strings.Contains(stderr, "and now") {
		t.Errorf("err=%v stderr=%s", err, stderr)
	}

	for _, args := range [][]string{
		{"host-diff"},
		{"host-diff", "198.51.100.1", "--since", "yesterday"},
		{"host-diff", "198.51.100.1", "--until", "yesterday"},
	} {
		if _, _, err := runCLI(t, srv.URL, "", args...); !errors.Is(err, ErrUsage) {
			t.Errorf("%v: err = %v, want a usage error", args, err)
		}
	}
	if _, _, err := runCLI(t, failingAPI(t, 404), "", "host-diff", "198.51.100.1"); err == nil {
		t.Error("a missing host must be an error")
	}
}

func TestConvertQueryCommand(t *testing.T) {
	api, _ := stubAPI(t, map[string]any{"/v3/global/search/convert": map[string]any{"result": []any{
		map[string]any{"original_query": "services.port: 22", "converted_query": "host.services.port=22", "comments": []string{"note"}},
		map[string]any{"original_query": "bogus", "errors": []any{map[string]any{"message": "unsupported"}}},
	}}})

	stdout, stderr, err := runCLI(t, api, "services.port: 22\n# skip me\nbogus\n", "convert-query", "--format", "csv")
	if err != nil {
		t.Fatalf("Run: %v\n%s", err, stderr)
	}
	for _, want := range []string{"services.port: 22,host.services.port=22,,note", "bogus,,unsupported,"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout missing %q:\n%s", want, stdout)
		}
	}
	if !strings.Contains(stderr, "1 queries converted, 1 could not be") {
		t.Errorf("stderr:\n%s", stderr)
	}

	if _, _, err := runCLI(t, api, "", "convert-query", "services.port: 22"); err != nil {
		t.Errorf("queries as arguments: %v", err)
	}
	if _, _, err := runCLI(t, failingAPI(t, 403), "", "convert-query", "x"); err == nil {
		t.Error("a refused request must be an error")
	}
}

func TestInterruptedBatchesStopCleanly(t *testing.T) {
	api := failingAPI(t, http.StatusInternalServerError)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, args := range [][]string{
		{"cert", fpA, fpB},
		{"webprop", "a.test:443"},
	} {
		if _, _, err := runCLICtx(ctx, t, api, "", args...); !Interrupted(ctx, err) {
			t.Errorf("%v: err = %v, want an interrupt", args, err)
		}
	}
}

func TestCollectLinesChunkAndSinceUntil(t *testing.T) {
	s := &session{env: Env{In: strings.NewReader("a\n\n# c\nb\na\n")}}
	got, err := collectLines(s, nil, "")
	if err != nil || strings.Join(got, ",") != "a,b" {
		t.Errorf("collectLines = %v, %v", got, err)
	}
	if _, err := collectLines(&session{env: Env{In: strings.NewReader("\n#x\n")}}, nil, ""); err == nil {
		t.Error("input with nothing usable must be an error")
	}
	if got, _ := collectLines(s, []string{" x ", "x", "y"}, ""); strings.Join(got, ",") != "x,y" {
		t.Errorf("arguments should be trimmed and deduplicated: %v", got)
	}
	long := &session{env: Env{In: strings.NewReader(strings.Repeat("x", maxLineBytes+10))}}
	if _, err := collectLines(long, nil, ""); err == nil {
		t.Error("an over-long line must be an error, not an unbounded read")
	}

	if got := chunk([]string{"a", "b", "c", "d", "e"}, 2); len(got) != 3 || len(got[2]) != 1 {
		t.Errorf("chunk = %v", got)
	}
	if chunk(nil, 2) != nil {
		t.Error("chunking nothing gives nothing")
	}

	from, to, err := sinceUntil("2026-01-01", "2026-01-08", 7)
	if err != nil || from.Day() != 1 || to.Day() != 8 {
		t.Errorf("explicit = %v %v %v", from, to, err)
	}
	from, to, err = sinceUntil("", "2026-01-08", 7)
	if err != nil || from.Day() != 1 || to.Day() != 8 {
		t.Errorf("default look-back should be measured from --until: %v %v %v", from, to, err)
	}
	from, to, err = sinceUntil("", "", 7)
	if err != nil || !to.IsZero() || time.Since(from) < 6*24*time.Hour {
		t.Errorf("open-ended = %v %v %v", from, to, err)
	}
	if _, _, err := sinceUntil("x", "", 7); err == nil {
		t.Error("a bad --since must be an error")
	}
	if _, _, err := sinceUntil("", "x", 7); err == nil {
		t.Error("a bad --until must be an error")
	}
	if whenText(time.Time{}) != "now" || whenText(time.Date(2026, 5, 6, 0, 0, 0, 0, time.UTC)) != "2026-05-06" {
		t.Error("whenText")
	}
}
