package cli

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mar0ls/censys_go/internal/censysx"
)

func TestEnrichStreamsRecordsAndSkipsMissingHosts(t *testing.T) {
	api, paths := stubAPI(t, map[string]any{
		"/v3/global/asset/enrichment/host/198.51.100.1": map[string]any{"result": map[string]any{
			"resource": map[string]any{
				"ip":                "198.51.100.1",
				"autonomous_system": map[string]any{"asn": 64500, "name": "TEST-AS"},
				"location":          map[string]any{"country": "Poland", "city": "Warsaw"},
				"labels":            []any{map[string]any{"value": "c2"}},
				"services":          []any{map[string]any{"port": 443, "protocol": "HTTP"}},
				"reputation":        map[string]any{"label": "malicious", "score_level": "high"},
			},
		}},
	})

	stdout, stderr, err := runCLI(t, api, "", "enrich", "198.51.100.1", "198.51.100.2", "--format", "csv")
	if err != nil {
		t.Fatalf("Run: %v\nstderr: %s", err, stderr)
	}
	if len(*paths) != 2 {
		t.Errorf("requests = %v, want one per address", *paths)
	}
	for _, want := range []string{"198.51.100.1", "64500", "TEST-AS", "Warsaw", "443/HTTP", "c2", "malicious/high"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout missing %q:\n%s", want, stdout)
		}
	}
	// The second address is unknown: a warning, not a failure of the run.
	if !strings.Contains(stderr, "198.51.100.2: not present in Censys") || !strings.Contains(stderr, "1 hosts enriched, 1 failed") {
		t.Errorf("stderr:\n%s", stderr)
	}
}

func TestEnrichFailsWhenEveryAddressIsRefusedForANonLookupReason(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusUnprocessableEntity)
		_ = json.NewEncoder(w).Encode(map[string]any{"status": 422, "title": "Unprocessable Entity", "detail": "Missing organization ID"})
	}))
	t.Cleanup(srv.Close)

	_, stderr, err := runCLI(t, srv.URL, "", "enrich", "198.51.100.1", "198.51.100.2")
	if err == nil || !strings.Contains(censysx.Explain(err), "Missing organization ID") {
		t.Errorf("err = %v; a run that enriched nothing must not exit 0", err)
	}
	if !strings.Contains(stderr, "0 hosts enriched, 2 failed") {
		t.Errorf("stderr:\n%s", stderr)
	}

	// Addresses merely unknown to Censys are not a failure of the run.
	api, _ := stubAPI(t, nil)
	if _, _, err := runCLI(t, api, "", "enrich", "198.51.100.1"); err != nil {
		t.Errorf("an unknown address alone should not fail the run: %v", err)
	}
}

func TestEnrichSendsFieldFilters(t *testing.T) {
	var query string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/vnd.censys.api.v3.host-enrichment.v1+json")
		_ = json.NewEncoder(w).Encode(map[string]any{"result": map[string]any{"resource": map[string]any{"ip": "198.51.100.1"}}})
	}))
	t.Cleanup(srv.Close)

	if _, stderr, err := runCLI(t, srv.URL, "", "enrich", "198.51.100.1", "--fields", "services.port, location"); err != nil {
		t.Fatalf("Run: %v\n%s", err, stderr)
	}
	if !strings.Contains(query, "fields=services.port%2Clocation") {
		t.Errorf("query = %q", query)
	}

	_, _, err := runCLI(t, srv.URL, "", "enrich", "198.51.100.1", "--fields", "a", "--exclude", "b")
	if !errors.Is(err, ErrUsage) || !strings.Contains(err.Error(), "cannot be combined") {
		t.Errorf("err = %v, want a usage error for the fields/exclude conflict", err)
	}
}

func TestDNSNameFoldsRecordsAndPaginates(t *testing.T) {
	var queries []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		queries = append(queries, r.URL.Path+"?"+r.URL.RawQuery)
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("page_token") == "" {
			_ = json.NewEncoder(w).Encode(map[string]any{"result": map[string]any{
				"name": "example.test", "total_records": 2, "next_page_token": "p2",
				"records": []any{map[string]any{
					"record_type": "A", "ip": "198.51.100.9",
					"first_seen": "2026-01-01T00:00:00Z", "last_seen": "2026-02-01T00:00:00Z",
				}},
			}})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"result": map[string]any{
			"name": "example.test", "total_records": 2,
			"records": []any{map[string]any{
				"record_type": "MX", "mail_server": "mx.example.test", "priority": 10,
				"first_seen": "2026-01-01T00:00:00Z", "last_seen": "2026-02-01T00:00:00Z",
			}},
		}})
	}))
	t.Cleanup(srv.Close)

	stdout, stderr, err := runCLI(t, srv.URL, "", "dns", "example.test", "--type", "a,mx")
	if err != nil {
		t.Fatalf("Run: %v\n%s", err, stderr)
	}
	if len(queries) != 2 || !strings.HasPrefix(queries[0], "/v3/global/dns/resolutions/example.test/bounds") ||
		!strings.Contains(queries[0], "record_types=A%2CMX") {
		t.Errorf("queries = %v", queries)
	}
	for _, want := range []string{`"value":"198.51.100.9"`, `"value":"mx.example.test"`, `"priority":10`} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout missing %s:\n%s", want, stdout)
		}
	}
	if !strings.Contains(stderr, "2 records written (2 reported); 2 page(s)") {
		t.Errorf("stderr:\n%s", stderr)
	}
}

func TestDNSAddressUsesTheReverseEndpoint(t *testing.T) {
	api, paths := stubAPI(t, map[string]any{
		"/v3/global/dns/resolutions/ip/198.51.100.9/ranges": map[string]any{"result": map[string]any{
			"ip": "198.51.100.9", "total_records": 1,
			"records": []any{map[string]any{
				"domain": "example.test", "record_type": "A",
				"first_seen": "2026-01-01T00:00:00Z", "last_seen": "2026-02-01T00:00:00Z",
			}},
		}},
	})

	stdout, stderr, err := runCLI(t, api, "", "dns", "198.51.100.9", "--ranges")
	if err != nil {
		t.Fatalf("Run: %v\n%s", err, stderr)
	}
	if len(*paths) != 1 || !strings.Contains(stdout, `"value":"example.test"`) {
		t.Errorf("paths = %v\nstdout: %s", *paths, stdout)
	}
}

func TestDNSRejectsRecordTypeTheTargetCannotHave(t *testing.T) {
	_, _, err := runCLI(t, "http://127.0.0.1:1", "", "dns", "198.51.100.9", "--type", "MX")
	if err == nil || !strings.Contains(err.Error(), `record type "MX"`) {
		t.Errorf("err = %v, want a record-type error", err)
	}
}

func TestServiceHistorySendsFilters(t *testing.T) {
	var query string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"result": map[string]any{
			"ranges": []any{map[string]any{
				"ip": "198.51.100.1", "port": "8443", "protocol": "HTTP", "transport_protocol": "tcp",
				"start_time": "2026-01-01T00:00:00Z", "end_time": "2026-02-01T00:00:00Z",
			}},
		}})
	}))
	t.Cleanup(srv.Close)

	stdout, stderr, err := runCLI(t, srv.URL, "", "service-history", "198.51.100.1",
		"--port", "8443", "--protocol", "http", "--transport", "TCP", "--since", "2026-01-01")
	if err != nil {
		t.Fatalf("Run: %v\n%s", err, stderr)
	}
	for _, want := range []string{"port=8443", "protocol=http", "transport_protocol=tcp", "start_time=2026-01-01T00%3A00%3A00Z"} {
		if !strings.Contains(query, want) {
			t.Errorf("query %q missing %q", query, want)
		}
	}
	if !strings.Contains(stdout, `"port":"8443"`) {
		t.Errorf("stdout:\n%s", stdout)
	}
}

func TestWebPropTimelineSwapsTheWindow(t *testing.T) {
	var path, query string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path, query = r.URL.EscapedPath(), r.URL.RawQuery
		w.Header().Set("Content-Type", "application/vnd.censys.api.v3.web_timeline_event.v1+json")
		_ = json.NewEncoder(w).Encode(map[string]any{"result": map[string]any{
			"events": []any{map[string]any{"resource": map[string]any{
				"event_time": "2026-03-04T00:00:00Z", "jarm_scanned": map[string]any{},
			}}},
			"scanned_to": "2026-08-01T00:00:00Z",
		}})
	}))
	t.Cleanup(srv.Close)

	stdout, stderr, err := runCLI(t, srv.URL, "", "webprop-timeline", "example.test:443",
		"--since", "2026-01-01", "--until", "2026-06-01")
	if err != nil {
		t.Fatalf("Run: %v\n%s", err, stderr)
	}
	if !strings.Contains(path, "example.test") || !strings.HasSuffix(path, "/timeline") {
		t.Errorf("path = %q", path)
	}
	if !strings.Contains(query, "start_time=2026-06-01") || !strings.Contains(query, "end_time=2026-01-01") {
		t.Errorf("window sent as %q", query)
	}
	if !strings.Contains(stdout, "jarm_scanned") {
		t.Errorf("stdout:\n%s", stdout)
	}
}

func TestRescanSendsTheRightTargetShape(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"service", []string{"rescan", "198.51.100.1:443", "--protocol", "HTTP"},
			`{"target":{"service_id":{"ip":"198.51.100.1","port":443,"protocol":"http","transport_protocol":"tcp"}}}`},
		{"web origin", []string{"rescan", "example.test:8443"},
			`{"target":{"web_origin":{"hostname":"example.test","port":8443}}}`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var method, path, body string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				method, path = r.Method, r.URL.Path
				raw, _ := io.ReadAll(r.Body)
				body = string(raw)
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"result": map[string]any{
					"tracked_scan_id": "scan-123", "completed": false,
				}})
			}))
			t.Cleanup(srv.Close)

			stdout, stderr, err := runCLI(t, srv.URL, "", tc.args...)
			if err != nil {
				t.Fatalf("Run: %v\n%s", err, stderr)
			}
			if method != http.MethodPost || path != "/v3/global/scans/rescan" {
				t.Errorf("request = %s %s", method, path)
			}
			if body != tc.want {
				t.Errorf("body = %s\nwant   %s", body, tc.want)
			}
			if !strings.Contains(stdout, "scan-123") || !strings.Contains(stderr, "censys_go scan-status scan-123") {
				t.Errorf("stdout: %s\nstderr: %s", stdout, stderr)
			}
		})
	}
}

func TestScanStatusReportsProgress(t *testing.T) {
	api, _ := stubAPI(t, map[string]any{
		"/v3/global/scans/scan-123": map[string]any{"result": map[string]any{
			"tracked_scan_id": "scan-123", "completed": true, "create_time": "2026-05-01T00:00:00Z",
			"tasks": []any{map[string]any{"description": "scan service", "status": "success"}},
		}},
	})

	stdout, stderr, err := runCLI(t, api, "", "scan-status", "scan-123", "--format", "csv")
	if err != nil {
		t.Fatalf("Run: %v\n%s", err, stderr)
	}
	if !strings.Contains(stdout, "scan-123,true,2026-05-01T00:00:00Z,success scan service") {
		t.Errorf("stdout:\n%s", stdout)
	}
}

func TestNewCommandUsageErrors(t *testing.T) {
	tests := [][]string{
		{"dns"},
		{"dns", "a.test", "b.test"},
		{"dns", "a.test", "--pages", "-1"},
		{"service-history"},
		{"service-history", "198.51.100.1", "--since", "yesterday"},
		{"webprop-timeline"},
		{"rescan"},
		{"rescan", "198.51.100.1"},     // no port
		{"rescan", "198.51.100.1:443"}, // IP without protocol
		{"rescan", "198.51.100.1:99999", "--protocol", "http"},
		{"scan-status"},
	}
	for _, args := range tests {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			_, _, err := runCLI(t, "http://127.0.0.1:1", "", args...)
			if !errors.Is(err, ErrUsage) {
				t.Errorf("err = %v, want ErrUsage", err)
			}
		})
	}
}
