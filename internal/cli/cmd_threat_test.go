package cli

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
)

func jobBody(id, state string) map[string]any {
	return map[string]any{"result": map[string]any{
		"job_id": id, "state": state, "result_count": 2, "create_time": "2026-01-01T00:00:00Z",
		"target": map[string]any{"host_id": "198.51.100.1"},
	}}
}

func TestThreats(t *testing.T) {
	api, calls := scriptedAPI(t, map[string]resp{"GET /v3/threat-hunting/threats": {Body: map[string]any{"result": map[string]any{
		"threats": []any{map[string]any{"id": "t1", "name": "Cobalt Strike", "count": 9, "host_count": 7, "web_count": 2,
			"added_at": "2026-01-01T00:00:00Z", "description": "C2"}},
	}}}})
	stdout, stderr, err := runCLI(t, api, "", "threats", "-q", "x", "--format", "csv")
	if err != nil || !strings.Contains(stdout, "t1,Cobalt Strike,7,2,9,2026-01-01T00:00:00Z,C2") || !strings.Contains(stderr, "1 active threats") {
		t.Errorf("err=%v\n%s\n%s", err, stdout, stderr)
	}
	if !strings.Contains((*calls)[0].Query, "query=x") {
		t.Errorf("query = %q", (*calls)[0].Query)
	}
	if _, _, err := runCLI(t, failingAPI(t, 403), "", "threats"); err == nil {
		t.Error("a refused request must be an error")
	}
}

func TestCenseyeActions(t *testing.T) {
	api, _ := scriptedAPI(t, map[string]resp{
		"POST /v3/threat-hunting/censeye/jobs":   {Body: jobBody("j1", "started")},
		"GET /v3/threat-hunting/censeye/jobs":    {Body: map[string]any{"result": map[string]any{"jobs": []any{jobBody("j1", "completed")["result"]}}}},
		"GET /v3/threat-hunting/censeye/jobs/j1": {Body: jobBody("j1", "completed")},
		"GET /v3/threat-hunting/censeye/jobs/j1/results": {Body: map[string]any{"result": map[string]any{"results": []any{
			map[string]any{"count": 3, "field_value_pairs": []any{map[string]any{"field": "a", "value": "1"}, map[string]any{"field": "b", "value": "2"}}},
		}}}},
	})

	if _, stderr, err := runCLI(t, api, "", "censeye", "start", "198.51.100.1"); err != nil || !strings.Contains(stderr, "censys_go censeye status j1") {
		t.Errorf("start: %v\n%s", err, stderr)
	}
	if out, _, err := runCLI(t, api, "", "censeye", "status", "j1", "--format", "csv"); err != nil || !strings.Contains(out, "j1,198.51.100.1,completed,2") {
		t.Errorf("status: %v\n%s", err, out)
	}
	if out, stderr, err := runCLI(t, api, "", "censeye", "results", "j1", "--format", "csv"); err != nil || !strings.Contains(out, "3,a=1; b=2") || !strings.Contains(stderr, "1 pivots; 1 page(s)") {
		t.Errorf("results: %v\n%s\n%s", err, out, stderr)
	}
	if out, _, err := runCLI(t, api, "", "censeye", "list", "198.51.100.1", "--format", "csv"); err != nil || !strings.Contains(out, "j1,") {
		t.Errorf("list: %v\n%s", err, out)
	}
	if _, _, err := runCLI(t, api, "", "censeye", "list"); err != nil {
		t.Errorf("list without a target: %v", err)
	}
}

func TestCenseyeRunWaitsThenStreamsResults(t *testing.T) {
	api, calls := scriptedAPI(t, map[string]resp{
		"POST /v3/threat-hunting/censeye/jobs":           {Body: jobBody("j1", "started")},
		"GET /v3/threat-hunting/censeye/jobs/j1":         {Body: jobBody("j1", "completed")},
		"GET /v3/threat-hunting/censeye/jobs/j1/results": {Body: map[string]any{"result": map[string]any{"results": []any{map[string]any{"count": 1}}}}},
	})

	out, stderr, err := runCLI(t, api, "", "censeye", "run", "198.51.100.1", "--interval", "1ms", "--wait", "5s", "--format", "csv")
	if err != nil {
		t.Fatalf("Run: %v\n%s", err, stderr)
	}
	if !strings.Contains(out, "1,") || !strings.Contains(stderr, "job finished with 2 pivots") {
		t.Errorf("out=%s\nstderr=%s", out, stderr)
	}
	if len(*calls) != 3 {
		t.Errorf("calls = %v", *calls)
	}
}

func TestCenseyeRunReportsFailedAndStuckJobs(t *testing.T) {
	failed, _ := scriptedAPI(t, map[string]resp{
		"POST /v3/threat-hunting/censeye/jobs":   {Body: jobBody("j1", "started")},
		"GET /v3/threat-hunting/censeye/jobs/j1": {Body: map[string]any{"result": map[string]any{"job_id": "j1", "state": "failed", "error": "boom", "target": map[string]any{}}}},
	})
	if _, _, err := runCLI(t, failed, "", "censeye", "run", "198.51.100.1", "--interval", "1ms"); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Errorf("err = %v, want the job's failure", err)
	}

	stuck, _ := scriptedAPI(t, map[string]resp{
		"POST /v3/threat-hunting/censeye/jobs":   {Body: jobBody("j1", "started")},
		"GET /v3/threat-hunting/censeye/jobs/j1": {Body: jobBody("j1", "started")},
	})
	_, stderr, err := runCLI(t, stuck, "", "censeye", "run", "198.51.100.1", "--interval", "5ms", "--wait", "30ms")
	if err == nil || !strings.Contains(stderr, "the job keeps running") {
		t.Errorf("err=%v\n%s", err, stderr)
	}
}

func TestValueCountsCommand(t *testing.T) {
	api, calls := scriptedAPI(t, map[string]resp{"POST /v3/threat-hunting/value-counts": {Body: map[string]any{"result": map[string]any{"and_count_results": []float64{12, 3}}}}})
	out, stderr, err := runCLI(t, api, "", "value-counts",
		"--where", "host.services.port=22,host.services.protocol=SSH", "--where", "host.location.country=PL", "-q", "host.services.port=22", "--format", "csv")
	if err != nil {
		t.Fatalf("Run: %v\n%s", err, stderr)
	}
	for _, want := range []string{"12,host.services.port=22; host.services.protocol=SSH", "3,host.location.country=PL"} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout missing %q:\n%s", want, out)
		}
	}
	if !strings.Contains((*calls)[0].Body, `"query":"host.services.port=22"`) {
		t.Errorf("body = %s", (*calls)[0].Body)
	}
	if _, _, err := runCLI(t, failingAPI(t, 403), "", "value-counts", "--where", "a=b"); err == nil {
		t.Error("a refused request must be an error")
	}
}

func TestDiscoverCommand(t *testing.T) {
	api, calls := scriptedAPI(t, map[string]resp{"POST /v3/threat-hunting/scans/discovery": {Body: map[string]any{"result": map[string]any{"tracked_scan_id": "d1"}}}})
	out, stderr, err := runCLI(t, api, "", "discover", "198.51.100.1:8080", "--format", "csv")
	if err != nil || !strings.Contains(out, "d1") || !strings.Contains(stderr, "censys_go scan-status d1") {
		t.Errorf("err=%v\n%s\n%s", err, out, stderr)
	}
	if !strings.Contains((*calls)[0].Body, `"host_port":{"ip":"198.51.100.1","port":8080}`) {
		t.Errorf("body = %s", (*calls)[0].Body)
	}
	if _, _, err := runCLI(t, failingAPI(t, http.StatusForbidden), "", "discover", "a.test:443"); err == nil {
		t.Error("a refused request must be an error")
	}
}

func TestThreatUsageErrors(t *testing.T) {
	for _, args := range [][]string{
		{"censeye"}, {"censeye", "explode"}, {"censeye", "start"}, {"censeye", "status"}, {"censeye", "results", "a", "b"},
		{"censeye", "list", "a", "b"}, {"censeye", "run"}, {"censeye", "run", "198.51.100.1", "--interval", "0s"},
		{"value-counts"}, {"value-counts", "--where", "novalue"}, {"value-counts", "--where", " , "},
		{"discover"}, {"discover", "a.test"}, {"discover", "a.test:0"}, {"discover", "a.test:x"},
	} {
		if _, _, err := runCLI(t, "http://127.0.0.1:1", "", args...); !errors.Is(err, ErrUsage) {
			t.Errorf("%v: err = %v, want a usage error", args, err)
		}
	}
}

func TestCenseyeAPIFailuresAndInterrupt(t *testing.T) {
	api := failingAPI(t, http.StatusForbidden)
	for _, args := range [][]string{
		{"censeye", "start", "198.51.100.1"}, {"censeye", "status", "j1"}, {"censeye", "results", "j1"},
		{"censeye", "list"}, {"censeye", "run", "198.51.100.1"},
	} {
		if _, _, err := runCLI(t, api, "", args...); err == nil {
			t.Errorf("%v: a refused request must be an error", args)
		}
	}

	stuck, _ := scriptedAPI(t, map[string]resp{
		"POST /v3/threat-hunting/censeye/jobs":   {Body: jobBody("j1", "started")},
		"GET /v3/threat-hunting/censeye/jobs/j1": {Body: jobBody("j1", "started")},
	})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := runCLICtx(ctx, t, stuck, "", "censeye", "run", "198.51.100.1", "--interval", "1ms"); !Interrupted(ctx, err) {
		t.Errorf("err = %v, want an interrupt", err)
	}
}
