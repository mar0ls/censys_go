package censysx

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/censys/censys-sdk-go/models/components"
)

const fpHex = "abababababababababababababababababababababababababababababababab"

func TestThreats(t *testing.T) {
	c, s := newStub(t, "org", map[string][]route{"/v3/threat-hunting/threats": ok(map[string]any{
		"threats": []any{map[string]any{"id": "t1", "name": "Cobalt Strike", "count": 9, "host_count": 7, "web_count": 2}},
	})})
	got, err := c.Threats(context.Background(), " threat.name=x ")
	if err != nil || len(got) != 1 || got[0].HostCount != 7 {
		t.Fatalf("Threats = %+v, %v", got, err)
	}
	if s.last().Query.Get("query") != "threat.name=x" {
		t.Errorf("query = %v", s.last().Query)
	}
	if _, err := c.Threats(context.Background(), ""); err != nil || s.last().Query.Has("query") {
		t.Errorf("an empty query must not be sent: %v %v", err, s.last().Query)
	}

	missing, _ := newStub(t, "org", nil)
	if _, err := missing.Threats(context.Background(), ""); !IsNotFound(err) {
		t.Errorf("err = %v", err)
	}
	empty, _ := newStub(t, "org", map[string][]route{"/v3/threat-hunting/threats": {{body: map[string]any{}}}})
	if _, err := empty.Threats(context.Background(), ""); err == nil {
		t.Error("an empty result must be an error")
	}
}

func TestParseFieldValue(t *testing.T) {
	p, err := ParseFieldValue(" a.b = x=y ")
	if err != nil || p.Field != "a.b" || p.Value != "x=y" {
		t.Errorf("got %+v, %v; the value may contain '='", p, err)
	}
	for _, bad := range []string{"", "noequals", "=v", "f=", " = "} {
		if _, err := ParseFieldValue(bad); err == nil {
			t.Errorf("%q must be rejected", bad)
		}
	}
}

func TestValueCounts(t *testing.T) {
	c, s := newStub(t, "org", map[string][]route{"/v3/threat-hunting/value-counts": ok(map[string]any{"and_count_results": []float64{12, 3}})})
	ctx := context.Background()
	pair := components.FieldValuePair{Field: "host.services.port", Value: "22"}

	got, err := c.ValueCounts(ctx, " host.location.country=PL ", [][]components.FieldValuePair{{pair}, {pair, pair}})
	if err != nil || len(got) != 2 || got[0] != 12 {
		t.Fatalf("ValueCounts = %v, %v", got, err)
	}
	var body map[string]any
	_ = json.Unmarshal([]byte(s.last().Body), &body)
	if body["query"] != "host.location.country=PL" || len(body["and_count_conditions"].([]any)) != 2 {
		t.Errorf("body = %v", body)
	}

	tooMany := make([]components.FieldValuePair, maxCountPairs+1)
	for name, conds := range map[string][][]components.FieldValuePair{
		"none": nil, "empty condition": {{}}, "too many pairs": {tooMany},
	} {
		if _, err := c.ValueCounts(ctx, "", conds); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	missing, _ := newStub(t, "org", nil)
	if _, err := missing.ValueCounts(ctx, "", [][]components.FieldValuePair{{pair}}); !IsNotFound(err) {
		t.Errorf("err = %v", err)
	}
	empty, _ := newStub(t, "org", map[string][]route{"/v3/threat-hunting/value-counts": {{body: map[string]any{}}}})
	if _, err := empty.ValueCounts(ctx, "", [][]components.FieldValuePair{{pair}}); err == nil {
		t.Error("an empty result must be an error")
	}
}

func TestCenseyeTargetDetection(t *testing.T) {
	for id, check := range map[string]func(components.CenseyeTarget) bool{
		"198.51.100.1":         func(x components.CenseyeTarget) bool { return x.HostID != nil && *x.HostID == "198.51.100.1" },
		"2001:db8::1":          func(x components.CenseyeTarget) bool { return x.HostID != nil },
		strings.ToUpper(fpHex): func(x components.CenseyeTarget) bool { return x.CertificateID != nil && *x.CertificateID == fpHex },
		"a.test:443": func(x components.CenseyeTarget) bool {
			return x.WebpropertyID != nil && *x.WebpropertyID == "a.test:443"
		},
	} {
		got, err := censeyeTarget(id)
		if err != nil || !check(got) {
			t.Errorf("%q = %+v, %v", id, got, err)
		}
	}
	for _, bad := range []string{"", "a.test", "not an id"} {
		if _, err := censeyeTarget(bad); err == nil {
			t.Errorf("%q must be rejected", bad)
		}
	}
}

func TestCenseyeStartStatusResultsList(t *testing.T) {
	ctx := context.Background()
	job := map[string]any{"job_id": "j1", "state": "completed", "result_count": 2, "target": map[string]any{"host_id": "198.51.100.1"}}
	c, s := newStub(t, "org", map[string][]route{
		"/v3/threat-hunting/censeye/jobs":    {{body: result(job)}, {body: result(map[string]any{"jobs": []any{job}, "next_page_token": "n2"})}, {body: result(map[string]any{"jobs": []any{job}})}},
		"/v3/threat-hunting/censeye/jobs/j1": ok(job),
		"/v3/threat-hunting/censeye/jobs/j1/results": {
			{body: result(map[string]any{"results": []any{map[string]any{"count": 3, "field_value_pairs": []any{map[string]any{"field": "f", "value": "v"}}}}, "next_page_token": "r2"})},
			{body: result(map[string]any{"results": []any{map[string]any{"count": 1}}})},
		},
	})

	started, err := c.CenseyeStart(ctx, "198.51.100.1")
	if err != nil || started.JobID != "j1" {
		t.Fatalf("CenseyeStart = %+v, %v", started, err)
	}
	if !strings.Contains(s.last().Body, `"host_id":"198.51.100.1"`) {
		t.Errorf("body = %s", s.last().Body)
	}
	if _, err := c.CenseyeStart(ctx, "nonsense"); err == nil {
		t.Error("an unrecognisable target must be rejected")
	}

	if got, err := c.CenseyeJob(ctx, "j1"); err != nil || got.State != components.StateCompleted {
		t.Errorf("CenseyeJob = %+v, %v", got, err)
	}
	if _, err := c.CenseyeJob(ctx, ""); err == nil {
		t.Error("an empty ID must be rejected")
	}

	var counts []float64
	pages, err := c.CenseyeResults(ctx, "j1", func(r components.CenseyeResult) error { counts = append(counts, r.Count); return nil })
	if err != nil || pages != 2 || len(counts) != 2 {
		t.Errorf("results: pages=%d counts=%v err=%v", pages, counts, err)
	}
	if _, err := c.CenseyeResults(ctx, "", nil); err == nil {
		t.Error("an empty ID must be rejected")
	}

	var n int
	if _, err := c.CenseyeJobs(ctx, "198.51.100.1", func(components.CenseyeJob) error { n++; return nil }); err != nil || n != 2 {
		t.Errorf("jobs: n=%d err=%v", n, err)
	}
	if s.calls[len(s.calls)-2].Query.Get("host_id") != "198.51.100.1" {
		t.Errorf("the target filter was not sent: %v", s.calls[len(s.calls)-2].Query)
	}
	if _, err := c.CenseyeJobs(ctx, "nonsense", nil); err == nil {
		t.Error("an unrecognisable target must be rejected")
	}
}

func TestCenseyeWait(t *testing.T) {
	ctx := context.Background()
	state := func(st string) route {
		return route{body: result(map[string]any{"job_id": "j1", "state": st, "error": "bad input", "target": map[string]any{}})}
	}

	c, s := newStub(t, "org", map[string][]route{"/v3/threat-hunting/censeye/jobs/j1": {state("started"), state("started"), state("completed")}})
	job, err := c.CenseyeWait(ctx, "j1", time.Millisecond, 5*time.Second)
	if err != nil || job.State != components.StateCompleted || s.count() != 3 {
		t.Fatalf("job=%+v calls=%d err=%v", job, s.count(), err)
	}

	failed, _ := newStub(t, "org", map[string][]route{"/v3/threat-hunting/censeye/jobs/j1": {state("failed")}})
	if _, err := failed.CenseyeWait(ctx, "j1", time.Millisecond, time.Second); !errors.Is(err, ErrJobFailed) || !strings.Contains(err.Error(), "bad input") {
		t.Errorf("err = %v, want ErrJobFailed carrying the API's message", err)
	}

	stuck, _ := newStub(t, "org", map[string][]route{"/v3/threat-hunting/censeye/jobs/j1": {state("started")}})
	if _, err := stuck.CenseyeWait(ctx, "j1", 5*time.Millisecond, 40*time.Millisecond); err == nil || !strings.Contains(err.Error(), "did not finish") {
		t.Errorf("err = %v, want a timeout", err)
	}

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := stuck.CenseyeWait(cancelled, "j1", time.Millisecond, time.Second); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want cancellation", err)
	}

	missing, _ := newStub(t, "org", nil)
	if _, err := missing.CenseyeWait(ctx, "j1", time.Millisecond, time.Second); !IsNotFound(err) {
		t.Errorf("err = %v", err)
	}
	// A zero interval falls back to the default rather than spinning.
	done, _ := newStub(t, "org", map[string][]route{"/v3/threat-hunting/censeye/jobs/j1": {state("completed")}})
	if _, err := done.CenseyeWait(ctx, "j1", 0, time.Second); err != nil {
		t.Errorf("err = %v", err)
	}
}

func TestCenseyeErrorPaths(t *testing.T) {
	ctx := context.Background()
	missing, _ := newStub(t, "org", nil)
	empty, _ := newStub(t, "org", map[string][]route{
		"/v3/threat-hunting/censeye/jobs":            {{body: map[string]any{}}},
		"/v3/threat-hunting/censeye/jobs/j1":         {{body: map[string]any{}}},
		"/v3/threat-hunting/censeye/jobs/j1/results": {{body: map[string]any{}}},
	})

	if _, err := missing.CenseyeStart(ctx, "198.51.100.1"); !IsNotFound(err) {
		t.Errorf("start err = %v", err)
	}
	if _, err := empty.CenseyeStart(ctx, "198.51.100.1"); err == nil {
		t.Error("an empty result must be an error")
	}
	if _, err := missing.CenseyeJob(ctx, "j1"); !IsNotFound(err) {
		t.Errorf("job err = %v", err)
	}
	if _, err := empty.CenseyeJob(ctx, "j1"); err == nil {
		t.Error("an empty result must be an error")
	}
	if _, err := missing.CenseyeResults(ctx, "j1", nil); !IsNotFound(err) {
		t.Errorf("results err = %v", err)
	}
	if _, err := empty.CenseyeResults(ctx, "j1", func(components.CenseyeResult) error { return nil }); err == nil {
		t.Error("an empty result must be an error")
	}
	if _, err := missing.CenseyeJobs(ctx, "", nil); !IsNotFound(err) {
		t.Errorf("list err = %v", err)
	}
	if _, err := empty.CenseyeJobs(ctx, "", func(components.CenseyeJob) error { return nil }); err == nil {
		t.Error("an empty result must be an error")
	}
}

func TestDiscover(t *testing.T) {
	ctx := context.Background()
	c, s := newStub(t, "org", map[string][]route{"/v3/threat-hunting/scans/discovery": ok(map[string]any{"tracked_scan_id": "d1"})})

	for _, tc := range []struct {
		host string
		port int
		want string
	}{
		{"198.51.100.1", 8080, `{"target":{"host_port":{"ip":"198.51.100.1","port":8080}}}`},
		{"a.test", 443, `{"target":{"hostname_port":{"hostname":"a.test","port":443}}}`},
	} {
		got, err := c.Discover(ctx, tc.host, tc.port)
		if err != nil || got.TrackedScanID == nil || *got.TrackedScanID != "d1" {
			t.Fatalf("Discover = %+v, %v", got, err)
		}
		if s.last().Body != tc.want {
			t.Errorf("body = %s\nwant   %s", s.last().Body, tc.want)
		}
	}

	for name, fn := range map[string]func() error{
		"empty host": func() error { _, err := c.Discover(ctx, " ", 80); return err },
		"port zero":  func() error { _, err := c.Discover(ctx, "a.test", 0); return err },
		"port large": func() error { _, err := c.Discover(ctx, "a.test", 70000); return err },
	} {
		if err := fn(); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	missing, _ := newStub(t, "org", nil)
	if _, err := missing.Discover(ctx, "a.test", 80); !IsNotFound(err) {
		t.Errorf("err = %v", err)
	}
	empty, _ := newStub(t, "org", map[string][]route{"/v3/threat-hunting/scans/discovery": {{body: map[string]any{}}}})
	if _, err := empty.Discover(ctx, "a.test", 80); err == nil {
		t.Error("an empty result must be an error")
	}
}
