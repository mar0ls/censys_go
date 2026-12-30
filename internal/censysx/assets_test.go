package censysx

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

const (
	webPropMedia = "application/vnd.censys.api.v3.webproperty.v1+json"
	pemMedia     = "application/x-pem-file"
	testPEM      = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
)

func TestWebProperty(t *testing.T) {
	c, s := newStub(t, "", map[string][]route{
		"/v3/global/asset/webproperty/a.test:443": okAs(webPropMedia, map[string]any{"resource": map[string]any{"hostname": "a.test", "port": 443}}),
		"/v3/global/asset/webproperty/b.test:443": problem(404),
		"/v3/global/asset/webproperty/c.test:443": okAs(webPropMedia, nil),
	})
	ctx := context.Background()

	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	wp, err := c.WebProperty(ctx, " a.test:443 ", &at)
	if err != nil || wp.Hostname == nil || *wp.Hostname != "a.test" {
		t.Fatalf("WebProperty = %+v, %v", wp, err)
	}
	if s.last().Query.Get("at_time") != "2026-01-02T03:04:05Z" {
		t.Errorf("query = %v", s.last().Query)
	}
	if _, err := c.WebProperty(ctx, "b.test:443", nil); !IsNotFound(err) {
		t.Errorf("err = %v, want not found", err)
	}
	if _, err := c.WebProperty(ctx, "c.test:443", nil); err == nil || !strings.Contains(err.Error(), "no result") {
		t.Errorf("err = %v, want a no-result error", err)
	}
	for _, bad := range []string{"", "a.test", ":443", "a.test:"} {
		if _, err := c.WebProperty(ctx, bad, nil); err == nil {
			t.Errorf("%q must be rejected", bad)
		}
	}
}

func TestWebProperties(t *testing.T) {
	c, s := newStub(t, "", map[string][]route{
		"/v3/global/asset/webproperty": okAs(webPropMedia, []any{map[string]any{"resource": map[string]any{"hostname": "a.test", "port": 443}}}),
	})
	ctx := context.Background()

	if got, err := c.WebProperties(ctx, nil, nil); got != nil || err != nil || s.count() != 0 {
		t.Errorf("an empty batch should be a no-op: %v %v", got, err)
	}
	if _, err := c.WebProperties(ctx, make([]string, MaxBatchSize+1), nil); err == nil {
		t.Error("an oversize batch must be rejected locally")
	}
	if _, err := c.WebProperties(ctx, []string{"nope"}, nil); err == nil {
		t.Error("a malformed ID must be rejected before any request")
	}

	at := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	got, err := c.WebProperties(ctx, []string{"a.test:443", "b.test:443"}, &at)
	if err != nil || len(got) != 1 {
		t.Fatalf("got %d, %v", len(got), err)
	}
	if !strings.Contains(s.last().Body, `"at_time":"2026-03-04T05:06:07Z"`) || !strings.Contains(s.last().Body, `"webproperty_ids":["a.test:443","b.test:443"]`) {
		t.Errorf("body = %s", s.last().Body)
	}

	failing, _ := newStub(t, "", nil)
	if _, err := failing.WebProperties(ctx, []string{"a.test:443"}, nil); !IsNotFound(err) {
		t.Errorf("err = %v, want not found", err)
	}
}

func TestCertificatesBatch(t *testing.T) {
	fp := strings.Repeat("ab", 32)
	c, s := newStub(t, "", map[string][]route{
		"/v3/global/asset/certificate": okAs(certMedia, []any{map[string]any{"resource": map[string]any{"fingerprint_sha256": fp}}}),
	})
	ctx := context.Background()

	if got, err := c.Certificates(ctx, nil); got != nil || err != nil {
		t.Errorf("an empty batch should be a no-op: %v %v", got, err)
	}
	if _, err := c.Certificates(ctx, make([]string, MaxBatchSize+1)); err == nil {
		t.Error("an oversize batch must be rejected")
	}
	if _, err := c.Certificates(ctx, []string{"short"}); err == nil {
		t.Error("a malformed fingerprint must be rejected")
	}

	got, err := c.Certificates(ctx, []string{strings.ToUpper(fp)})
	if err != nil || len(got) != 1 {
		t.Fatalf("got %d, %v", len(got), err)
	}
	if !strings.Contains(s.last().Body, fp) {
		t.Errorf("the fingerprint was not normalised in the body: %s", s.last().Body)
	}

	failing, _ := newStub(t, "", nil)
	if _, err := failing.Certificates(ctx, []string{fp}); !IsNotFound(err) {
		t.Errorf("err = %v, want not found", err)
	}
}

func TestCertificatePEM(t *testing.T) {
	fp := strings.Repeat("ab", 32)
	path := "/v3/global/asset/certificate/" + fp + "/raw"
	ctx := context.Background()

	c, s := newStub(t, "", map[string][]route{path: {{media: pemMedia, raw: testPEM}}})
	got, err := c.CertificatePEM(ctx, strings.ToUpper(fp))
	if err != nil || got != testPEM {
		t.Fatalf("PEM = %q, %v", got, err)
	}
	if s.last().Path != path {
		t.Errorf("path = %s", s.last().Path)
	}

	html, _ := newStub(t, "", map[string][]route{path: {{media: pemMedia, raw: "<html>not a cert</html>"}}})
	if _, err := html.CertificatePEM(ctx, fp); err == nil || !strings.Contains(err.Error(), "not a PEM") {
		t.Errorf("err = %v, want a not-PEM error", err)
	}

	huge, _ := newStub(t, "", map[string][]route{path: {{media: pemMedia, raw: "BEGIN CERTIFICATE" + strings.Repeat("A", maxPEMBytes)}}})
	if _, err := huge.CertificatePEM(ctx, fp); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("err = %v, want the size cap to apply", err)
	}

	missing, _ := newStub(t, "", nil)
	if _, err := missing.CertificatePEM(ctx, fp); !IsNotFound(err) {
		t.Errorf("err = %v, want not found", err)
	}
	if _, err := c.CertificatePEM(ctx, "bad"); err == nil {
		t.Error("a malformed fingerprint must be rejected")
	}
}

func TestConvertQueries(t *testing.T) {
	c, s := newStub(t, "", map[string][]route{
		"/v3/global/search/convert": ok([]any{
			map[string]any{"original_query": "services.port: 22", "converted_query": "host.services.port=22"},
			map[string]any{"original_query": "bogus", "errors": []any{map[string]any{"message": "unsupported"}}},
		}),
	})
	ctx := context.Background()

	got, err := c.ConvertQueries(ctx, []string{" services.port: 22 ", "", "bogus"})
	if err != nil || len(got) != 2 {
		t.Fatalf("got %d, %v", len(got), err)
	}
	if got[0].ConvertedQuery == nil || *got[0].ConvertedQuery != "host.services.port=22" || len(got[1].Errors) != 1 {
		t.Errorf("results = %+v", got)
	}
	if !strings.Contains(s.last().Body, `"queries":["services.port: 22","bogus"]`) {
		t.Errorf("blanks should be dropped and queries trimmed: %s", s.last().Body)
	}

	if _, err := c.ConvertQueries(ctx, []string{" ", ""}); err == nil {
		t.Error("nothing to convert must be an error")
	}
	empty, _ := newStub(t, "", map[string][]route{"/v3/global/search/convert": {{body: map[string]any{}}}})
	if _, err := empty.ConvertQueries(ctx, []string{"x"}); err == nil || !strings.Contains(err.Error(), "no result") {
		t.Errorf("err = %v, want a no-result error", err)
	}
	failing, _ := newStub(t, "", nil)
	if _, err := failing.ConvertQueries(ctx, []string{"x"}); !IsNotFound(err) {
		t.Errorf("err = %v, want not found", err)
	}
}

func svc(port int, transport, proto, software, cert, jarm string) ServiceRecord {
	return ServiceRecord{Port: port, Transport: transport, Protocol: proto, Software: software, CertSHA256: cert, JARM: jarm}
}

func TestDiffHosts(t *testing.T) {
	before := HostRecord{Services: []ServiceRecord{
		svc(22, "tcp", "SSH", "openssh 8", "", ""),
		svc(80, "tcp", "HTTP", "nginx 1.0", "", ""),
		svc(443, "tcp", "HTTP", "nginx 1.0", "aa", "j1"),
	}}
	after := HostRecord{Services: []ServiceRecord{
		svc(22, "tcp", "SSH", "openssh 8", "", ""), // unchanged
		svc(443, "tcp", "HTTP", "nginx 1.2", "bb", "j1"),
		svc(9001, "tcp", "UNKNOWN", "", "", ""),
	}}

	got := DiffHosts(before, after)
	want := []HostChange{
		{Kind: ChangeRemoved, Port: 80, Transport: "tcp", Protocol: "HTTP"},
		{Kind: ChangeChanged, Port: 443, Transport: "tcp", Protocol: "HTTP", Field: "cert_sha256", Before: "aa", After: "bb"},
		{Kind: ChangeChanged, Port: 443, Transport: "tcp", Protocol: "HTTP", Field: "software", Before: "nginx 1.0", After: "nginx 1.2"},
		{Kind: ChangeAdded, Port: 9001, Transport: "tcp", Protocol: "UNKNOWN"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d changes, want %d: %+v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("change %d = %+v, want %+v", i, got[i], want[i])
		}
	}

	if n := len(DiffHosts(before, before)); n != 0 {
		t.Errorf("identical snapshots produced %d changes", n)
	}
	// The same port on a different transport is a different service.
	udp := DiffHosts(HostRecord{Services: []ServiceRecord{svc(53, "tcp", "DNS", "", "", "")}},
		HostRecord{Services: []ServiceRecord{svc(53, "udp", "DNS", "", "", "")}})
	if len(udp) != 2 || udp[0].Kind != ChangeRemoved || udp[1].Kind != ChangeAdded {
		t.Errorf("transport change = %+v", udp)
	}
}

func TestHostDiffFetchesTwoSnapshots(t *testing.T) {
	c, s := newStub(t, "", map[string][]route{
		"/v3/global/asset/host/198.51.100.1": {
			{media: hostMedia, body: result(map[string]any{"resource": map[string]any{"ip": "198.51.100.1",
				"services": []any{map[string]any{"port": 22, "transport_protocol": "tcp"}}}})},
			{media: hostMedia, body: result(map[string]any{"resource": map[string]any{"ip": "198.51.100.1",
				"services": []any{map[string]any{"port": 22, "transport_protocol": "tcp"}, map[string]any{"port": 9001, "transport_protocol": "tcp"}}}})},
		},
	})
	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	to := time.Date(2026, 1, 8, 0, 0, 0, 0, time.UTC)

	changes, err := c.HostDiff(context.Background(), "198.51.100.1", from, to)
	if err != nil || len(changes) != 1 || changes[0].Kind != ChangeAdded || changes[0].Port != 9001 {
		t.Fatalf("changes = %+v, %v", changes, err)
	}
	if s.count() != 2 || s.calls[0].Query.Get("at_time") != "2026-01-01T00:00:00Z" || s.calls[1].Query.Get("at_time") != "2026-01-08T00:00:00Z" {
		t.Errorf("snapshots were not requested at the right instants: %+v", s.calls)
	}

	// A zero "to" means the current state, so no at_time is sent for it.
	if _, err := c.HostDiff(context.Background(), "198.51.100.1", from, time.Time{}); err != nil {
		t.Fatalf("HostDiff: %v", err)
	}
	if s.last().Query.Has("at_time") {
		t.Errorf("the current snapshot must not carry at_time: %v", s.last().Query)
	}

	if _, err := c.HostDiff(context.Background(), "", from, to); err == nil {
		t.Error("an empty host must be rejected")
	}
	if _, err := c.HostDiff(context.Background(), "198.51.100.1", to, from); err == nil {
		t.Error("a reversed window must be rejected")
	}
	failing, _ := newStub(t, "", nil)
	if _, err := failing.HostDiff(context.Background(), "198.51.100.1", from, to); !IsNotFound(err) {
		t.Errorf("err = %v, want not found", err)
	}
}

func TestHint(t *testing.T) {
	if Hint(nil) != "" || Describe(nil) != "" {
		t.Error("no error, no hint")
	}

	ctx := context.Background()
	for status, want := range map[int]string{
		401: "Personal Access Token",
		403: "does not include this endpoint",
		429: "concurrency limit",
		503: "rate limit",
	} {
		c, _ := newStub(t, "", map[string][]route{"/v3/accounts/users/credits": {{status: status, media: problemMedia,
			body: map[string]any{"status": status, "title": "x", "detail": "y"}}}})
		_, err := c.Balance(ctx)
		if got := Hint(err); !strings.Contains(got, want) {
			t.Errorf("HTTP %d hint = %q, want it to mention %q", status, got, want)
		}
		if !strings.Contains(Describe(err), "[Hint]") {
			t.Errorf("HTTP %d: Describe lacks the hint line", status)
		}
	}

	hist, _ := newStub(t, "", map[string][]route{"/v3/accounts/users/credits": {{status: 403, media: problemMedia,
		body: map[string]any{"status": 403, "title": "Forbidden", "detail": "Your account does not have access to historical data at the requested time."}}}})
	_, err := hist.Balance(ctx)
	if got := Hint(err); !strings.Contains(got, "less history") {
		t.Errorf("a refused history window should say so, got %q", got)
	}

	wide, _ := newStub(t, "org", map[string][]route{"/v3/collections": {{status: 400, media: problemMedia,
		body: map[string]any{"status": 400, "title": "Bad Request", "detail": "request contained errors"}}}})
	_, err = wide.CreateCollection(ctx, CollectionParams{Name: "n", Query: "q"})
	if got := Hint(err); !strings.Contains(got, "too many assets") {
		t.Errorf("a refused collection should say why, got %q", got)
	}

	org, _ := newStub(t, "", map[string][]route{"/v3/accounts/users/credits": {{status: 422, media: problemMedia,
		body: map[string]any{"status": 422, "title": "Unprocessable Entity", "detail": "Missing organization ID"}}}})
	_, err = org.Balance(ctx)
	if !strings.Contains(Hint(err), "--org") {
		t.Errorf("a missing organization should point at --org, got %q", Hint(err))
	}

	other, _ := newStub(t, "", map[string][]route{"/v3/accounts/users/credits": {{status: 422, media: problemMedia,
		body: map[string]any{"status": 422, "title": "Unprocessable Entity", "detail": "bad page token"}}}})
	_, err = other.Balance(ctx)
	if Hint(err) != "" {
		t.Errorf("an unrelated 422 must not get an organization hint: %q", Hint(err))
	}
	if Hint(errors.New("boom")) != "" {
		t.Error("an error with no status has no hint")
	}
}
