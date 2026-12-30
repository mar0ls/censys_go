package censysx

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/censys/censys-sdk-go/models/components"
	"github.com/censys/censys-sdk-go/models/operations"
)

// Versioned media types the SDK insists on for some endpoints.
const (
	hostMedia     = "application/vnd.censys.api.v3.host.v1+json"
	certMedia     = "application/vnd.censys.api.v3.certificate.v1+json"
	enrichMedia   = "application/vnd.censys.api.v3.host-enrichment.v1+json"
	webTimeMedia  = "application/vnd.censys.api.v3.web_timeline_event.v1+json"
	scanMedia     = "application/vnd.censys.api.v3.trackedscan.v1+json"
	problemMedia  = "application/problem+json"
	jsonMediaType = "application/json"
)

// route is one canned response. A zero status means 200.
type route struct {
	status int
	media  string
	body   any
	raw    string // written verbatim instead of the JSON body, for PEM
}

// seen is one recorded request.
type seen struct {
	Method string
	Path   string
	Query  url.Values
	Body   string
}

// stub serves routes keyed by exact path and records every request. A path with
// a slice of routes answers them in order, repeating the last, which is how the
// pagination tests hand out successive pages.
type stub struct {
	mu     sync.Mutex
	routes map[string][]route
	calls  []seen
}

func newStub(t *testing.T, org string, routes map[string][]route) (*Client, *stub) {
	t.Helper()
	s := &stub{routes: routes}
	srv := httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(srv.Close)
	return New(Options{OrgID: org, Token: "tok", BaseURL: srv.URL, Timeout: 5 * time.Second, DisableRetry: true}), s
}

func (s *stub) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)

	s.mu.Lock()
	s.calls = append(s.calls, seen{r.Method, r.URL.Path, r.URL.Query(), string(body)})
	queue := s.routes[r.URL.Path]
	var rt route
	if len(queue) > 0 {
		rt = queue[0]
		if len(queue) > 1 {
			s.routes[r.URL.Path] = queue[1:]
		}
	}
	s.mu.Unlock()

	if len(queue) == 0 {
		w.Header().Set("Content-Type", problemMedia)
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]any{"status": 404, "title": "Not Found", "detail": "no route"})
		return
	}
	if rt.media == "" {
		rt.media = jsonMediaType
	}
	w.Header().Set("Content-Type", rt.media)
	if rt.status != 0 {
		w.WriteHeader(rt.status)
	}
	if rt.raw != "" {
		_, _ = io.WriteString(w, rt.raw)
		return
	}
	_ = json.NewEncoder(w).Encode(rt.body)
}

func (s *stub) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.calls)
}

func (s *stub) last() seen {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls[len(s.calls)-1]
}

func result(v any) map[string]any { return map[string]any{"result": v} }

func ok(v any) []route { return []route{{body: result(v)}} }

func okAs(media string, v any) []route { return []route{{media: media, body: result(v)}} }

func problem(status int) []route {
	return []route{{status: status, media: problemMedia, body: map[string]any{"status": status, "title": "denied", "detail": "nope"}}}
}

const day = "2026-02-01T00:00:00Z"

func TestHost(t *testing.T) {
	c, s := newStub(t, "org", map[string][]route{
		"/v3/global/asset/host/198.51.100.1": okAs(hostMedia, map[string]any{"resource": map[string]any{"ip": "198.51.100.1"}}),
		"/v3/global/asset/host/198.51.100.2": problem(404),
		"/v3/global/asset/host/198.51.100.3": okAs(hostMedia, nil),
	})
	ctx := context.Background()

	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	host, err := c.Host(ctx, "198.51.100.1", &at)
	if err != nil || host.GetIP() == nil || *host.GetIP() != "198.51.100.1" {
		t.Fatalf("Host = %v, %v", host, err)
	}
	if got := s.last().Query.Get("at_time"); got != "2026-01-02T03:04:05Z" {
		t.Errorf("at_time = %q", got)
	}

	if _, err := c.Host(ctx, "198.51.100.2", nil); !IsNotFound(err) {
		t.Errorf("err = %v, want not found", err)
	}
	if _, err := c.Host(ctx, "198.51.100.3", nil); err == nil || !strings.Contains(err.Error(), "no result") {
		t.Errorf("err = %v, want a no-result error", err)
	}
	if _, err := c.Host(ctx, "", nil); err == nil {
		t.Error("an empty ID must be rejected")
	}
}

func TestCertificate(t *testing.T) {
	fp := strings.Repeat("ab", 32)
	c, s := newStub(t, "org", map[string][]route{
		"/v3/global/asset/certificate/" + fp: okAs(certMedia, map[string]any{"resource": map[string]any{"fingerprint_sha256": fp}}),
	})
	ctx := context.Background()

	cert, err := c.Certificate(ctx, strings.ToUpper(fp))
	if err != nil || cert.GetFingerprintSha256() == nil || *cert.GetFingerprintSha256() != fp {
		t.Fatalf("Certificate = %v, %v", cert, err)
	}
	if !strings.HasSuffix(s.last().Path, fp) {
		t.Errorf("fingerprint was not normalised in the path: %s", s.last().Path)
	}

	if _, err := c.Certificate(ctx, "short"); err == nil {
		t.Error("a malformed fingerprint must be rejected before any request")
	}
	before := s.count()
	other := strings.Repeat("cd", 32)
	if _, err := c.Certificate(ctx, other); !IsNotFound(err) {
		t.Errorf("err = %v, want not found", err)
	}
	if s.count() != before+1 {
		t.Error("the unknown certificate should have cost exactly one request")
	}
}

func TestBalanceFallsBackToTheUserWalletWithoutAnOrganization(t *testing.T) {
	reset := time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC)
	c, s := newStub(t, "", map[string][]route{
		"/v3/accounts/users/credits": ok(map[string]any{"balance": 42, "resets_at": reset.Format(time.RFC3339)}),
	})

	b, err := c.Balance(context.Background())
	if err != nil {
		t.Fatalf("Balance: %v", err)
	}
	if b.Scope != "user" || b.Credits != 42 || b.Renews == nil || !b.Renews.Equal(reset) {
		t.Errorf("balance = %+v", b)
	}
	if s.last().Path != "/v3/accounts/users/credits" {
		t.Errorf("hit %s", s.last().Path)
	}
}

func TestBalanceForAnOrganizationReportsTheNextExpiry(t *testing.T) {
	c, _ := newStub(t, "org-1", map[string][]route{
		"/v3/accounts/organizations/org-1/credits": ok(map[string]any{
			"balance": 500, "uid": "u", "auto_replenish_config": map[string]any{},
			"credit_expirations": []any{
				map[string]any{"balance": 1, "initial_balance": 1, "expires_at": "2026-09-01T00:00:00Z"},
				map[string]any{"balance": 2, "initial_balance": 2, "expires_at": "2026-03-01T00:00:00Z"},
			},
		}),
	})

	b, err := c.Balance(context.Background())
	if err != nil {
		t.Fatalf("Balance: %v", err)
	}
	if b.Scope != "organization" || b.Credits != 500 {
		t.Errorf("balance = %+v", b)
	}
	if b.Expires == nil || b.Expires.Month() != time.March {
		t.Errorf("Expires = %v, want the March expiry", b.Expires)
	}
}

func TestCreditsAndBalanceErrors(t *testing.T) {
	ctx := context.Background()

	denied, _ := newStub(t, "org-1", map[string][]route{
		"/v3/accounts/organizations/org-1/credits": problem(403),
	})
	if _, err := denied.Credits(ctx); !IsAuth(err) {
		t.Errorf("Credits err = %v, want auth", err)
	}
	if _, err := denied.Balance(ctx); !IsAuth(err) {
		t.Errorf("Balance err = %v, want auth", err)
	}

	empty, _ := newStub(t, "org-1", map[string][]route{
		"/v3/accounts/organizations/org-1/credits": {{body: map[string]any{}}},
	})
	if _, err := empty.Credits(ctx); err == nil || !strings.Contains(err.Error(), "no result") {
		t.Errorf("Credits err = %v, want a no-result error", err)
	}

	userDenied, _ := newStub(t, "", map[string][]route{"/v3/accounts/users/credits": problem(401)})
	if _, err := userDenied.Balance(ctx); !IsAuth(err) {
		t.Errorf("user Balance err = %v, want auth", err)
	}
	userEmpty, _ := newStub(t, "", map[string][]route{"/v3/accounts/users/credits": {{body: map[string]any{}}}})
	if _, err := userEmpty.Balance(ctx); err == nil || !strings.Contains(err.Error(), "no result") {
		t.Errorf("user Balance err = %v, want a no-result error", err)
	}
}

func TestCreditUsage(t *testing.T) {
	path := "/v3/accounts/organizations/org-1/credits/usage"
	c, s := newStub(t, "org-1", map[string][]route{
		path: ok(map[string]any{
			"total_consumed": 12, "transaction_count": 3,
			"credits_consumed_by_source": map[string]any{"api": 10, "ui": 2},
			"start_time":                 day, "end_time": day,
			"periods": []any{map[string]any{"credits_consumed": 12, "start_date": "2026-02-01T00:00:00Z", "end_date": "2026-02-02T00:00:00Z", "transaction_count": 3}},
		}),
	})

	usage, err := c.CreditUsage(context.Background(), 7)
	if err != nil {
		t.Fatalf("CreditUsage: %v", err)
	}
	if usage.TotalConsumed != 12 || usage.TransactionCount != 3 {
		t.Errorf("usage = %+v", usage)
	}
	q := s.last().Query
	if q.Get("granularity") != "daily" || q.Get("start_date") != time.Now().AddDate(0, 0, -7).Format(time.DateOnly) {
		t.Errorf("query = %v", q)
	}

	if _, err := c.CreditUsage(context.Background(), 0); err == nil {
		t.Error("a zero-day window must be rejected")
	}

	denied, _ := newStub(t, "org-1", map[string][]route{path: problem(403)})
	if _, err := denied.CreditUsage(context.Background(), 7); !IsAuth(err) {
		t.Errorf("err = %v, want auth", err)
	}
	empty, _ := newStub(t, "org-1", map[string][]route{path: {{body: map[string]any{}}}})
	if _, err := empty.CreditUsage(context.Background(), 7); err == nil {
		t.Error("an empty result must be an error")
	}
}

func TestAggregate(t *testing.T) {
	path := "/v3/global/search/aggregate"
	c, s := newStub(t, "org", map[string][]route{
		path: ok(map[string]any{"total_count": 9, "other_count": 1,
			"buckets": []any{map[string]any{"key": "PL", "count": 5}, map[string]any{"key": "DE", "count": 3}}}),
	})
	ctx := context.Background()

	res, err := c.Aggregate(ctx, "host.services.port=22", "host.location.country", 2)
	if err != nil {
		t.Fatalf("Aggregate: %v", err)
	}
	if len(res.GetBuckets()) != 2 || res.GetTotalCount() != 9 {
		t.Errorf("result = %+v", res)
	}
	var body map[string]any
	if err := json.Unmarshal([]byte(s.last().Body), &body); err != nil {
		t.Fatal(err)
	}
	if body["field"] != "host.location.country" || body["number_of_buckets"] != float64(2) {
		t.Errorf("body = %v", body)
	}

	if _, err := c.Aggregate(ctx, "", "f", 1); !errors.Is(err, ErrEmptyQuery) {
		t.Errorf("err = %v, want ErrEmptyQuery", err)
	}
	if _, err := c.Aggregate(ctx, "q", "", 1); err == nil {
		t.Error("an empty field must be rejected")
	}

	denied, _ := newStub(t, "org", map[string][]route{path: problem(403)})
	if _, err := denied.Aggregate(ctx, "q", "f", 1); !IsAuth(err) {
		t.Errorf("err = %v, want auth", err)
	}
	empty, _ := newStub(t, "org", map[string][]route{path: {{body: map[string]any{}}}})
	if _, err := empty.Aggregate(ctx, "q", "f", 1); err == nil {
		t.Error("an empty result must be an error")
	}
}

func TestEnrich(t *testing.T) {
	c, s := newStub(t, "org", map[string][]route{
		"/v3/global/asset/enrichment/host/198.51.100.1": okAs(enrichMedia, map[string]any{"resource": map[string]any{"ip": "198.51.100.1", "service_count": 2}}),
		"/v3/global/asset/enrichment/host/198.51.100.2": problem(404),
		"/v3/global/asset/enrichment/host/198.51.100.3": okAs(enrichMedia, nil),
	})
	ctx := context.Background()

	e, err := c.Enrich(ctx, EnrichParams{IP: " 198.51.100.1 ", ExcludeFields: []string{"services.banner", "whois"}})
	if err != nil || e.ServiceCount == nil || *e.ServiceCount != 2 {
		t.Fatalf("Enrich = %+v, %v", e, err)
	}
	q := s.last().Query
	if q.Get("exclude_fields") != "services.banner,whois" || q.Has("fields") {
		t.Errorf("query = %v", q)
	}

	if _, err := c.Enrich(ctx, EnrichParams{IP: "198.51.100.1", Fields: []string{"ip"}}); err != nil || s.last().Query.Get("fields") != "ip" {
		t.Errorf("fields were not sent: %v %v", err, s.last().Query)
	}
	if _, err := c.Enrich(ctx, EnrichParams{IP: "198.51.100.2"}); !IsNotFound(err) {
		t.Errorf("err = %v, want not found", err)
	}
	if _, err := c.Enrich(ctx, EnrichParams{IP: "198.51.100.3"}); err == nil || !strings.Contains(err.Error(), "no result") {
		t.Errorf("err = %v, want a no-result error", err)
	}
}

func dnsNamePage(next string, records ...any) []route {
	page := map[string]any{"name": "a.test", "total_records": 3, "records": records}
	if next != "" {
		page["next_page_token"] = next
	}
	return ok(page)
}

func TestDNSNameBoundsFlattensEveryRecordType(t *testing.T) {
	c, s := newStub(t, "org", map[string][]route{
		"/v3/global/dns/resolutions/a.test/bounds": ok(map[string]any{
			"name": "a.test", "total_records": 5,
			"records": []any{
				map[string]any{"record_type": "A", "ip": "198.51.100.1", "first_seen": day, "last_seen": day},
				map[string]any{"record_type": "AAAA", "ip": "2001:db8::1", "first_seen": day, "last_seen": day},
				map[string]any{"record_type": "MX", "mail_server": "mx.a.test", "priority": 5, "first_seen": day, "last_seen": day},
				map[string]any{"record_type": "NS", "name_server": "ns.a.test", "first_seen": day, "last_seen": day},
				map[string]any{"record_type": "SOA", "mname": "ns.a.test", "rname": "root.a.test", "first_seen": day, "last_seen": day},
				map[string]any{"record_type": "TXT", "value": "v=spf1 -all", "first_seen": day, "last_seen": day},
			},
		}),
	})

	var got []DNSRecord
	total, pages, err := c.DNS(context.Background(), DNSParams{
		Target: "a.test", RecordTypes: []string{"a", "mx"},
		Start: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), End: time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC),
	}, func(r DNSRecord) error { got = append(got, r); return nil })
	if err != nil || total != 5 || pages != 1 {
		t.Fatalf("DNS = %d, %d, %v", total, pages, err)
	}

	want := map[string]string{
		"A": "198.51.100.1", "AAAA": "2001:db8::1", "MX": "mx.a.test",
		"NS": "ns.a.test", "SOA": "ns.a.test root.a.test", "TXT": "v=spf1 -all",
	}
	if len(got) != len(want) {
		t.Fatalf("got %d records, want %d", len(got), len(want))
	}
	for _, r := range got {
		if r.Value != want[r.RecordType] || r.Target != "a.test" {
			t.Errorf("%s = %q (target %q), want %q", r.RecordType, r.Value, r.Target, want[r.RecordType])
		}
		if r.RecordType == "MX" && (r.Priority == nil || *r.Priority != 5) {
			t.Errorf("MX priority = %v", r.Priority)
		}
	}

	q := s.last().Query
	if q.Get("record_types") != "A,MX" || q.Get("start_time") != "2026-01-01T00:00:00Z" ||
		q.Get("end_time") != "2026-02-01T00:00:00Z" || q.Get("page_size") != "100" {
		t.Errorf("query = %v", q)
	}
}

func TestDNSNameRangesUsesObservedTimes(t *testing.T) {
	c, s := newStub(t, "org", map[string][]route{
		"/v3/global/dns/resolutions/a.test/ranges": ok(map[string]any{
			"name": "a.test", "total_records": 1,
			"records": []any{map[string]any{"record_type": "A", "ip": "198.51.100.1",
				"first_observed": "2026-01-01T00:00:00Z", "last_observed": "2026-01-09T00:00:00Z"}},
		}),
	})

	var got []DNSRecord
	if _, _, err := c.DNS(context.Background(), DNSParams{Target: "a.test", Ranges: true},
		func(r DNSRecord) error { got = append(got, r); return nil }); err != nil {
		t.Fatalf("DNS: %v", err)
	}
	if len(got) != 1 || got[0].FirstSeen.Day() != 1 || got[0].LastSeen.Day() != 9 {
		t.Errorf("records = %+v", got)
	}
	if s.last().Query.Has("record_types") {
		t.Error("no record_types should be sent when none were asked for")
	}
}

func TestDNSAddressEndpoints(t *testing.T) {
	for _, ranges := range []bool{false, true} {
		suffix := "bounds"
		if ranges {
			suffix = "ranges"
		}
		c, s := newStub(t, "org", map[string][]route{
			"/v3/global/dns/resolutions/ip/198.51.100.1/" + suffix: ok(map[string]any{
				"ip": "198.51.100.1", "total_records": 1,
				"records": []any{map[string]any{"domain": "a.test", "record_type": "A", "first_seen": day, "last_seen": day}},
			}),
		})

		var got []DNSRecord
		_, _, err := c.DNS(context.Background(), DNSParams{Target: "198.51.100.1", Ranges: ranges, RecordTypes: []string{"A"}},
			func(r DNSRecord) error { got = append(got, r); return nil })
		if err != nil || len(got) != 1 || got[0].Value != "a.test" || got[0].Target != "198.51.100.1" {
			t.Errorf("ranges=%v: got %+v, %v", ranges, got, err)
		}
		if s.last().Query.Get("record_types") != "A" {
			t.Errorf("ranges=%v: query = %v", ranges, s.last().Query)
		}
	}
}

func TestDNSPaginationAndLimits(t *testing.T) {
	path := "/v3/global/dns/resolutions/a.test/bounds"
	rec := func(ip string) any {
		return map[string]any{"record_type": "A", "ip": ip, "first_seen": day, "last_seen": day}
	}
	pages := func() map[string][]route {
		return map[string][]route{path: {
			dnsNamePage("t2", rec("198.51.100.1"))[0],
			dnsNamePage("t3", rec("198.51.100.2"))[0],
			dnsNamePage("", rec("198.51.100.3"))[0],
		}}
	}

	c, s := newStub(t, "org", pages())
	var n int
	_, got, err := c.DNS(context.Background(), DNSParams{Target: "a.test"}, func(DNSRecord) error { n++; return nil })
	if err != nil || n != 3 || got != 3 || s.count() != 3 {
		t.Fatalf("every page: n=%d pages=%d calls=%d err=%v", n, got, s.count(), err)
	}
	if s.calls[1].Query.Get("page_token") != "t2" || s.calls[2].Query.Get("page_token") != "t3" {
		t.Errorf("tokens were not chained: %v / %v", s.calls[1].Query, s.calls[2].Query)
	}

	c, s = newStub(t, "org", pages())
	n = 0
	if _, got, err = c.DNS(context.Background(), DNSParams{Target: "a.test", MaxPages: 2}, func(DNSRecord) error { n++; return nil }); err != nil || got != 2 || n != 2 || s.count() != 2 {
		t.Errorf("MaxPages: n=%d pages=%d calls=%d err=%v", n, got, s.count(), err)
	}

	c, _ = newStub(t, "org", pages())
	stop := errors.New("stop")
	if _, _, err = c.DNS(context.Background(), DNSParams{Target: "a.test"}, func(DNSRecord) error { return stop }); !errors.Is(err, stop) {
		t.Errorf("err = %v, want the callback's error passed through", err)
	}

	c, s = newStub(t, "org", pages())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err = c.DNS(ctx, DNSParams{Target: "a.test"}, func(DNSRecord) error { return nil }); !errors.Is(err, context.Canceled) || s.count() != 0 {
		t.Errorf("cancelled: err=%v calls=%d", err, s.count())
	}
}

func TestDNSErrorPaths(t *testing.T) {
	ctx := context.Background()
	nop := func(DNSRecord) error { return nil }

	for _, target := range []string{"a.test", "198.51.100.1"} {
		for _, ranges := range []bool{false, true} {
			c, _ := newStub(t, "org", nil) // every route is a 404
			if _, _, err := c.DNS(ctx, DNSParams{Target: target, Ranges: ranges}, nop); !IsNotFound(err) {
				t.Errorf("%s ranges=%v: err = %v, want not found", target, ranges, err)
			}
		}
	}

	// An empty envelope must be reported for all four shapes, not dereferenced.
	for path, target := range map[string]string{
		"/v3/global/dns/resolutions/a.test/bounds":          "a.test",
		"/v3/global/dns/resolutions/a.test/ranges":          "a.test",
		"/v3/global/dns/resolutions/ip/198.51.100.1/bounds": "198.51.100.1",
		"/v3/global/dns/resolutions/ip/198.51.100.1/ranges": "198.51.100.1",
	} {
		c, _ := newStub(t, "org", map[string][]route{path: {{body: map[string]any{}}}})
		_, _, err := c.DNS(ctx, DNSParams{Target: target, Ranges: strings.HasSuffix(path, "ranges")}, nop)
		if err == nil || !strings.Contains(err.Error(), "no result") {
			t.Errorf("%s: err = %v, want a no-result error", path, err)
		}
	}
}

func servicePage(next string, ports ...string) []route {
	ranges := make([]any, 0, len(ports))
	for _, p := range ports {
		ranges = append(ranges, map[string]any{"ip": "198.51.100.1", "port": p, "protocol": "HTTP",
			"transport_protocol": "TCP", "start_time": day, "end_time": day})
	}
	page := map[string]any{"ranges": ranges}
	if next != "" {
		page["next_page_token"] = next
	}
	return ok(page)
}

func TestServiceHistoryPaginatesAndSendsFilters(t *testing.T) {
	path := "/v3/global/asset/host/198.51.100.1/observations/services"
	c, s := newStub(t, "org", map[string][]route{path: {servicePage("n2", "80")[0], servicePage("", "443")[0]}})

	var ports []string
	pages, err := c.ServiceHistory(context.Background(), ServiceHistoryParams{
		Host: "198.51.100.1", Port: 443, Protocol: "http", Transport: "TCP",
		Start: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), End: time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC),
	}, func(r components.ServiceOnHostRange) error { ports = append(ports, r.Port); return nil })
	if err != nil || pages != 2 || strings.Join(ports, ",") != "80,443" {
		t.Fatalf("pages=%d ports=%v err=%v", pages, ports, err)
	}

	first := s.calls[0].Query
	for k, v := range map[string]string{
		"port": "443", "protocol": "HTTP", "transport_protocol": "",
		"start_time": "2026-01-01T00:00:00Z", "end_time": "2026-02-01T00:00:00Z", "page_size": "100",
	} {
		if first.Get(k) != v {
			t.Errorf("%s = %q, want %q", k, first.Get(k), v)
		}
	}
	if s.calls[1].Query.Get("page_token") != "n2" {
		t.Errorf("second page token = %q", s.calls[1].Query.Get("page_token"))
	}
}

func TestServiceHistoryLimitsAndErrors(t *testing.T) {
	path := "/v3/global/asset/host/198.51.100.1/observations/services"
	ctx := context.Background()
	nop := func(components.ServiceOnHostRange) error { return nil }

	c, s := newStub(t, "org", map[string][]route{path: {servicePage("n2", "80")[0], servicePage("n3", "81")[0], servicePage("", "82")[0]}})
	if pages, err := c.ServiceHistory(ctx, ServiceHistoryParams{Host: "198.51.100.1", MaxPages: 1}, nop); err != nil || pages != 1 || s.count() != 1 {
		t.Errorf("MaxPages: pages=%d calls=%d err=%v", pages, s.count(), err)
	}

	stop := errors.New("stop")
	c, _ = newStub(t, "org", map[string][]route{path: servicePage("", "80")})
	if _, err := c.ServiceHistory(ctx, ServiceHistoryParams{Host: "198.51.100.1"}, func(components.ServiceOnHostRange) error { return stop }); !errors.Is(err, stop) {
		t.Errorf("err = %v, want the callback's error", err)
	}

	c, _ = newStub(t, "org", nil)
	if _, err := c.ServiceHistory(ctx, ServiceHistoryParams{Host: "198.51.100.1"}, nop); !IsNotFound(err) {
		t.Errorf("err = %v, want not found", err)
	}

	c, _ = newStub(t, "org", map[string][]route{path: {{body: map[string]any{}}}})
	if _, err := c.ServiceHistory(ctx, ServiceHistoryParams{Host: "198.51.100.1"}, nop); err == nil || !strings.Contains(err.Error(), "no result") {
		t.Errorf("err = %v, want a no-result error", err)
	}

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	c, s = newStub(t, "org", nil)
	if _, err := c.ServiceHistory(cancelled, ServiceHistoryParams{Host: "198.51.100.1"}, nop); !errors.Is(err, context.Canceled) || s.count() != 0 {
		t.Errorf("cancelled: err=%v calls=%d", err, s.count())
	}

	// The stub, like the API, spells the transport in upper case.
	for transport, want := range map[string]int{"tcp": 1, "udp": 0, "": 1} {
		c, _ = newStub(t, "org", map[string][]route{path: servicePage("", "80")})
		got := 0
		if _, err := c.ServiceHistory(ctx, ServiceHistoryParams{Host: "198.51.100.1", Transport: transport}, func(components.ServiceOnHostRange) error { got++; return nil }); err != nil || got != want {
			t.Errorf("transport %q: %d ranges, want %d (%v)", transport, got, want, err)
		}
	}

	for _, tr := range []string{"tcp", "UDP", "quic"} {
		if !validTransport(transportOf(tr)) {
			t.Errorf("%s should be a valid transport", tr)
		}
	}
}

func TestWebPropertyTimeline(t *testing.T) {
	var escaped string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		escaped = r.URL.EscapedPath()
		w.Header().Set("Content-Type", webTimeMedia)
		_ = json.NewEncoder(w).Encode(result(map[string]any{
			"scanned_to": day,
			"events":     []any{map[string]any{"resource": map[string]any{"event_time": day}}},
		}))
	}))
	t.Cleanup(srv.Close)
	c := New(Options{OrgID: "org", Token: "t", BaseURL: srv.URL, Timeout: 5 * time.Second, DisableRetry: true})

	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	to := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	tl, err := c.WebPropertyTimeline(context.Background(), "a.test:443", from, to)
	if err != nil || len(tl.Events) != 1 {
		t.Fatalf("timeline = %+v, %v", tl, err)
	}
	if !strings.Contains(escaped, "a.test") || !strings.HasSuffix(escaped, "/timeline") {
		t.Errorf("path = %q", escaped)
	}

	missing, _ := newStub(t, "org", nil)
	if _, err := missing.WebPropertyTimeline(context.Background(), "a.test:443", from, to); !IsNotFound(err) {
		t.Errorf("err = %v, want not found", err)
	}
	if _, err := c.WebPropertyTimeline(context.Background(), "", from, to); err == nil {
		t.Error("an empty ID must be rejected")
	}
}

func TestWebPropertyTimelineEmptyResult(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", webTimeMedia)
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(srv.Close)
	c := New(Options{OrgID: "o", Token: "t", BaseURL: srv.URL, Timeout: 5 * time.Second, DisableRetry: true})

	_, err := c.WebPropertyTimeline(context.Background(), "a.test:443", time.Now().Add(-time.Hour), time.Now())
	if err == nil || !strings.Contains(err.Error(), "no result") {
		t.Errorf("err = %v, want a no-result error", err)
	}
}

func TestRescanSendsEachTargetShape(t *testing.T) {
	scan := map[string]any{"tracked_scan_id": "s-1", "completed": false}
	for name, tc := range map[string]struct {
		target RescanTarget
		want   string
	}{
		"service": {RescanTarget{Host: "198.51.100.1", Port: 22, Protocol: "ssh", Transport: "tcp"},
			`{"target":{"service_id":{"ip":"198.51.100.1","port":22,"protocol":"ssh","transport_protocol":"tcp"}}}`},
		"web origin": {RescanTarget{Host: "a.test", Port: 443},
			`{"target":{"web_origin":{"hostname":"a.test","port":443}}}`},
	} {
		t.Run(name, func(t *testing.T) {
			c, s := newStub(t, "org", map[string][]route{"/v3/global/scans/rescan": ok(scan)})
			got, err := c.Rescan(context.Background(), tc.target)
			if err != nil || got.TrackedScanID == nil || *got.TrackedScanID != "s-1" {
				t.Fatalf("Rescan = %+v, %v", got, err)
			}
			if s.last().Method != http.MethodPost || s.last().Body != tc.want {
				t.Errorf("%s %s\nwant %s", s.last().Method, s.last().Body, tc.want)
			}
		})
	}
}

func TestRescanErrors(t *testing.T) {
	ctx := context.Background()
	target := RescanTarget{Host: "a.test", Port: 443}

	denied, _ := newStub(t, "org", map[string][]route{"/v3/global/scans/rescan": problem(403)})
	if _, err := denied.Rescan(ctx, target); !IsAuth(err) {
		t.Errorf("err = %v, want auth", err)
	}
	empty, _ := newStub(t, "org", map[string][]route{"/v3/global/scans/rescan": {{body: map[string]any{}}}})
	if _, err := empty.Rescan(ctx, target); err == nil || !strings.Contains(err.Error(), "no result") {
		t.Errorf("err = %v, want a no-result error", err)
	}
	if _, err := empty.Rescan(ctx, RescanTarget{}); err == nil {
		t.Error("an empty host must be rejected")
	}
}

func TestScanStatus(t *testing.T) {
	c, s := newStub(t, "org", map[string][]route{
		"/v3/global/scans/s-1": okAs(scanMedia, map[string]any{"tracked_scan_id": "s-1", "completed": true}),
		"/v3/global/scans/s-2": problem(404),
		"/v3/global/scans/s-3": okAs(scanMedia, nil),
	})
	ctx := context.Background()

	got, err := c.ScanStatus(ctx, " s-1 ")
	if err != nil || got.Completed == nil || !*got.Completed {
		t.Fatalf("ScanStatus = %+v, %v", got, err)
	}
	if s.last().Path != "/v3/global/scans/s-1" {
		t.Errorf("path = %s", s.last().Path)
	}
	if _, err := c.ScanStatus(ctx, "s-2"); !IsNotFound(err) {
		t.Errorf("err = %v, want not found", err)
	}
	if _, err := c.ScanStatus(ctx, "s-3"); err == nil || !strings.Contains(err.Error(), "no result") {
		t.Errorf("err = %v, want a no-result error", err)
	}
}

func TestHostRecordJARMHashesAreDistinct(t *testing.T) {
	rec := HostRecord{Services: []ServiceRecord{{JARM: "j1"}, {JARM: "j1"}, {JARM: ""}, {JARM: "j2"}}}
	got := rec.JARMHashes()
	if len(got) != 2 || got[0] != "j1" || got[1] != "j2" {
		t.Errorf("JARMHashes = %v", got)
	}
}

func TestSearchAggregateErrorPathsAreClassified(t *testing.T) {
	c, _ := newStub(t, "org", map[string][]route{"/v3/global/search/query": problem(403)})
	_, err := c.Search(context.Background(), SearchParams{Query: "x"}, "")
	if !IsAuth(err) || !strings.Contains(Explain(err), "denied") {
		t.Errorf("err = %v / %s", err, Explain(err))
	}
}

// transportOf keeps the test free of an import of the operations package for one
// conversion.
func transportOf(s string) operations.TransportProtocol {
	return operations.TransportProtocol(strings.ToLower(s))
}

func TestHostsBatchValidatesAndForwardsTheSnapshotTime(t *testing.T) {
	c, s := newStub(t, "org", map[string][]route{
		"/v3/global/asset/host": okAs(hostMedia, []any{map[string]any{"resource": map[string]any{"ip": "198.51.100.1"}}}),
	})
	ctx := context.Background()

	if got, err := c.HostsBatch(ctx, nil, nil); got != nil || err != nil || s.count() != 0 {
		t.Errorf("an empty batch should be a no-op: %v %v calls=%d", got, err, s.count())
	}
	if _, err := c.HostsBatch(ctx, make([]string, MaxBatchSize+1), nil); err == nil || s.count() != 0 {
		t.Errorf("an oversize batch must be rejected locally: %v", err)
	}

	at := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	if _, err := c.HostsBatch(ctx, []string{"198.51.100.1"}, &at); err != nil {
		t.Fatalf("HostsBatch: %v", err)
	}
	if !strings.Contains(s.last().Body, `"at_time":"2026-03-04T05:06:07Z"`) {
		t.Errorf("body = %s", s.last().Body)
	}

	failing, _ := newStub(t, "org", nil)
	if _, err := failing.HostsBatch(ctx, []string{"198.51.100.1"}, nil); !IsNotFound(err) {
		t.Errorf("err = %v, want not found", err)
	}
}

func TestHostsEachChunksStopsAndCancels(t *testing.T) {
	ids := make([]string, MaxBatchSize+5)
	for i := range ids {
		ids[i] = "198.51.100.1"
	}
	c, s := newStub(t, "org", map[string][]route{
		"/v3/global/asset/host": okAs(hostMedia, []any{map[string]any{"resource": map[string]any{"ip": "198.51.100.1"}}}),
	})
	ctx := context.Background()

	var n int
	found, missing, err := c.HostsEach(ctx, ids, nil, func(components.Host) error { n++; return nil })
	if err != nil || s.count() != 2 || found != 2 || missing != len(ids)-2 || n != 2 {
		t.Errorf("found=%d missing=%d calls=%d n=%d err=%v", found, missing, s.count(), n, err)
	}

	stop := errors.New("stop")
	if _, _, err := c.HostsEach(ctx, ids, nil, func(components.Host) error { return stop }); !errors.Is(err, stop) {
		t.Errorf("err = %v, want the callback's error", err)
	}

	failing, _ := newStub(t, "org", nil)
	if _, _, err := failing.HostsEach(ctx, ids, nil, func(components.Host) error { return nil }); !IsNotFound(err) {
		t.Errorf("err = %v, want the batch error", err)
	}

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, _, err := c.HostsEach(cancelled, ids, nil, func(components.Host) error { return nil }); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want cancellation", err)
	}
}

func TestCertObservationsFailureModes(t *testing.T) {
	fp := strings.Repeat("ab", 32)
	path := "/v3/threat-hunting/certificate/" + fp + "/observations/hosts"
	ctx := context.Background()
	nop := func(components.HostObservationRange) error { return nil }
	p := CertObservationParams{Fingerprint: fp}

	denied, _ := newStub(t, "org", map[string][]route{path: problem(403)})
	if _, _, err := denied.CertObservations(ctx, p, nop); !IsAuth(err) {
		t.Errorf("err = %v, want auth", err)
	}

	empty, _ := newStub(t, "org", map[string][]route{path: {{body: map[string]any{}}}})
	if _, _, err := empty.CertObservations(ctx, p, nop); err == nil || !strings.Contains(err.Error(), "no result") {
		t.Errorf("err = %v, want a no-result error", err)
	}

	stop := errors.New("stop")
	one, _ := newStub(t, "org", map[string][]route{path: ok(observationPage([]string{"198.51.100.1"}, "", 1))})
	if _, _, err := one.CertObservations(ctx, p, func(components.HostObservationRange) error { return stop }); !errors.Is(err, stop) {
		t.Errorf("err = %v, want the callback's error", err)
	}

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, _, err := one.CertObservations(cancelled, p, nop); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want cancellation", err)
	}
	if _, _, err := one.CertObservations(ctx, CertObservationParams{Fingerprint: "bad"}, nop); err == nil {
		t.Error("a malformed fingerprint must be rejected")
	}
}

func TestCertObservationsSendsEveryFilter(t *testing.T) {
	fp := strings.Repeat("ab", 32)
	c, s := newStub(t, "org", map[string][]route{
		"/v3/threat-hunting/certificate/" + fp + "/observations/hosts": ok(observationPage([]string{"198.51.100.1"}, "", 1)),
	})
	_, _, err := c.CertObservations(context.Background(), CertObservationParams{
		Fingerprint: fp, Port: 443, Protocol: "tcp", PageSize: 5000,
		Start: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), End: time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC),
	}, func(components.HostObservationRange) error { return nil })
	if err != nil {
		t.Fatalf("CertObservations: %v", err)
	}
	q := s.last().Query
	for k, v := range map[string]string{
		"port": "443", "protocol": "tcp", "page_size": "100",
		"start_time": "2026-01-01T00:00:00Z", "end_time": "2026-02-01T00:00:00Z",
	} {
		if q.Get(k) != v {
			t.Errorf("%s = %q, want %q (page size is capped at the documented maximum)", k, q.Get(k), v)
		}
	}
}

func TestTimelineErrors(t *testing.T) {
	ctx := context.Background()
	from, to := time.Now().Add(-time.Hour), time.Now()

	c, _ := newStub(t, "org", nil)
	if _, err := c.Timeline(ctx, "", from, to); err == nil {
		t.Error("an empty host must be rejected")
	}
	if _, err := c.Timeline(ctx, "198.51.100.1", to, from); err == nil {
		t.Error("a reversed window must be rejected")
	}
	if _, err := c.Timeline(ctx, "198.51.100.1", from, to); !IsNotFound(err) {
		t.Errorf("err = %v, want not found", err)
	}

	empty, _ := newStub(t, "org", map[string][]route{
		"/v3/global/asset/host/198.51.100.1/timeline": {{media: "application/vnd.censys.api.v3.host_timeline_event.v1+json", body: map[string]any{}}},
	})
	if _, err := empty.Timeline(ctx, "198.51.100.1", from, to); err == nil || !strings.Contains(err.Error(), "no result") {
		t.Errorf("err = %v, want a no-result error", err)
	}
}

func TestSearchEachStopsAndReportsErrors(t *testing.T) {
	path := "/v3/global/search/query"
	page := func(next string) route {
		body := map[string]any{"total_hits": 2, "hits": []any{}}
		if next != "" {
			body["next_page_token"] = next
		}
		return route{body: result(body)}
	}
	ctx := context.Background()

	c, s := newStub(t, "org", map[string][]route{path: {page("p2"), page("p3"), page("")}})
	var n int
	if err := c.SearchEach(ctx, SearchParams{Query: "x"}, 2, func(SearchPage) error { n++; return nil }); err != nil || n != 2 || s.count() != 2 {
		t.Errorf("maxPages: n=%d calls=%d err=%v", n, s.count(), err)
	}

	stop := errors.New("stop")
	c, _ = newStub(t, "org", map[string][]route{path: {page("p2"), page("")}})
	if err := c.SearchEach(ctx, SearchParams{Query: "x"}, 0, func(SearchPage) error { return stop }); !errors.Is(err, stop) {
		t.Errorf("err = %v, want the callback's error", err)
	}

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := c.SearchEach(cancelled, SearchParams{Query: "x"}, 0, func(SearchPage) error { return nil }); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want cancellation", err)
	}

	empty, _ := newStub(t, "org", map[string][]route{path: {{body: map[string]any{}}}})
	if _, err := empty.Search(ctx, SearchParams{Query: "x"}, ""); err == nil || !strings.Contains(err.Error(), "no result") {
		t.Errorf("err = %v, want a no-result error", err)
	}
	if _, err := empty.Search(ctx, SearchParams{}, ""); !errors.Is(err, ErrEmptyQuery) {
		t.Errorf("err = %v, want ErrEmptyQuery", err)
	}
}

func TestSearchSendsFieldsPageSizeAndToken(t *testing.T) {
	c, s := newStub(t, "org", map[string][]route{
		"/v3/global/search/query": ok(map[string]any{"total_hits": 0, "hits": []any{}}),
	})
	ctx := context.Background()

	if _, err := c.Search(ctx, SearchParams{Query: "x", PageSize: 7}, "tok"); err != nil {
		t.Fatalf("Search: %v", err)
	}
	var body map[string]any
	if err := json.Unmarshal([]byte(s.last().Body), &body); err != nil {
		t.Fatal(err)
	}
	if body["page_size"] != float64(7) || body["page_token"] != "tok" || body["fields"] == nil {
		t.Errorf("body = %v; the default field set should be requested", body)
	}

	if _, err := c.Search(ctx, SearchParams{Query: "x", AllFields: true}, ""); err != nil {
		t.Fatalf("Search: %v", err)
	}
	body = nil
	_ = json.Unmarshal([]byte(s.last().Body), &body)
	if _, present := body["fields"]; present {
		t.Errorf("AllFields must not send a field list: %v", body)
	}
}

func TestJoinProblem(t *testing.T) {
	for _, tc := range []struct{ title, detail, want string }{
		{"Denied", "no token", "Denied: no token"},
		{"", "only detail", "only detail"},
		{"only title", "", "only title"},
	} {
		if got := joinProblem(tc.title, tc.detail); got != tc.want {
			t.Errorf("joinProblem(%q, %q) = %q, want %q", tc.title, tc.detail, got, tc.want)
		}
	}
}

func TestOrgDetailsAndMembers(t *testing.T) {
	ctx := context.Background()
	c, s := newStub(t, "org-1", map[string][]route{
		"/v3/accounts/organizations/org-1": ok(map[string]any{"uid": "org-1", "name": "Acme"}),
		"/v3/accounts/organizations/org-1/members": {
			{body: result(map[string]any{"members": []any{map[string]any{"uid": "u1", "email": "a@x.test"}},
				"pagination": map[string]any{"page_size": 1, "next_page_token": "n2"}})},
			{body: result(map[string]any{"members": []any{map[string]any{"uid": "u2", "email": "b@x.test"}},
				"pagination": map[string]any{"page_size": 1}})},
		},
	})

	org, err := c.OrgDetails(ctx)
	if err != nil || org.Name != "Acme" {
		t.Fatalf("OrgDetails = %+v, %v", org, err)
	}
	if q := s.last().Query; q.Get("include_modules") != "true" || q.Get("include_member_counts") != "true" {
		t.Errorf("query = %v", q)
	}

	var emails []string
	pages, err := c.Members(ctx, func(m components.OrganizationMember) error { emails = append(emails, m.Email); return nil })
	if err != nil || pages != 2 || strings.Join(emails, ",") != "a@x.test,b@x.test" {
		t.Errorf("pages=%d emails=%v err=%v", pages, emails, err)
	}
	if s.calls[len(s.calls)-1].Query.Get("page_token") != "n2" {
		t.Error("the continuation token was not passed on")
	}

	stop := errors.New("stop")
	again, _ := newStub(t, "org-1", map[string][]route{
		"/v3/accounts/organizations/org-1/members": ok(map[string]any{"members": []any{map[string]any{"uid": "u"}}, "pagination": map[string]any{"page_size": 1}}),
	})
	if _, err := again.Members(ctx, func(components.OrganizationMember) error { return stop }); !errors.Is(err, stop) {
		t.Errorf("err = %v, want the callback's error", err)
	}
}

func TestOrgCallsNeedAnOrganization(t *testing.T) {
	c, _ := newStub(t, "", nil)
	if _, err := c.OrgDetails(context.Background()); !errors.Is(err, ErrNoOrganization) {
		t.Errorf("OrgDetails err = %v", err)
	}
	if _, err := c.Members(context.Background(), nil); !errors.Is(err, ErrNoOrganization) {
		t.Errorf("Members err = %v", err)
	}
}

func TestOrgAccountErrorPaths(t *testing.T) {
	ctx := context.Background()
	denied, _ := newStub(t, "org-1", nil)
	if _, err := denied.OrgDetails(ctx); !IsNotFound(err) {
		t.Errorf("OrgDetails err = %v", err)
	}
	if _, err := denied.Members(ctx, func(components.OrganizationMember) error { return nil }); !IsNotFound(err) {
		t.Errorf("Members err = %v", err)
	}
	empty, _ := newStub(t, "org-1", map[string][]route{
		"/v3/accounts/organizations/org-1":         {{body: map[string]any{}}},
		"/v3/accounts/organizations/org-1/members": {{body: map[string]any{}}},
	})
	if _, err := empty.OrgDetails(ctx); err == nil || !strings.Contains(err.Error(), "no result") {
		t.Errorf("OrgDetails err = %v", err)
	}
	if _, err := empty.Members(ctx, func(components.OrganizationMember) error { return nil }); err == nil || !strings.Contains(err.Error(), "no result") {
		t.Errorf("Members err = %v", err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := empty.Members(cancelled, func(components.OrganizationMember) error { return nil }); !errors.Is(err, context.Canceled) {
		t.Errorf("Members err = %v", err)
	}
}

func TestCreditUsageUsesTheUserEndpointWithoutAnOrganization(t *testing.T) {
	report := map[string]any{
		"total_consumed": 3, "transaction_count": 1, "credits_consumed_by_source": map[string]any{"api": 3, "ui": 0},
		"start_time": day, "end_time": day, "periods": []any{},
	}
	c, s := newStub(t, "", map[string][]route{"/v3/accounts/users/credits/usage": ok(report)})
	usage, err := c.CreditUsage(context.Background(), 7)
	if err != nil || usage.TotalConsumed != 3 {
		t.Fatalf("usage = %+v, %v", usage, err)
	}
	if s.last().Query.Get("granularity") != "daily" || s.last().Query.Get("start_date") == "" {
		t.Errorf("query = %v", s.last().Query)
	}

	denied, _ := newStub(t, "", nil)
	if _, err := denied.CreditUsage(context.Background(), 7); !IsNotFound(err) {
		t.Errorf("err = %v", err)
	}
	empty, _ := newStub(t, "", map[string][]route{"/v3/accounts/users/credits/usage": {{body: map[string]any{}}}})
	if _, err := empty.CreditUsage(context.Background(), 7); err == nil {
		t.Error("an empty result must be an error")
	}
}
