package ui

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
	"time"

	"github.com/mar0ls/censys_go/internal/censysx"
	"github.com/mar0ls/censys_go/internal/config"
	"github.com/mar0ls/censys_go/internal/render"
)

const (
	hostMedia    = "application/vnd.censys.api.v3.host.v1+json"
	certMedia    = "application/vnd.censys.api.v3.certificate.v1+json"
	enrichMedia  = "application/vnd.censys.api.v3.host-enrichment.v1+json"
	timelineType = "application/vnd.censys.api.v3.host_timeline_event.v1+json"
	fingerprint  = "abababababababababababababababababababababababababababababababab"
	day          = "2026-02-01T00:00:00Z"
)

// reply is one canned response; status 0 means 200.
type reply struct {
	status int
	media  string
	body   any
}

func result(v any) map[string]any { return map[string]any{"result": v} }

func hostResource(ip string) map[string]any {
	return map[string]any{
		"ip":       ip,
		"services": []any{map[string]any{"port": 443, "cert": map[string]any{"fingerprint_sha256": fingerprint}, "jarm": map[string]any{"fingerprint": "jj"}}},
	}
}

// newUI wires a UI to a stub API and to scripted input, returning the two
// output streams so tests can assert on results and messages separately.
func newUI(t *testing.T, input string, routes map[string]reply) (*UI, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rt, found := routes[r.URL.Path]
		if !found {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{"status": 404, "title": "Not Found"})
			return
		}
		if rt.media == "" {
			rt.media = "application/json"
		}
		w.Header().Set("Content-Type", rt.media)
		if rt.status != 0 {
			w.WriteHeader(rt.status)
		}
		_ = json.NewEncoder(w).Encode(rt.body)
	}))
	t.Cleanup(srv.Close)

	var out, msg bytes.Buffer
	client := censysx.New(censysx.Options{OrgID: "org", Token: "tok", BaseURL: srv.URL, Timeout: 5 * time.Second, DisableRetry: true})
	return New(Options{
		Client: client, Format: render.NDJSON,
		In: strings.NewReader(input), Out: &out, Msg: &msg,
	}), &out, &msg
}

func TestNewFillsDefaults(t *testing.T) {
	u := New(Options{})
	if u.format != render.NDJSON || u.in == nil || u.out == nil || u.msg == nil {
		t.Errorf("defaults not applied: %+v", u)
	}
}

func TestPrompts(t *testing.T) {
	t.Run("ask trims and reports prompt on the message stream", func(t *testing.T) {
		u, out, msg := newUI(t, "  hello  \n", nil)
		got, err := u.ask("name: ")
		if err != nil || got != "hello" {
			t.Fatalf("ask = %q, %v", got, err)
		}
		if out.Len() != 0 || msg.String() != "name: " {
			t.Errorf("out=%q msg=%q; the prompt belongs on the message stream only", out.String(), msg.String())
		}
	})

	t.Run("ask accepts a final line without a newline", func(t *testing.T) {
		u, _, _ := newUI(t, "last", nil)
		if got, err := u.ask(""); err != nil || got != "last" {
			t.Errorf("ask = %q, %v", got, err)
		}
	})

	t.Run("ask fails at end of input", func(t *testing.T) {
		u, _, _ := newUI(t, "", nil)
		if _, err := u.ask(""); err == nil {
			t.Error("want an error once the input is exhausted")
		}
	})

	t.Run("askDefault", func(t *testing.T) {
		u, _, msg := newUI(t, "\nvalue\n", nil)
		if got, _ := u.askDefault("x", "dflt"); got != "dflt" {
			t.Errorf("bare Enter = %q, want the default", got)
		}
		if got, _ := u.askDefault("x", "dflt"); got != "value" {
			t.Errorf("typed = %q", got)
		}
		if !strings.Contains(msg.String(), "x [dflt]: ") {
			t.Errorf("prompt = %q", msg.String())
		}
		if _, err := u.askDefault("x", "d"); err == nil {
			t.Error("exhausted input must be an error")
		}
	})

	t.Run("askRequired", func(t *testing.T) {
		u, _, _ := newUI(t, "\nok\n", nil)
		if _, err := u.askRequired("p"); err == nil || !strings.Contains(err.Error(), "empty") {
			t.Errorf("err = %v, want an empty-value error", err)
		}
		if got, err := u.askRequired("p"); err != nil || got != "ok" {
			t.Errorf("got %q, %v", got, err)
		}
		if _, err := u.askRequired("p"); err == nil {
			t.Error("exhausted input must be an error")
		}
	})

	t.Run("confirm", func(t *testing.T) {
		u, _, msg := newUI(t, "y\nYES\nn\nmaybe\n\n\n", nil)
		for i, want := range []bool{true, true, false, false} {
			if got, err := u.confirm("go?", false); err != nil || got != want {
				t.Errorf("answer %d = %v, %v; want %v", i, got, err, want)
			}
		}
		if got, _ := u.confirm("go?", true); !got {
			t.Error("a bare Enter should take the default of true")
		}
		if got, _ := u.confirm("go?", false); got {
			t.Error("a bare Enter should take the default of false")
		}
		if !strings.Contains(msg.String(), "[Y/n]") || !strings.Contains(msg.String(), "[y/N]") {
			t.Errorf("hints missing from %q", msg.String())
		}
		if _, err := u.confirm("go?", false); err == nil {
			t.Error("exhausted input must be an error")
		}
	})

	t.Run("askInt", func(t *testing.T) {
		u, _, _ := newUI(t, "\n7\nabc\n0\n-3\n", nil)
		for i, want := range []int{30, 7} {
			if got, err := u.askInt("days", 30); err != nil || got != want {
				t.Errorf("answer %d = %d, %v; want %d", i, got, err, want)
			}
		}
		for _, want := range []string{"not a number", "must be positive", "must be positive"} {
			if _, err := u.askInt("days", 30); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("err = %v, want %q", err, want)
			}
		}
		if _, err := u.askInt("days", 30); err == nil {
			t.Error("exhausted input must be an error")
		}
	})
}

func TestStatusHelpersUseTheirPrefixes(t *testing.T) {
	u, out, msg := newUI(t, "", nil)
	u.infof("a %d", 1)
	u.okf("b")
	u.warnf("c")
	u.errorf("d")
	for _, want := range []string{"[**] a 1", "[OK] b", "[Warning] c", "[Error] d"} {
		if !strings.Contains(msg.String(), want) {
			t.Errorf("messages missing %q:\n%s", want, msg.String())
		}
	}
	if out.Len() != 0 {
		t.Errorf("status text leaked into results: %q", out.String())
	}
	if err := (nopCloser{}).Close(); err != nil {
		t.Errorf("Close = %v", err)
	}
}

func TestCredentialPath(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	if got := credentialPath(); !strings.HasSuffix(got, config.FileName) {
		t.Errorf("credentialPath = %q", got)
	}
}

func TestCreditsPrintsBalanceAndUsage(t *testing.T) {
	u, _, msg := newUI(t, "", map[string]reply{
		"/v3/accounts/organizations/org/credits": {body: result(map[string]any{
			"balance": 500, "uid": "u", "auto_replenish_config": map[string]any{},
			"credit_expirations": []any{map[string]any{"balance": 1, "initial_balance": 1, "expires_at": "2026-09-01T00:00:00Z"}},
		})},
		"/v3/accounts/organizations/org/credits/usage": {body: result(map[string]any{
			"total_consumed": 12, "transaction_count": 3,
			"credits_consumed_by_source": map[string]any{"api": 10, "ui": 2},
			"start_time":                 day, "end_time": day,
			"periods": []any{
				map[string]any{"credits_consumed": 12, "start_date": day, "end_date": day, "transaction_count": 3},
				map[string]any{"credits_consumed": 0, "start_date": "2026-02-02T00:00:00Z", "end_date": day},
			},
		})},
	})
	if err := u.credits(context.Background()); err != nil {
		t.Fatalf("credits: %v", err)
	}
	for _, want := range []string{"Balance : 500", "Expires : 2026-09-01", "12 credits over 3 transactions", "10 / 2", "2026-02-01  12 credits"} {
		if !strings.Contains(msg.String(), want) {
			t.Errorf("output missing %q:\n%s", want, msg.String())
		}
	}
	if strings.Contains(msg.String(), "2026-02-02") {
		t.Error("an idle day should not be listed")
	}
}

func TestCreditsToleratesAMissingUsageReport(t *testing.T) {
	u, _, msg := newUI(t, "", map[string]reply{
		"/v3/accounts/organizations/org/credits": {body: result(map[string]any{"balance": 5, "uid": "u", "auto_replenish_config": map[string]any{}})},
	})
	if err := u.credits(context.Background()); err != nil {
		t.Fatalf("credits: %v", err)
	}
	if !strings.Contains(msg.String(), "usage report unavailable") {
		t.Errorf("no warning:\n%s", msg.String())
	}

	failing, _, _ := newUI(t, "", nil)
	if err := failing.credits(context.Background()); err == nil {
		t.Error("a failing balance lookup must be an error")
	}
}

func TestSearchWritesHostsAndHandlesZeroPages(t *testing.T) {
	routes := map[string]reply{"/v3/global/search/query": {body: result(map[string]any{
		"total_hits": 1,
		"hits":       []any{map[string]any{"host_v1": map[string]any{"resource": hostResource("198.51.100.1")}}},
	})}}

	u, out, msg := newUI(t, "host.services.port=443\n0\n", routes)
	if err := u.search(context.Background()); err != nil {
		t.Fatalf("search: %v", err)
	}
	if !strings.Contains(out.String(), "198.51.100.1") {
		t.Errorf("result missing:\n%s", out.String())
	}
	for _, want := range []string{"Example queries", "1 results written", "Pivot material: 1 unique IPs, 1 certificates, 1 JARM fingerprints"} {
		if !strings.Contains(msg.String(), want) {
			t.Errorf("messages missing %q:\n%s", want, msg.String())
		}
	}
}

func TestSearchReportsNoResultsAndBadInput(t *testing.T) {
	empty := map[string]reply{"/v3/global/search/query": {body: result(map[string]any{"total_hits": 0, "hits": []any{}})}}
	u, _, msg := newUI(t, "q\n1\n", empty)
	if err := u.search(context.Background()); err != nil || !strings.Contains(msg.String(), "no results") {
		t.Errorf("err=%v msg=%s", err, msg.String())
	}

	if err := mustUI(t, "", nil).search(context.Background()); err == nil {
		t.Error("no query must be an error")
	}
	if err := mustUI(t, "q\nabc\n", nil).search(context.Background()); err == nil {
		t.Error("a non-numeric page count must be an error")
	}
	if err := mustUI(t, "q\n1\n", nil).search(context.Background()); err == nil {
		t.Error("an API failure must be returned")
	}
}

func mustUI(t *testing.T, input string, routes map[string]reply) *UI {
	t.Helper()
	u, _, _ := newUI(t, input, routes)
	return u
}

func TestOfferPivotsWithNothingToPivotOn(t *testing.T) {
	u, _, msg := newUI(t, "", nil)
	if err := u.offerPivots(context.Background(), []censysx.HostRecord{{}}); err != nil {
		t.Fatalf("offerPivots: %v", err)
	}
	if !strings.Contains(msg.String(), "0 unique IPs, 0 certificates, 0 JARM") {
		t.Errorf("summary missing:\n%s", msg.String())
	}
}

func TestPivotQueryUsesExactMatch(t *testing.T) {
	var query string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Query string `json:"query"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		query = body.Query
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(result(map[string]any{"total_hits": 0, "hits": []any{}}))
	}))
	t.Cleanup(srv.Close)

	u := New(Options{
		Client: censysx.New(censysx.Options{OrgID: "o", Token: "t", BaseURL: srv.URL, DisableRetry: true}),
		In:     strings.NewReader(""), Out: &bytes.Buffer{}, Msg: &bytes.Buffer{},
	})
	// With no terminal the selector gives up, which is a clean "no choice".
	if err := u.pivotQuery(context.Background(), certFingerprintField, []string{"x"}); err != nil {
		t.Errorf("pivotQuery = %v, want nil when nothing is chosen", err)
	}
	if query != "" {
		t.Errorf("no query should run without a choice, ran %q", query)
	}
}

func TestHost(t *testing.T) {
	routes := map[string]reply{"/v3/global/asset/host/198.51.100.1": {media: hostMedia, body: result(map[string]any{"resource": hostResource("198.51.100.1")})}}
	u, out, _ := newUI(t, "198.51.100.1\n", routes)
	if err := u.host(context.Background()); err != nil || !strings.Contains(out.String(), "198.51.100.1") {
		t.Errorf("host: %v\n%s", err, out.String())
	}
	if err := mustUI(t, "", routes).host(context.Background()); err == nil {
		t.Error("no address must be an error")
	}
	if err := mustUI(t, "198.51.100.9\n", routes).host(context.Background()); !censysx.IsNotFound(err) {
		t.Errorf("err = %v, want not found", err)
	}
}

func TestBulkFetchConfirmsThenStreams(t *testing.T) {
	routes := map[string]reply{
		"/v3/global/search/query": {body: result(map[string]any{"total_hits": 2, "hits": []any{
			map[string]any{"host_v1": map[string]any{"resource": hostResource("198.51.100.1")}},
			map[string]any{"host_v1": map[string]any{"resource": map[string]any{"ip": "198.51.100.2"}}},
		}})},
		"/v3/global/asset/host": {media: hostMedia, body: result([]any{})},
	}

	u, out, msg := newUI(t, "y\n", routes)
	if err := u.bulkFetch(context.Background(), []string{"198.51.100.1", "198.51.100.2", "198.51.100.3"}); err != nil {
		t.Fatalf("bulkFetch: %v", err)
	}
	if strings.Count(out.String(), "\n") != 2 {
		t.Errorf("want two records:\n%s", out.String())
	}
	for _, want := range []string{"3 hosts to fetch for 1 credit(s)", "2 hosts written, 1 left out", "1 of 2 have no scanned services"} {
		if !strings.Contains(msg.String(), want) {
			t.Errorf("messages missing %q:\n%s", want, msg.String())
		}
	}

	declined, out, msg := newUI(t, "n\n", routes)
	if err := declined.bulkFetch(context.Background(), []string{"198.51.100.1"}); err != nil {
		t.Fatalf("declined: %v", err)
	}
	if out.Len() != 0 || !strings.Contains(msg.String(), "cancelled") {
		t.Errorf("declining must fetch nothing: out=%q msg=%q", out.String(), msg.String())
	}

	if err := mustUI(t, "y\n", nil).bulkFetch(context.Background(), []string{"198.51.100.1"}); err == nil {
		t.Error("an API failure must be returned")
	}

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	interrupted, _, msg := newUI(t, "y\n", routes)
	if err := interrupted.bulkFetch(cancelled, []string{"198.51.100.1"}); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want cancellation", err)
	}
	if !strings.Contains(msg.String(), "interrupted") {
		t.Errorf("no interrupt notice:\n%s", msg.String())
	}
}

func TestBulkWithoutATerminalReturnsToTheMenu(t *testing.T) {
	if err := mustUI(t, "", nil).bulk(context.Background()); err != nil {
		t.Errorf("bulk = %v, want nil when the selector cannot run", err)
	}
}

func TestCertHostsThenDeclineFullRecords(t *testing.T) {
	routes := map[string]reply{"/v3/threat-hunting/certificate/" + fingerprint + "/observations/hosts": {body: result(map[string]any{
		"total_results": 2,
		"ranges": []any{
			map[string]any{"ip": "198.51.100.1", "port": 443, "protocols": []string{"HTTP"}, "transport_protocol": "tcp", "start_time": day, "end_time": day},
			map[string]any{"ip": "198.51.100.1", "port": 8443, "protocols": []string{"HTTP"}, "transport_protocol": "tcp", "start_time": day, "end_time": day},
		},
	})}}

	u, out, msg := newUI(t, fingerprint+"\n\n\nn\n", routes)
	if err := u.certHosts(context.Background()); err != nil {
		t.Fatalf("certHosts: %v", err)
	}
	if strings.Count(out.String(), "\n") != 2 {
		t.Errorf("want two ranges:\n%s", out.String())
	}
	if !strings.Contains(msg.String(), "2 ranges across 1 unique hosts") {
		t.Errorf("summary missing:\n%s", msg.String())
	}

	for name, input := range map[string]string{
		"no fingerprint": "",
		"bad window":     fingerprint + "\nx\n",
		"bad pages":      fingerprint + "\n\nx\n",
	} {
		if err := mustUI(t, input, routes).certHosts(context.Background()); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	if err := mustUI(t, fingerprint+"\n\n\n", nil).certHosts(context.Background()); err == nil {
		t.Error("an API failure must be returned")
	}
}

func TestCertHostsAcceptsFetchingFullRecords(t *testing.T) {
	routes := map[string]reply{
		"/v3/threat-hunting/certificate/" + fingerprint + "/observations/hosts": {body: result(map[string]any{
			"total_results": 1,
			"ranges":        []any{map[string]any{"ip": "198.51.100.1", "port": 443, "protocols": []string{"HTTP"}, "transport_protocol": "tcp", "start_time": day, "end_time": day}},
		})},
		"/v3/global/asset/host": {media: hostMedia, body: result([]any{map[string]any{"resource": hostResource("198.51.100.1")}})},
	}
	u, out, msg := newUI(t, fingerprint+"\n\n\ny\ny\n", routes)
	if err := u.certHosts(context.Background()); err != nil {
		t.Fatalf("certHosts: %v", err)
	}
	if !strings.Contains(out.String(), `"services"`) || !strings.Contains(msg.String(), "1 hosts written") {
		t.Errorf("full record not fetched:\nout=%s\nmsg=%s", out.String(), msg.String())
	}
}

func TestTimeline(t *testing.T) {
	routes := map[string]reply{"/v3/global/asset/host/198.51.100.1/timeline": {media: timelineType, body: result(map[string]any{
		"scanned_to": day,
		"events":     []any{map[string]any{"resource": map[string]any{"event_time": day, "service_scanned": map[string]any{}}}},
	})}}
	u, out, msg := newUI(t, "198.51.100.1\n7\n", routes)
	if err := u.timeline(context.Background()); err != nil {
		t.Fatalf("timeline: %v", err)
	}
	if !strings.Contains(out.String(), "service_scanned") || !strings.Contains(msg.String(), "1 events in the last 7 days") {
		t.Errorf("out=%s\nmsg=%s", out.String(), msg.String())
	}
	if err := mustUI(t, "", routes).timeline(context.Background()); err == nil {
		t.Error("no host must be an error")
	}
	if err := mustUI(t, "198.51.100.1\nx\n", routes).timeline(context.Background()); err == nil {
		t.Error("a bad window must be an error")
	}
	if err := mustUI(t, "198.51.100.9\n7\n", routes).timeline(context.Background()); err == nil {
		t.Error("an API failure must be returned")
	}
}

func TestAggregate(t *testing.T) {
	routes := map[string]reply{"/v3/global/search/aggregate": {body: result(map[string]any{
		"total_count": 9, "other_count": 4,
		"buckets": []any{map[string]any{"key": "PL", "count": 5}},
	})}}
	u, out, msg := newUI(t, "q\n\n\n", routes)
	if err := u.aggregate(context.Background()); err != nil {
		t.Fatalf("aggregate: %v", err)
	}
	if !strings.Contains(out.String(), `"key":"PL"`) || !strings.Contains(out.String(), "host.services.port") {
		t.Errorf("out = %s", out.String())
	}
	for _, want := range []string{"1 buckets over 9 matches", "4 matches fell outside"} {
		if !strings.Contains(msg.String(), want) {
			t.Errorf("messages missing %q:\n%s", want, msg.String())
		}
	}
	for name, input := range map[string]string{"no query": "", "no field": "q\n", "bad buckets": "q\n\nx\n"} {
		if err := mustUI(t, input, routes).aggregate(context.Background()); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	if err := mustUI(t, "q\n\n\n", nil).aggregate(context.Background()); err == nil {
		t.Error("an API failure must be returned")
	}
}

func TestCertificate(t *testing.T) {
	routes := map[string]reply{"/v3/global/asset/certificate/" + fingerprint: {media: certMedia, body: result(map[string]any{
		"resource": map[string]any{"fingerprint_sha256": fingerprint},
	})}}
	u, out, _ := newUI(t, fingerprint+"\n", routes)
	if err := u.certificate(context.Background()); err != nil || !strings.Contains(out.String(), fingerprint) {
		t.Errorf("certificate: %v\n%s", err, out.String())
	}
	if err := mustUI(t, "", routes).certificate(context.Background()); err == nil {
		t.Error("no fingerprint must be an error")
	}
	if err := mustUI(t, "short\n", routes).certificate(context.Background()); err == nil {
		t.Error("a malformed fingerprint must be an error")
	}
}

func TestEnrich(t *testing.T) {
	routes := map[string]reply{"/v3/global/asset/enrichment/host/198.51.100.1": {media: enrichMedia, body: result(map[string]any{
		"resource": map[string]any{"ip": "198.51.100.1", "labels": []any{map[string]any{"value": "c2"}}},
	})}}
	u, out, _ := newUI(t, "198.51.100.1\n", routes)
	if err := u.enrich(context.Background()); err != nil || !strings.Contains(out.String(), `"c2"`) {
		t.Errorf("enrich: %v\n%s", err, out.String())
	}
	if err := mustUI(t, "", routes).enrich(context.Background()); err == nil {
		t.Error("no address must be an error")
	}
	if err := mustUI(t, "198.51.100.9\n", routes).enrich(context.Background()); !censysx.IsNotFound(err) {
		t.Errorf("err = %v, want not found", err)
	}
}

func TestServiceHistory(t *testing.T) {
	routes := map[string]reply{"/v3/global/asset/host/198.51.100.1/observations/services": {body: result(map[string]any{
		"ranges": []any{map[string]any{"ip": "198.51.100.1", "port": "443", "protocol": "HTTP", "transport_protocol": "tcp", "start_time": day, "end_time": day}},
	})}}
	u, out, msg := newUI(t, "198.51.100.1\n14\n", routes)
	if err := u.serviceHistory(context.Background()); err != nil {
		t.Fatalf("serviceHistory: %v", err)
	}
	if !strings.Contains(out.String(), `"port":"443"`) || !strings.Contains(msg.String(), "1 service ranges in the last 14 days") {
		t.Errorf("out=%s\nmsg=%s", out.String(), msg.String())
	}
	for name, input := range map[string]string{"no host": "", "bad window": "198.51.100.1\nx\n"} {
		if err := mustUI(t, input, routes).serviceHistory(context.Background()); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	if err := mustUI(t, "198.51.100.9\n14\n", routes).serviceHistory(context.Background()); !censysx.IsNotFound(err) {
		t.Errorf("err = %v, want not found", err)
	}
}

func TestDNS(t *testing.T) {
	routes := map[string]reply{"/v3/global/dns/resolutions/a.test/bounds": {body: result(map[string]any{
		"name": "a.test", "total_records": 1,
		"records": []any{map[string]any{"record_type": "A", "ip": "198.51.100.1", "first_seen": day, "last_seen": day}},
	})}}
	u, out, msg := newUI(t, "a.test\n", routes)
	if err := u.dns(context.Background()); err != nil {
		t.Fatalf("dns: %v", err)
	}
	if !strings.Contains(out.String(), "198.51.100.1") || !strings.Contains(msg.String(), "1 records shown (1 reported)") {
		t.Errorf("out=%s\nmsg=%s", out.String(), msg.String())
	}
	if err := mustUI(t, "", routes).dns(context.Background()); err == nil {
		t.Error("no target must be an error")
	}
	if err := mustUI(t, "b.test\n", routes).dns(context.Background()); !censysx.IsNotFound(err) {
		t.Errorf("err = %v, want not found", err)
	}
}

func TestMenuStepsThatNeedATerminalReturnCleanly(t *testing.T) {
	u := mustUI(t, "", nil)
	if err := u.chooseFormat(context.Background()); err != nil {
		t.Errorf("chooseFormat = %v", err)
	}
	if u.format != render.NDJSON {
		t.Errorf("format changed to %s without a choice", u.format)
	}
	if err := u.configure(context.Background()); err != nil {
		t.Errorf("configure = %v", err)
	}
}

func TestRunStopsOnACancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := mustUI(t, "", nil).Run(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("Run = %v, want cancellation", err)
	}
}

func TestRunWithoutATerminalExitsWithoutError(t *testing.T) {
	done := make(chan error, 1)
	go func() { done <- mustUI(t, "", nil).Run(context.Background()) }()
	select {
	case err := <-done:
		// A selector that cannot read a terminal is treated as "quit", never a crash.
		if err != nil && !strings.Contains(err.Error(), "menu") {
			t.Errorf("Run = %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return without a terminal")
	}
}

func TestConfigureSavesNothingWhenValidationFails(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	if err := mustUI(t, "", nil).configure(context.Background()); err != nil {
		t.Fatalf("configure: %v", err)
	}
	if _, err := os.Stat(filepath.Join(home, ".censys")); err == nil {
		t.Error("nothing should have been written")
	}
}

func TestRunPivotSearchesForAnExactMatch(t *testing.T) {
	var query string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Query string `json:"query"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		query = body.Query
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(result(map[string]any{
			"total_hits": 1,
			"hits":       []any{map[string]any{"host_v1": map[string]any{"resource": hostResource("198.51.100.1")}}},
		}))
	}))
	t.Cleanup(srv.Close)

	var out, msg bytes.Buffer
	u := New(Options{
		Client: censysx.New(censysx.Options{OrgID: "o", Token: "t", BaseURL: srv.URL, DisableRetry: true}),
		In:     strings.NewReader(""), Out: &out, Msg: &msg,
	})
	if err := u.runPivot(context.Background(), certFingerprintField, "ab12"); err != nil {
		t.Fatalf("runPivot: %v", err)
	}
	if query != `host.services.cert.fingerprint_sha256="ab12"` {
		t.Errorf("query = %q; a fingerprint must match exactly, so '=' not ':'", query)
	}
	if !strings.Contains(out.String(), "198.51.100.1") || !strings.Contains(msg.String(), "1 hosts written") {
		t.Errorf("out=%s\nmsg=%s", out.String(), msg.String())
	}

	if err := mustUI(t, "", nil).runPivot(context.Background(), jarmFingerprintField, "x"); err == nil {
		t.Error("an API failure must be returned")
	}
}

func TestBulkTargetsFromTheKeyboard(t *testing.T) {
	u, _, msg := newUI(t, "198.51.100.1\n198.51.100.1\nnonsense\n198.51.100.2\n\nignored\n", nil)
	targets, errs, err := u.bulkTargets(0)
	if err != nil {
		t.Fatalf("bulkTargets: %v", err)
	}
	if strings.Join(targets, ",") != "198.51.100.1,198.51.100.2" {
		t.Errorf("targets = %v, want the distinct valid addresses up to the blank line", targets)
	}
	if len(errs) != 1 {
		t.Errorf("errs = %v, want one for the bad line", errs)
	}
	if !strings.Contains(msg.String(), "blank line to finish") {
		t.Errorf("no instructions shown:\n%s", msg.String())
	}
}

func TestBulkTargetsFromAFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ips.txt")
	if err := os.WriteFile(path, []byte("198.51.100.5\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	targets, _, err := mustUI(t, path+"\n", nil).bulkTargets(1)
	if err != nil || len(targets) != 1 || targets[0] != "198.51.100.5" {
		t.Errorf("targets = %v, %v", targets, err)
	}

	if _, _, err := mustUI(t, "", nil).bulkTargets(1); err == nil {
		t.Error("exhausted input at the path prompt must be an error")
	}
	targets, errs, err := mustUI(t, filepath.Join(t.TempDir(), "gone.txt")+"\n", nil).bulkTargets(1)
	if err != nil || len(targets) != 0 || len(errs) == 0 {
		t.Errorf("missing file = %v, %v, %v; want the open failure reported as a target error", targets, errs, err)
	}
}

func TestUseCredentials(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	stored := filepath.Join(home, config.Dir, config.FileName)

	u := mustUI(t, "n\ny\n", nil)
	rebuilt := 0
	u.newClient = func(config.Credentials) *censysx.Client { rebuilt++; return u.client }

	if err := u.useCredentials(config.Credentials{}); err == nil {
		t.Error("an empty token must be refused")
	}
	creds := config.Credentials{OrgID: "o", Token: "t"}
	if err := u.useCredentials(creds); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stored); err == nil || u.creds != creds {
		t.Error("declining to save must still use the credentials for the session")
	}
	if err := u.useCredentials(creds); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stored); err != nil || rebuilt != 2 {
		t.Errorf("stored: %v, clients built: %d", err, rebuilt)
	}
}

func TestSearchShowsHitsThatAreNotHosts(t *testing.T) {
	u, out, msg := newUI(t, "cert.names: a.test\n1\n", map[string]reply{"/v3/global/search/query": {body: result(map[string]any{
		"total_hits": 1,
		"hits":       []any{map[string]any{"certificate_v1": map[string]any{"resource": map[string]any{"fingerprint_sha256": fingerprint}}}},
	})}})
	if err := u.search(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), fingerprint) || !strings.Contains(msg.String(), "1 results written") || strings.Contains(msg.String(), "Pivot") {
		t.Errorf("out = %s, msg = %s", out, msg)
	}
}

func TestActionsReportAPIFailures(t *testing.T) {
	refused := reply{status: 403, media: "application/problem+json", body: map[string]any{"status": 403, "title": "Forbidden"}}
	u := mustUI(t, "198.51.100.1\n", map[string]reply{"/v3/global/asset/enrichment/host/198.51.100.1": refused})
	if err := u.enrich(context.Background()); err == nil {
		t.Error("enrich swallowed the failure")
	}
	u = mustUI(t, fingerprint+"\n", map[string]reply{"/v3/global/asset/certificate/" + fingerprint: refused})
	if err := u.certificate(context.Background()); err == nil {
		t.Error("certificate swallowed the failure")
	}
}
