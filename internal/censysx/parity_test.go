package censysx

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/censys/censys-sdk-go/models/components"
)

func TestSoftwareSkipsBlankAttributesAndKeepsTheVersion(t *testing.T) {
	// The live API pads field-selected software lists with empty objects.
	rec := newServiceRecord(&components.Service{Software: []components.Attribute{
		{},
		{Vendor: ptr("openbsd"), Product: ptr("openssh"), Version: ptr("9.6"), Update: ptr("p1")},
	}})
	if rec.Software != "openbsd openssh 9.6 p1" {
		t.Errorf("Software = %q", rec.Software)
	}
}

// The API accepts an object path but answers with empty objects, so asking for
// one silently loses the data.
func TestDefaultSearchFieldsAreLeaves(t *testing.T) {
	for _, f := range DefaultSearchFields {
		for _, other := range DefaultSearchFields {
			if strings.HasPrefix(other, f+".") {
				t.Errorf("%s is the parent of %s", f, other)
			}
		}
		if strings.HasSuffix(f, ".software") || strings.HasSuffix(f, ".validity_period") {
			t.Errorf("%s is an object, not a leaf", f)
		}
	}
}

func TestExplainNamesTheInvalidField(t *testing.T) {
	const reason = "Field 'host.services.nope' is invalid, did you mean 'host.services.nrpe'?"
	for _, media := range []string{"application/json", "application/problem+json"} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", media)
			w.WriteHeader(http.StatusUnprocessableEntity)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"title": "Unprocessable Entity", "status": 422, "detail": "Query error",
				"errors": []any{map[string]any{"message": reason}},
			})
		}))
		c := New(Options{OrgID: "o", Token: "t", BaseURL: srv.URL, DisableRetry: true})
		_, err := c.Search(context.Background(), SearchParams{Query: "x"}, "")
		if got := Explain(err); !strings.Contains(got, "Query error") || !strings.Contains(got, reason) {
			t.Errorf("%s: Explain = %q", media, got)
		}
		srv.Close()
	}
}

func subdomainServer(t *testing.T, failWeb bool) (*Client, *[]map[string]any) {
	t.Helper()
	var bodies []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		bodies = append(bodies, body)
		w.Header().Set("Content-Type", "application/json")
		bucket := func(k string) any { return map[string]any{"key": k, "count": 1} }
		var result any
		switch body["field"] {
		case "host.dns.names":
			result = map[string]any{"buckets": []any{bucket("b.example.com"), bucket("notexample.com"), bucket("example.com")}}
		case "web.hostname":
			if failWeb {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"status": 400, "title": "broken"})
				return
			}
			result = map[string]any{"buckets": []any{bucket("B.Example.com."), bucket("example.com.evil.test")}}
		default:
			result = map[string]any{"total_hits": 250, "next_page_token": "more", "hits": []any{
				map[string]any{"certificate_v1": map[string]any{"resource": map[string]any{
					"names": []any{"*.a.example.com", "a.example.com", "other.test"}}}},
			}}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"result": result})
	}))
	t.Cleanup(srv.Close)
	return New(Options{OrgID: "o", Token: "t", BaseURL: srv.URL, DisableRetry: true}), &bodies
}

func TestSubdomainsMergesDatasetsAndDropsOtherDomains(t *testing.T) {
	c, bodies := subdomainServer(t, false)
	report, err := c.Subdomains(context.Background(), "Example.com.", 1)
	if err != nil {
		t.Fatal(err)
	}
	want := []Subdomain{
		{Name: "a.example.com", Sources: []string{"cert"}},
		{Name: "b.example.com", Sources: []string{"dns", "web"}},
	}
	if !reflect.DeepEqual(report.Names, want) {
		t.Errorf("names = %+v, want %+v", report.Names, want)
	}
	if len(report.Incomplete) != 1 || !strings.Contains(report.Incomplete[0], "read 1 of 250") {
		t.Errorf("Incomplete = %v", report.Incomplete)
	}
	if len(*bodies) != 3 || (*bodies)[0]["filter_by_query"] != true {
		t.Errorf("requests = %v", *bodies)
	}
}

func TestSubdomainsKeepsResultsWhenOneDatasetFails(t *testing.T) {
	c, _ := subdomainServer(t, true)
	report, err := c.Subdomains(context.Background(), "example.com", 1)
	if err == nil {
		t.Error("a failed dataset must be reported")
	}
	if len(report.Names) != 2 {
		t.Errorf("names = %+v, want those of the other datasets", report.Names)
	}
}

func TestNormalizeDomainRejectsNonNames(t *testing.T) {
	for _, bad := range []string{"", "com", `a.test" or host.ip="1.1.1.1`, "a b.test", "-a.test", "a..test"} {
		if got, err := NormalizeDomain(bad); err == nil {
			t.Errorf("NormalizeDomain(%q) = %q, want an error", bad, got)
		}
	}
}

func TestAssessExposurePutsHighRiskFirst(t *testing.T) {
	got := AssessExposure(HostRecord{Services: []ServiceRecord{
		{Port: 80, Protocol: "HTTP"}, {Port: 6379, Protocol: "redis"}, {Port: 22, Protocol: "SSH"}, {Port: 23, Protocol: "TELNET"},
	}})
	var ports []int
	for _, e := range got {
		ports = append(ports, e.Port)
	}
	if !reflect.DeepEqual(ports, []int{23, 6379, 22, 80}) || got[1].Risk != RiskHigh || got[2].Risk != RiskMedium {
		t.Errorf("got %+v", got)
	}
}

func TestLinksEscapeTheQuery(t *testing.T) {
	if got := HostURL("2001:db8::1"); got != "https://platform.censys.io/search?q=host.ip%3D%222001%3Adb8%3A%3A1%22" {
		t.Errorf("HostURL = %s", got)
	}
	if got := WebPropertyURL("a.test:443"); !strings.Contains(got, "web.port%3D%22443%22") {
		t.Errorf("WebPropertyURL = %s", got)
	}
}
