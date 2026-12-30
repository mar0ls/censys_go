package censysx

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/censys/censys-sdk-go/models/components"
)

var quotedIP = regexp.MustCompile(`"([^"]+)"`)

// findServer answers searches with the addresses in scanned and lookups with
// those in known. calls records each request as its kind and size.
func findServer(t *testing.T, org string, scanned, known map[string]bool, status int) (*Client, *[]string) {
	t.Helper()
	calls := &[]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Query   string   `json:"query"`
			Fields  []string `json:"fields"`
			HostIDs []string `json:"host_ids"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if strings.HasSuffix(r.URL.Path, "/search/query") {
			*calls = append(*calls, "search")
			w.Header().Set("Content-Type", "application/json")
			if status != 0 {
				w.WriteHeader(status)
				_ = json.NewEncoder(w).Encode(map[string]any{"status": status, "detail": "refused"})
				return
			}
			if !strings.HasPrefix(req.Query, "host.ip: {") || req.Fields != nil {
				t.Errorf("query = %q, fields = %v", req.Query, req.Fields)
			}
			hits := []any{map[string]any{"certificate_v1": map[string]any{"resource": map[string]any{}}}}
			for _, m := range quotedIP.FindAllStringSubmatch(req.Query, -1) {
				if scanned == nil || scanned[m[1]] {
					hits = append(hits, map[string]any{"host_v1": map[string]any{"resource": map[string]any{"ip": m[1]}}})
				}
			}
			// A token on a complete page must not lead to another charge.
			_ = json.NewEncoder(w).Encode(map[string]any{"result": map[string]any{
				"hits": hits, "total_hits": len(hits) - 1, "next_page_token": "more"}})
			return
		}
		*calls = append(*calls, "lookup "+strings.Join(req.HostIDs, " "))
		assets := []any{}
		for _, id := range req.HostIDs {
			if known == nil || known[id] {
				assets = append(assets, map[string]any{"resource": map[string]any{"ip": id}})
			}
		}
		w.Header().Set("Content-Type", hostMedia)
		_ = json.NewEncoder(w).Encode(map[string]any{"result": assets})
	}))
	t.Cleanup(srv.Close)
	return New(Options{OrgID: org, Token: "t", BaseURL: srv.URL, DisableRetry: true, Timeout: 5 * time.Second}), calls
}

func ignoreHost(components.Host) error { return nil }

func TestFindHostsSearchesAHundredPerCredit(t *testing.T) {
	client, calls := findServer(t, "org", nil, nil, 0)
	targets := ips(250)
	found, missing, err := client.FindHosts(context.Background(), targets, HostLookup{}, ignoreHost)
	if err != nil || found != 250 || missing != 0 {
		t.Fatalf("found = %d, missing = %d, err = %v", found, missing, err)
	}
	if len(*calls) != 3 || len(*calls) != client.HostsCost(len(targets), HostLookup{}) {
		t.Errorf("calls = %v, quoted %d", *calls, client.HostsCost(len(targets), HostLookup{}))
	}
}

func TestFindHostsLooksUpUnscannedOnlyWhenAsked(t *testing.T) {
	scanned := map[string]bool{"198.51.100.0": true, "2001:db8::1": true}
	targets := []string{"198.51.100.0", "2001:db8::1", "198.51.100.8", "198.51.100.9"}

	client, calls := findServer(t, "org", scanned, map[string]bool{"198.51.100.8": true}, 0)
	found, missing, err := client.FindHosts(context.Background(), targets, HostLookup{}, ignoreHost)
	if err != nil || found != 2 || missing != 2 || len(*calls) != 1 {
		t.Errorf("found = %d, missing = %d, err = %v, calls = %v", found, missing, err, *calls)
	}

	*calls = nil
	found, missing, err = client.FindHosts(context.Background(), targets, HostLookup{Unscanned: true}, ignoreHost)
	if err != nil || found != 3 || missing != 1 {
		t.Errorf("found = %d, missing = %d, err = %v", found, missing, err)
	}
	if len(*calls) != 2 || (*calls)[1] != "lookup 198.51.100.8 198.51.100.9" {
		t.Errorf("calls = %v", *calls)
	}
}

// A search cannot serve these, or would cost the same.
func TestFindHostsLooksUpWhenSearchDoesNotFit(t *testing.T) {
	at := time.Now()
	for name, c := range map[string]struct {
		org   string
		count int
		opts  HostLookup
	}{
		"no organization": {"", 3, HostLookup{}},
		"history":         {"org", 3, HostLookup{At: &at}},
		"one address":     {"org", 1, HostLookup{}},
	} {
		client, calls := findServer(t, c.org, nil, nil, 0)
		if _, _, err := client.FindHosts(context.Background(), ips(c.count), c.opts, ignoreHost); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if len(*calls) != 1 || !strings.HasPrefix((*calls)[0], "lookup") {
			t.Errorf("%s: calls = %v", name, *calls)
		}
		if got := client.HostsCost(c.count, c.opts); got != c.count {
			t.Errorf("%s: cost = %d, want %d", name, got, c.count)
		}
	}
}

// Falling back to lookups would cost up to 100 times the price quoted.
func TestFindHostsDoesNotFallBackWhenSearchIsRefused(t *testing.T) {
	client, calls := findServer(t, "org", nil, nil, http.StatusForbidden)
	if _, _, err := client.FindHosts(context.Background(), ips(3), HostLookup{Unscanned: true}, ignoreHost); StatusOf(err) != http.StatusForbidden {
		t.Errorf("err = %v", err)
	}
	if len(*calls) != 1 {
		t.Errorf("calls = %v", *calls)
	}
}

func TestFindHostsStops(t *testing.T) {
	client, calls := findServer(t, "org", nil, nil, 0)
	stop := errors.New("disk full")
	n := 0
	found, _, err := client.FindHosts(context.Background(), ips(250), HostLookup{}, func(components.Host) error {
		if n++; n > 120 {
			return stop
		}
		return nil
	})
	if !errors.Is(err, stop) || found != 120 || len(*calls) != 2 {
		t.Errorf("found = %d, err = %v, calls = %v", found, err, *calls)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := client.FindHosts(ctx, ips(3), HostLookup{}, ignoreHost); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want cancellation", err)
	}
}
