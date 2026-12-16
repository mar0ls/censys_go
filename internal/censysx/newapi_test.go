package censysx

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestNormalizeRecordTypes(t *testing.T) {
	got, err := NormalizeRecordTypes([]string{"a", " mx ", "A", ""}, false)
	if err != nil || !reflect.DeepEqual(got, []string{"A", "MX"}) {
		t.Errorf("got %v, %v; want [A MX] deduplicated and upper-cased", got, err)
	}
	if _, err := NormalizeRecordTypes([]string{"MX"}, true); err == nil {
		t.Error("an address has no MX records; want an error")
	}
	if _, err := NormalizeRecordTypes([]string{"CNAME"}, false); err == nil {
		t.Error("CNAME is not served by the endpoint; want an error")
	}
	if got, err := NormalizeRecordTypes(nil, false); err != nil || got != nil {
		t.Errorf("empty = %v, %v; want nil, nil", got, err)
	}
}

func TestIsIPTarget(t *testing.T) {
	for target, want := range map[string]bool{
		"198.51.100.1": true, "2001:db8::1": true,
		"example.test": false, "198.51.100": false, "": false,
	} {
		if got := IsIPTarget(target); got != want {
			t.Errorf("IsIPTarget(%q) = %v, want %v", target, got, want)
		}
	}
	if !IsIPTarget(" 198.51.100.1 ") {
		t.Error("surrounding whitespace should be ignored")
	}
}

func TestParseRescanTarget(t *testing.T) {
	tests := []struct {
		spec, protocol, transport string
		want                      RescanTarget
		wantErr                   string
	}{
		{"198.51.100.1:443", "HTTP", "", RescanTarget{Host: "198.51.100.1", Port: 443, Protocol: "http", Transport: "tcp"}, ""},
		{"[2001:db8::1]:53", "dns", "UDP", RescanTarget{Host: "2001:db8::1", Port: 53, Protocol: "dns", Transport: "udp"}, ""},
		{"example.test:8443", "", "", RescanTarget{Host: "example.test", Port: 8443}, ""},
		{"198.51.100.1:443", "", "", RescanTarget{}, "needs --protocol"},
		{"198.51.100.1", "http", "", RescanTarget{}, "host:port"},
		{"198.51.100.1:0", "http", "", RescanTarget{}, "between 1 and 65535"},
		{"198.51.100.1:x", "http", "", RescanTarget{}, "between 1 and 65535"},
	}
	for _, tc := range tests {
		got, err := ParseRescanTarget(tc.spec, tc.protocol, tc.transport)
		if tc.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("%q: err = %v, want %q", tc.spec, err, tc.wantErr)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("%q = %+v, %v; want %+v", tc.spec, got, err, tc.want)
		}
	}
}

// The validation paths return before any request is made, so a client pointed
// at a dead port proves they never reach the network.
func TestInputValidationNeverReachesTheNetwork(t *testing.T) {
	c := New(Options{OrgID: "o", Token: "t", BaseURL: "http://127.0.0.1:1", DisableRetry: true, Timeout: time.Second})
	ctx := context.Background()
	now := time.Now()
	earlier := now.Add(-time.Hour)

	nop := func(DNSRecord) error { return nil }
	tests := map[string]func() error{
		"enrich empty": func() error { _, err := c.Enrich(ctx, EnrichParams{}); return err },
		"enrich conflict": func() error {
			_, err := c.Enrich(ctx, EnrichParams{IP: "198.51.100.1", Fields: []string{"a"}, ExcludeFields: []string{"b"}})
			return err
		},
		"dns empty": func() error { _, _, err := c.DNS(ctx, DNSParams{}, nop); return err },
		"dns window": func() error {
			_, _, err := c.DNS(ctx, DNSParams{Target: "a.test", Start: now, End: earlier}, nop)
			return err
		},
		"dns type": func() error {
			_, _, err := c.DNS(ctx, DNSParams{Target: "a.test", RecordTypes: []string{"X"}}, nop)
			return err
		},
		"history empty": func() error { _, err := c.ServiceHistory(ctx, ServiceHistoryParams{}, nil); return err },
		"history transport": func() error {
			_, err := c.ServiceHistory(ctx, ServiceHistoryParams{Host: "198.51.100.1", Transport: "sctp"}, nil)
			return err
		},
		"webprop no port": func() error { _, err := c.WebPropertyTimeline(ctx, "example.test", earlier, now); return err },
		"webprop window":  func() error { _, err := c.WebPropertyTimeline(ctx, "example.test:443", now, earlier); return err },
		"rescan transport": func() error {
			_, err := c.Rescan(ctx, RescanTarget{Host: "198.51.100.1", Port: 1, Protocol: "http", Transport: "sctp"})
			return err
		},
		"scan empty": func() error { _, err := c.ScanStatus(ctx, " "); return err },
	}
	for name, call := range tests {
		t.Run(name, func(t *testing.T) {
			err := call()
			if err == nil {
				t.Fatal("want an error")
			}
			if strings.Contains(err.Error(), "connection refused") || strings.Contains(err.Error(), "127.0.0.1") {
				t.Errorf("reached the network: %v", err)
			}
		})
	}
}
