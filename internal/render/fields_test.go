package render

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/censys/censys-sdk-go/models/components"
)

func hostAsset(t *testing.T, doc string) Asset {
	t.Helper()
	var h components.Host
	if err := json.Unmarshal([]byte(doc), &h); err != nil {
		t.Fatal(err)
	}
	a, known, err := NewAsset(HostHit(h))
	if err != nil || !known {
		t.Fatalf("NewAsset: known = %v, err = %v", known, err)
	}
	return a
}

const sampleHost = `{
	"ip": "198.51.100.1",
	"dns": {"names": ["a.test", "b.test"]},
	"location": {"country": "Poland", "city": "Warsaw"},
	"services": [
		{"port": 22, "protocol": "SSH", "software": [{}, {"vendor": "openbsd", "product": "openssh", "version": "9.6"}]},
		{"port": 443, "protocol": "HTTP", "software": [{"product": "nginx"}]},
		{"port": 443, "protocol": "UNKNOWN"}
	]}`

func TestAssetIdentity(t *testing.T) {
	name, port, fp := "w.test", 443, "abab"
	for want, hit := range map[string]components.SearchQueryHit{
		"cert abab":       CertificateHit(components.Certificate{FingerprintSha256: &fp}),
		"web w.test:443":  WebPropertyHit(components.Webproperty{Hostname: &name, Port: &port}),
		"host 192.0.2.10": HostHit(components.Host{IP: func() *string { s := "192.0.2.10"; return &s }()}),
	} {
		a, known, err := NewAsset(hit)
		if err != nil || !known || a.Kind+" "+a.ID != want {
			t.Errorf("got %s %s, known %v, err %v; want %s", a.Kind, a.ID, known, err, want)
		}
	}
	if _, known, err := NewAsset(components.SearchQueryHit{}); known || err != nil {
		t.Errorf("an empty hit: known = %v, err = %v", known, err)
	}
	if _, known := Hit(components.SearchQueryHit{}, false); known {
		t.Error("Hit accepted an empty hit")
	}
}

func TestValues(t *testing.T) {
	a := hostAsset(t, sampleHost)
	for field, want := range map[string]string{
		"host.ip":                        "198.51.100.1",
		"host.services.port":             "22 443",
		"host.services.software.product": "openssh nginx",
		"host.dns.names":                 "a.test b.test",
		"host.location":                  `{"city":"Warsaw","country":"Poland"}`,
		"host.location.country.x":        "",
		"host.nothing":                   "",
		"cert.names":                     "",
		"host":                           "",
	} {
		if got := strings.Join(a.Values(field), " "); got != want {
			t.Errorf("Values(%s) = %q, want %q", field, got, want)
		}
	}
}

func TestPickKeepsOnlyTheFields(t *testing.T) {
	a := hostAsset(t, sampleHost)
	for want, fields := range map[string][]string{
		`{"ip":"198.51.100.1","services":[{"port":22},{"port":443},{"port":443}]}`: {"host.ip", "host.services.port"},
		`{"services":[{"software":[{"version":"9.6"}]}]}`:                          {"host.services.software.version"},
		`{"location":{"city":"Warsaw","country":"Poland"}}`:                        {"host.location", "host.location.city"},
		`{}`: {"cert.names"},
	} {
		got, err := json.Marshal(a.Pick(fields).Doc)
		if err != nil || string(got) != want {
			t.Errorf("Pick(%v) = %s, err %v; want %s", fields, got, err, want)
		}
	}
}

func TestLinesReadLikeARecord(t *testing.T) {
	var got []string
	for _, l := range hostAsset(t, sampleHost).Lines() {
		text := strings.Repeat(" ", l.Depth) + l.Label
		if l.Value != "" {
			text += "=" + l.Value
		}
		got = append(got, text)
	}
	want := []string{
		"ip=198.51.100.1",
		"dns", " names=a.test", " names=b.test",
		"location", " city=Warsaw", " country=Poland",
		"services [1/3] 22 SSH", " port=22", " protocol=SSH",
		" software [2/2] openbsd openssh 9.6", "  product=openssh", "  vendor=openbsd", "  version=9.6",
		"services [2/3] 443 HTTP", " port=443", " protocol=HTTP", " software [1/1] nginx", "  product=nginx",
		"services [3/3] 443 UNKNOWN", " port=443", " protocol=UNKNOWN",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("lines:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestPrintable(t *testing.T) {
	// ESC, BEL, a line break, a right-to-left override and ordinary Unicode.
	if got := Printable("a\x1b[31m\x07b\n\u202ezażółć"); got != "a[31mb zażółć" {
		t.Errorf("Printable = %q", got)
	}
}

func TestThousands(t *testing.T) {
	for n, want := range map[int64]string{0: "0", 999: "999", 1000: "1,000", 299401: "299,401", 1234567: "1,234,567", -100: "-100", -4500: "-4,500"} {
		if got := Thousands(n); got != want {
			t.Errorf("Thousands(%d) = %q, want %q", n, got, want)
		}
	}
}

func TestCountryIsInEveryHostExport(t *testing.T) {
	var h components.Host
	if err := json.Unmarshal([]byte(`{"ip":"198.51.100.1","location":{"country":"Poland","country_code":"PL","city":"Warsaw"}}`), &h); err != nil {
		t.Fatal(err)
	}
	for _, full := range []bool{false, true} {
		rec, _ := Hit(HostHit(h), full)
		row := strings.Join(rec.Values, "|")
		doc, err := json.Marshal(rec.Doc)
		if err != nil || !strings.Contains(row, "Poland|PL|Warsaw") || !strings.Contains(string(doc), `"country_code":"PL"`) {
			t.Errorf("full = %v: row = %s, document = %s, err = %v", full, row, doc, err)
		}
	}
}
