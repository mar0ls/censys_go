package render

import (
	"strings"
	"testing"
	"time"

	"github.com/censys/censys-sdk-go/models/components"
	"github.com/mar0ls/censys_go/internal/censysx"
)

// The raw certificate runs to several kilobytes of CT entries and lint results.
// A tabular format needs the fields that identify it, not the blob.
func TestCertificateRecordPicksIdentifyingFields(t *testing.T) {
	selfSigned := false
	cert := &components.Certificate{
		FingerprintSha256: ptr("aa11"),
		EverSeenInScan:    ptr(true),
		Names:             []string{"a.test", "b.test", "c.test", "d.test"},
		Parsed: &components.CertificateParsed{
			Subject: &components.DistinguishedName{
				CommonName:   []string{"dns.google"},
				Organization: []string{"Google LLC"},
			},
			Issuer:         &components.DistinguishedName{CommonName: []string{"WR2"}},
			ValidityPeriod: &components.ValidityPeriod{NotBefore: ptr("2026-07-20T18:08:33Z"), NotAfter: ptr("2026-10-12T18:08:32Z")},
			Signature:      &components.Signature{SelfSigned: &selfSigned},
			Ja4x:           ptr("a1b2c3"),
		},
	}

	got := Certificate(cert)
	want := []string{
		"aa11", "dns.google", "Google LLC", "", "WR2",
		"2026-07-20T18:08:33Z", "2026-10-12T18:08:32Z",
		"false", "true", "a1b2c3", "a.test,b.test,c.test (+1 more)",
	}
	for i := range want {
		if got.Values[i] != want[i] {
			t.Errorf("column %q = %q, want %q", got.Columns[i], got.Values[i], want[i])
		}
	}
	if got.Doc != cert {
		t.Error("Doc should carry the full certificate for the JSON formats")
	}
}

// Almost every field is an optional pointer; a sparse certificate must not panic.
func TestCertificateRecordHandlesSparseInput(t *testing.T) {
	if got := Certificate(nil); got.Columns != nil {
		t.Errorf("Certificate(nil) = %+v, want a zero record", got)
	}
	got := Certificate(&components.Certificate{})
	if len(got.Values) != len(certColumns) {
		t.Fatalf("got %d values for %d columns", len(got.Values), len(certColumns))
	}
	for i, v := range got.Values {
		if v != "" {
			t.Errorf("column %q = %q, want empty", got.Columns[i], v)
		}
	}
}

func TestBalanceRowWithoutUsage(t *testing.T) {
	renews := time.Date(2026, 9, 3, 0, 0, 0, 0, time.UTC)
	got := BalanceRow(&censysx.Balance{Credits: 75, Scope: "user", Renews: &renews}, nil, 30)

	if got.Values[0] != "user" || got.Values[1] != "75" {
		t.Errorf("scope/balance = %q/%q", got.Values[0], got.Values[1])
	}
	if !strings.HasPrefix(got.Values[2], "2026-09-03") {
		t.Errorf("renews_at = %q", got.Values[2])
	}
	// A user wallet reports no usage, so those columns stay blank rather than
	// showing a misleading zero.
	for _, i := range []int{4, 5, 6} {
		if got.Values[i] != "" {
			t.Errorf("column %q = %q, want empty without a usage report", got.Columns[i], got.Values[i])
		}
	}
}

func TestBalanceRowWithUsage(t *testing.T) {
	got := BalanceRow(
		&censysx.Balance{Credits: 4200, Scope: "organization"},
		&components.CreditUsageReport{TotalConsumed: 812, TransactionCount: 37},
		30,
	)
	if got.Values[4] != "30" || got.Values[5] != "812" || got.Values[6] != "37" {
		t.Errorf("usage columns = %v", got.Values[4:])
	}
}

func TestEnrichmentRendersTheSocColumns(t *testing.T) {
	asn, ip, port, proto := 64500, "198.51.100.1", 443, "HTTP"
	name, country, label, level := "TEST-AS", "Poland", "c2", components.ScoreLevel("high")
	rec := Enrichment("fallback", &components.HostEnrichment{
		IP:               &ip,
		AutonomousSystem: &components.Routing{Asn: &asn, Name: &name},
		Location:         &components.Location{Country: &country},
		Labels:           []components.Label{{Value: &label}},
		Services:         []components.HostEnrichmentService{{Port: &port, Protocol: &proto}, {}},
		Reputation:       &components.Reputation{ScoreLevel: &level},
	})

	want := []string{"198.51.100.1", "64500", "TEST-AS", "Poland", "", "443/HTTP", "c2", "high", ""}
	if len(rec.Values) != len(rec.Columns) {
		t.Fatalf("%d values for %d columns", len(rec.Values), len(rec.Columns))
	}
	for i := range want {
		if rec.Values[i] != want[i] {
			t.Errorf("%s = %q, want %q", rec.Columns[i], rec.Values[i], want[i])
		}
	}
	if got := Enrichment("x", nil); got.Columns != nil {
		t.Errorf("nil enrichment = %+v, want the zero record", got)
	}
}

func TestDNSRendersPriorityOnlyWhenPresent(t *testing.T) {
	prio := int64(10)
	first := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	mx := DNS(censysx.DNSRecord{Target: "a.test", RecordType: "MX", Value: "mx.a.test", Priority: &prio, FirstSeen: first, LastSeen: first})
	a := DNS(censysx.DNSRecord{Target: "a.test", RecordType: "A", Value: "198.51.100.1", FirstSeen: first, LastSeen: first})

	if mx.Values[3] != "10" || a.Values[3] != "" {
		t.Errorf("priority column = %q / %q", mx.Values[3], a.Values[3])
	}
	if _, ok := a.Doc.(map[string]any)["priority"]; ok {
		t.Error("an A record must not carry a priority key")
	}
}

func TestScanSummarisesTheLatestTask(t *testing.T) {
	id, done := "scan-1", false
	running := components.TrackedScanTaskStatus("running")
	desc := "probing"
	rec := Scan(&components.TrackedScan{
		TrackedScanID: &id, Completed: &done,
		Tasks: []components.TrackedScanTask{{Description: new(string)}, {Description: &desc, Status: &running}},
	})
	if rec.Values[0] != "scan-1" || rec.Values[1] != "false" || rec.Values[3] != "running probing" {
		t.Errorf("values = %q", rec.Values)
	}
}

func TestServiceRangeColumnsAndDocAgree(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	end := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	rec := ServiceRange(components.ServiceOnHostRange{
		IP: "198.51.100.1", Port: "443", Protocol: "HTTP", TransportProtocol: "tcp", StartTime: start, EndTime: end,
	})

	want := []string{"198.51.100.1", "443", "HTTP", "tcp", "2026-01-01T00:00:00Z", "2026-02-01T00:00:00Z"}
	if len(rec.Columns) != len(want) || len(rec.Values) != len(want) {
		t.Fatalf("columns=%v values=%v", rec.Columns, rec.Values)
	}
	doc := rec.Doc.(map[string]any)
	for i, col := range rec.Columns {
		if rec.Values[i] != want[i] {
			t.Errorf("%s = %q, want %q", col, rec.Values[i], want[i])
		}
		if doc[col] != want[i] {
			t.Errorf("doc[%s] = %v, want %q", col, doc[col], want[i])
		}
	}
}

func TestScanWithoutTasksOrFlags(t *testing.T) {
	if got := Scan(nil); got.Columns != nil {
		t.Errorf("nil scan = %+v, want the zero record", got)
	}
	rec := Scan(&components.TrackedScan{})
	for i, v := range rec.Values {
		if v != "" {
			t.Errorf("%s = %q, want empty for an empty scan", rec.Columns[i], v)
		}
	}
}

func TestEnrichmentToleratesAnEmptyRecord(t *testing.T) {
	rec := Enrichment("198.51.100.1", &components.HostEnrichment{})
	if rec.Values[0] != "198.51.100.1" {
		t.Errorf("the requested address should stand in when the record has none: %q", rec.Values[0])
	}
	for _, v := range rec.Values[1:] {
		if v != "" {
			t.Errorf("unexpected value %q in an empty record", v)
		}
	}

	level := components.ScoreLevel("low")
	only := Enrichment("x", &components.HostEnrichment{Reputation: &components.Reputation{Label: ptr("benign")}})
	both := Enrichment("x", &components.HostEnrichment{Reputation: &components.Reputation{Label: ptr("benign"), ScoreLevel: &level}})
	if only.Values[7] != "benign" || both.Values[7] != "benign/low" {
		t.Errorf("reputation = %q / %q", only.Values[7], both.Values[7])
	}
}

func TestEnrichmentTruncatesLongServiceLists(t *testing.T) {
	var services []components.HostEnrichmentService
	for p := 1; p <= 8; p++ {
		port := p
		services = append(services, components.HostEnrichmentService{Port: &port})
	}
	rec := Enrichment("x", &components.HostEnrichment{Services: services})
	if !strings.Contains(rec.Values[5], "(+3 more)") {
		t.Errorf("services = %q, want truncation to %d", rec.Values[5], maxTabularEnrichItems)
	}
	if got := len(rec.Doc.(*components.HostEnrichment).Services); got != 8 {
		t.Errorf("the JSON document must keep all %d services, has %d", 8, got)
	}
}
