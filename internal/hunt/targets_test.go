package hunt

import (
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestParseTargetsAcceptsAddressesAndPrefixes(t *testing.T) {
	got, errs := ParseTargets([]string{
		"198.51.100.1",
		"  198.51.100.2  ",
		"# a comment",
		"",
		"2001:db8::1",
		"203.0.113.0/30",
	})
	if len(errs) != 0 {
		t.Fatalf("unexpected errors: %v", errs)
	}

	want := []string{
		"198.51.100.1",
		"198.51.100.2",
		"2001:db8::1",
		"203.0.113.0", "203.0.113.1", "203.0.113.2", "203.0.113.3",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ParseTargets() = %v\nwant %v", got, want)
	}
}

// Every duplicate is a duplicate billed lookup, whether it came in verbatim or
// via an overlapping prefix.
func TestParseTargetsDeduplicates(t *testing.T) {
	got, errs := ParseTargets([]string{
		"198.51.100.1",
		"198.51.100.1",
		"198.51.100.0/31", // contains .0 and .1
	})
	if len(errs) != 0 {
		t.Fatalf("unexpected errors: %v", errs)
	}
	want := []string{"198.51.100.1", "198.51.100.0"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ParseTargets() = %v, want %v", got, want)
	}
}

func TestParseTargetsReportsBadEntriesButKeepsGoing(t *testing.T) {
	got, errs := ParseTargets([]string{
		"198.51.100.1",
		"not-an-ip",
		"999.999.999.999",
		"198.51.100.2",
	})

	if want := []string{"198.51.100.1", "198.51.100.2"}; !reflect.DeepEqual(got, want) {
		t.Errorf("targets = %v, want %v", got, want)
	}
	if len(errs) != 2 {
		t.Fatalf("got %d errors, want 2: %v", len(errs), errs)
	}
}

func TestParseTargetsRejectsOversizedPrefix(t *testing.T) {
	got, errs := ParseTargets([]string{"10.0.0.0/8"})
	if len(got) != 0 {
		t.Errorf("expanded %d addresses, want 0", len(got))
	}
	if len(errs) != 1 {
		t.Fatalf("got %d errors, want 1", len(errs))
	}
	if !strings.Contains(errs[0].Error(), "narrow the prefix") {
		t.Errorf("error = %v, want a size complaint", errs[0])
	}
}

// An IPv6 prefix has far more host bits than fit in a uint64 shift; the guard
// must reject it rather than overflow.
func TestExpandPrefixRejectsHugeIPv6Prefix(t *testing.T) {
	if _, err := ExpandPrefix(netip.MustParsePrefix("2001:db8::/32")); err == nil {
		t.Error("ExpandPrefix accepted a /32 IPv6 prefix")
	}
}

func TestExpandPrefixMasksHostBits(t *testing.T) {
	got, err := ExpandPrefix(netip.MustParsePrefix("203.0.113.5/30"))
	if err != nil {
		t.Fatalf("ExpandPrefix: %v", err)
	}
	if len(got) != 4 {
		t.Fatalf("got %d addresses, want 4", len(got))
	}
	if got[0].String() != "203.0.113.4" {
		t.Errorf("first address = %s, want 203.0.113.4", got[0])
	}
}

func TestExpandPrefixSingleHost(t *testing.T) {
	got, err := ExpandPrefix(netip.MustParsePrefix("198.51.100.9/32"))
	if err != nil {
		t.Fatalf("ExpandPrefix: %v", err)
	}
	if len(got) != 1 || got[0].String() != "198.51.100.9" {
		t.Errorf("got %v, want [198.51.100.9]", got)
	}
}

func TestReadTargets(t *testing.T) {
	got, errs := ReadTargets(strings.NewReader("198.51.100.1\n# comment\n\n198.51.100.2\n"))
	if len(errs) != 0 {
		t.Fatalf("unexpected errors: %v", errs)
	}
	if want := []string{"198.51.100.1", "198.51.100.2"}; !reflect.DeepEqual(got, want) {
		t.Errorf("ReadTargets() = %v, want %v", got, want)
	}
}

func TestReadTargetsFileMissing(t *testing.T) {
	if _, errs := ReadTargetsFile("/nonexistent/ips.txt"); len(errs) == 0 {
		t.Error("ReadTargetsFile succeeded on a missing file")
	}
}

func TestReadTargetsFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ips.txt")
	if err := os.WriteFile(path, []byte("198.51.100.1\n\n198.51.100.1\nnot-an-ip\n198.51.100.2\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	targets, errs := ReadTargetsFile(path)
	if len(targets) != 2 || targets[0] != "198.51.100.1" || targets[1] != "198.51.100.2" {
		t.Errorf("targets = %v, want the two distinct valid addresses", targets)
	}
	if len(errs) != 1 || !strings.Contains(errs[0].Error(), "not-an-ip") {
		t.Errorf("errs = %v, want one error naming the bad line", errs)
	}
}

func TestReadTargetsFileErrors(t *testing.T) {
	if targets, errs := ReadTargetsFile(""); targets != nil || len(errs) != 1 {
		t.Errorf("empty path = %v, %v", targets, errs)
	}
	targets, errs := ReadTargetsFile(filepath.Join(t.TempDir(), "missing.txt"))
	if targets != nil || len(errs) != 1 || !strings.Contains(errs[0].Error(), "opening") {
		t.Errorf("missing file = %v, %v", targets, errs)
	}
}

func TestReadTargetsTakesEveryExportFormat(t *testing.T) {
	const want = "198.51.100.1 198.51.100.2"
	for name, input := range map[string]string{
		"plain":           "# list\n198.51.100.1\n198.51.100.2\n",
		"plain with BOM":  "\ufeff198.51.100.1\n198.51.100.2\n",
		"csv":             "name,ip\n\"a, b\",198.51.100.1\nc,198.51.100.2\n",
		"csv, Excel":      "\ufeffIP;name\r\n198.51.100.1;a\r\n198.51.100.2;b\r\n",
		"csv, one column": "host.ip\n198.51.100.1\n198.51.100.2\n",
		"ndjson":          "{\"ip\":\"198.51.100.1\",\"pad\":\"" + strings.Repeat("x", 200_000) + "\"}\n{\"names\":[\"a certificate\"]}\n{\"ip\":\"198.51.100.2\"}\n",
		"json":            "\n [ {\"ip\":\"198.51.100.1\"}, {\"host\":{\"ip\":\"198.51.100.2\"}} ]\n",
		"json strings":    "[\"198.51.100.1\",\"198.51.100.2\"]",
	} {
		got, errs := ReadTargets(strings.NewReader(input))
		if len(errs) != 0 || strings.Join(got, " ") != want {
			t.Errorf("%s: got %v, errors %v", name, got, errs)
		}
	}
}

func TestReadTargetsReportsBrokenJSON(t *testing.T) {
	got, errs := ReadTargets(strings.NewReader("{\"ip\":\"198.51.100.1\"}\n{broken"))
	if len(got) != 1 || len(errs) != 1 {
		t.Errorf("got %v, errors %v; want what was read plus one error", got, errs)
	}
}
