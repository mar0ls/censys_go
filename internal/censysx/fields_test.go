package censysx

import (
	"slices"
	"strings"
	"testing"
)

func TestCatalogueCoversTheFieldsTheToolUses(t *testing.T) {
	all := Fields()
	if !slices.IsSorted(all) || len(slices.Compact(slices.Clone(all))) != len(all) {
		t.Error("the catalogue must be sorted and free of repeats")
	}
	for _, f := range DefaultSearchFields {
		if _, found := slices.BinarySearch(all, f); !found {
			t.Errorf("%s is requested by default but not in the catalogue", f)
		}
	}
}

func TestFieldsReturnsACopy(t *testing.T) {
	Fields()[0] = "changed"
	if Fields()[0] == "changed" {
		t.Error("a caller can corrupt the catalogue")
	}
}

func TestExpandFields(t *testing.T) {
	got, err := ExpandFields([]string{"host.location.city", "host.location"})
	if err != nil {
		t.Fatal(err)
	}
	if got[0] != "host.location.city" || !slices.Contains(got, "host.location.country") || slices.Contains(got[1:], "host.location.city") {
		t.Errorf("got %v", got)
	}
	// Keys of a free-form map cannot be listed, so the map is requested.
	if got, err := ExpandField("host.dns.forward_dns.a_test"); err != nil || got[0] != "host.dns.forward_dns" {
		t.Errorf("got %v, err %v", got, err)
	}
}

func TestUnknownFieldSuggestions(t *testing.T) {
	for field, want := range map[string]string{
		"services.port": "host.services.port", "host.jarm.fingerprint": "host.services.jarm.fingerprint", "web.asn": "host.autonomous_system.asn",
	} {
		if _, err := ExpandFields([]string{field}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want a suggestion of %s", field, err, want)
		}
	}
	if _, err := ExpandField("zzz"); err == nil || strings.Contains(err.Error(), "did you mean") {
		t.Errorf("err = %v, want no suggestion", err)
	}
	if _, err := ExpandField(""); err == nil {
		t.Error("an empty field must be refused")
	}
}
