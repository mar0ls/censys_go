package render

import (
	"strings"
	"testing"
	"time"

	"github.com/censys/censys-sdk-go/models/components"

	"github.com/mar0ls/censys_go/internal/censysx"
)

var t0 = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

const t0s = "2026-01-02T03:04:05Z"

// agree checks the invariant every tabular record relies on: as many values as
// columns.
func agree(t *testing.T, name string, r Record) {
	t.Helper()
	if len(r.Columns) != len(r.Values) {
		t.Errorf("%s: %d columns but %d values", name, len(r.Columns), len(r.Values))
	}
	if r.Doc == nil {
		t.Errorf("%s: no document for the JSON formats", name)
	}
}

func TestWebPropertyRecord(t *testing.T) {
	host, port, scan, fp, jarm, label := "a.test", 443, "2026-01-01T00:00:00Z", "ff", "j", "login"
	rec := WebProperty(&components.Webproperty{
		Hostname: &host, Port: &port, ScanTime: &scan,
		Software: []components.Attribute{{Vendor: ptr("nginx"), Product: ptr("nginx")}, {}},
		Labels:   []components.Label{{Value: &label}, {}},
		Cert:     &components.Certificate{FingerprintSha256: &fp},
		Jarm:     &components.JarmScan{Fingerprint: &jarm},
		Vulns:    []components.Vuln{{}, {}},
	})
	agree(t, "webprop", rec)
	want := []string{"a.test", "443", "nginx nginx", "login", "ff", "j", "2", scan}
	for i := range want {
		if rec.Values[i] != want[i] {
			t.Errorf("%s = %q, want %q", rec.Columns[i], rec.Values[i], want[i])
		}
	}
	if WebProperty(nil).Columns != nil {
		t.Error("nil gives the zero record")
	}
	empty := WebProperty(&components.Webproperty{})
	agree(t, "empty webprop", empty)
}

func TestConversionRecord(t *testing.T) {
	conv := "host.services.port=22"
	ok := Conversion(components.SearchConvertQueryResponse{OriginalQuery: "services.port: 22", ConvertedQuery: &conv, Comments: []string{"a", "b"}})
	bad := Conversion(components.SearchConvertQueryResponse{OriginalQuery: "x", Errors: []components.ConvertQueryError{{Message: "p"}, {Message: "q"}}})
	agree(t, "ok", ok)
	if ok.Values[1] != conv || ok.Values[3] != "a; b" || bad.Values[1] != "" || bad.Values[2] != "p; q" {
		t.Errorf("ok=%v bad=%v", ok.Values, bad.Values)
	}
}

func TestHostChangeRecord(t *testing.T) {
	rec := HostChange(censysx.HostChange{Kind: "changed", Port: 443, Transport: "tcp", Protocol: "HTTP", Field: "software", Before: "a", After: "b"})
	agree(t, "change", rec)
	if strings.Join(rec.Values, "|") != "changed|443|tcp|HTTP|software|a|b" {
		t.Errorf("values = %v", rec.Values)
	}
}

func TestMemberAndAccountRecords(t *testing.T) {
	login := t0
	m := Member(components.OrganizationMember{
		Email: "a@x.test", FirstName: "Ann", LastName: "Lee", Roles: []string{"admin", "api"},
		ModuleRoles: []components.MemberModuleRole{{Module: "core", Role: "analyst"}}, LatestLoginTime: &login,
	})
	agree(t, "member", m)
	if strings.Join(m.Values, "|") != "a@x.test|Ann Lee|admin,api|core:analyst|"+t0s {
		t.Errorf("values = %v", m.Values)
	}
	if Member(components.OrganizationMember{Email: "x"}).Values[1] != "" {
		t.Error("a member with no name has an empty name column")
	}

	org := &components.OrganizationDetails{UID: "o1", Name: "Acme",
		MemberCounts: &components.MemberCounts{Total: 4}, Modules: []components.OrganizationModule{{Module: "core"}, {Module: "ai"}}}
	acc := Account(org, &censysx.Balance{Scope: "organization", Credits: 9, Renews: &login})
	agree(t, "account", acc)
	if strings.Join(acc.Values, "|") != "o1|Acme|organization|9|"+t0s+"|4|core,ai" {
		t.Errorf("values = %v", acc.Values)
	}
	free := Account(nil, &censysx.Balance{Scope: "user", Credits: 100})
	agree(t, "free account", free)
	if free.Values[0] != "" || free.Values[3] != "100" {
		t.Errorf("free values = %v", free.Values)
	}
	agree(t, "nothing known", Account(nil, nil))
}

func TestCollectionRecords(t *testing.T) {
	c := Collection(components.Collection{ID: "c1", Name: "n", Status: "active", Privacy: "private", TotalAssets: 5,
		AddedAssets24Hours: 1, RemovedAssets24Hours: 2, Query: "q"})
	agree(t, "collection", c)
	if strings.Join(c.Values, "|") != "c1|n|active|private|5|1|2|q" {
		t.Errorf("values = %v", c.Values)
	}

	old := components.OldStatus("active")
	reason := "why"
	for name, tc := range map[string]struct {
		ev   components.CollectionEvent
		want string
	}{
		"asset":          {components.CollectionEvent{AssetChange: &components.EventAssetChange{ChangeType: "added", EventTime: t0, Reason: "r"}}, t0s + "|asset|added|r"},
		"status":         {components.CollectionEvent{StatusChange: &components.EventStatusChange{NewStatus: "paused", OldStatus: &old, EventTime: t0, Reason: &reason}}, t0s + "|status|active -> paused|why"},
		"status no prev": {components.CollectionEvent{StatusChange: &components.EventStatusChange{NewStatus: "active", EventTime: t0}}, t0s + "|status|active|"},
		"empty":          {components.CollectionEvent{}, "|||"},
	} {
		rec := CollectionEvent(tc.ev)
		agree(t, name, rec)
		if got := strings.Join(rec.Values, "|"); got != tc.want {
			t.Errorf("%s = %q, want %q", name, got, tc.want)
		}
	}
}

func TestTagCommentOperationRecords(t *testing.T) {
	desc := "d"
	tag := Tag(components.Tag{ID: "t1", Name: "n", Privacy: "shared", Description: &desc, CreatedBy: "u", CreatedAt: t0})
	agree(t, "tag", tag)
	if strings.Join(tag.Values, "|") != "t1|n|shared|d|u|"+t0s {
		t.Errorf("tag = %v", tag.Values)
	}

	as := TagAssignment(components.TagAssignment{ID: "a1", TagID: "t1", AssetID: "198.51.100.1", AssetType: "host", CreatedAt: t0})
	agree(t, "assignment", as)
	if strings.Join(as.Values, "|") != "a1|t1|198.51.100.1|host|"+t0s {
		t.Errorf("assignment = %v", as.Values)
	}

	msg, errMsg := "working", "oops"
	op := TagOperation(components.TagOperation{ID: "o1", TagName: "n", Type: "bulk_create", Status: "failed",
		ProcessedCount: 3, TotalCount: 10, SuccessfulCount: 2, StatusMessage: &msg, ErrorMessage: &errMsg})
	agree(t, "operation", op)
	if strings.Join(op.Values, "|") != "o1|n|bulk_create|failed|3/10|2|working oops" {
		t.Errorf("operation = %v", op.Values)
	}

	cm := Comment(components.Comment{ID: "c1", AssetID: "a", AssetType: "host", Body: "text", CreatedBy: "u", CreatedAt: t0})
	agree(t, "comment", cm)
	if strings.Join(cm.Values, "|") != "c1|a|host|text|u|"+t0s {
		t.Errorf("comment = %v", cm.Values)
	}
}

func TestThreatAndCenseyeRecords(t *testing.T) {
	name, added := "Cobalt Strike", t0
	th := Threat(components.ThreatListItem{ID: "t1", Name: &name, HostCount: 7, WebCount: 2, Count: 9, AddedAt: &added})
	agree(t, "threat", th)
	if strings.Join(th.Values, "|") != "t1|Cobalt Strike|7|2|9|"+t0s+"|" {
		t.Errorf("threat = %v", th.Values)
	}

	n, host, web, cert := 4, "198.51.100.1", "a.test:443", "ff"
	for _, tc := range []struct {
		target components.CenseyeTarget
		want   string
	}{
		{components.CenseyeTarget{HostID: &host}, host},
		{components.CenseyeTarget{WebpropertyID: &web}, web},
		{components.CenseyeTarget{CertificateID: &cert}, cert},
		{components.CenseyeTarget{}, ""},
	} {
		rec := CenseyeJob(components.CenseyeJob{JobID: "j1", State: "completed", ResultCount: &n, Target: tc.target})
		agree(t, "job", rec)
		if rec.Values[1] != tc.want || rec.Values[3] != "4" {
			t.Errorf("job = %v, want target %q", rec.Values, tc.want)
		}
	}
	if CenseyeJob(components.CenseyeJob{JobID: "j"}).Values[3] != "" {
		t.Error("an unknown result count is blank")
	}

	pairs := []components.FieldValuePair{{Field: "a", Value: "1"}, {Field: "b", Value: "2"}}
	r := CenseyeResult(components.CenseyeResult{Count: 12.5, FieldValuePairs: pairs})
	agree(t, "result", r)
	if r.Values[0] != "12.5" || r.Values[1] != "a=1; b=2" {
		t.Errorf("result = %v", r.Values)
	}
	vc := ValueCount(pairs, 3)
	agree(t, "value count", vc)
	if vc.Values[0] != "3" || vc.Values[1] != "a=1; b=2" {
		t.Errorf("value count = %v", vc.Values)
	}
}
