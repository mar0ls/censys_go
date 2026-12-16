package censysx

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/censys/censys-sdk-go/models/components"
)

func collection(id, name string) map[string]any {
	return map[string]any{
		"id": id, "name": name, "query": "host.services.port=22", "description": "old", "privacy": "private",
		"status": "active", "total_assets": 5, "added_assets_24_hours": 1, "removed_assets_24_hours": 0,
		"create_time": day,
	}
}

func TestCollectionsListPaginatesAndFilters(t *testing.T) {
	c, s := newStub(t, "org", map[string][]route{"/v3/collections": {
		{body: result(map[string]any{"collections": []any{collection("c1", "one")}, "next_page_token": "p2"})},
		{body: result(map[string]any{"collections": []any{collection("c2", "two")}})},
	}})

	var ids []string
	pages, err := c.Collections(context.Background(), []string{"Active", "paused"},
		func(col components.Collection) error { ids = append(ids, col.ID); return nil })
	if err != nil || pages != 2 || strings.Join(ids, ",") != "c1,c2" {
		t.Fatalf("pages=%d ids=%v err=%v", pages, ids, err)
	}
	if got := s.calls[0].Query.Get("collection_statuses"); got != "active,paused" {
		t.Errorf("statuses = %q, want them normalised and comma-joined", got)
	}
	if s.calls[1].Query.Get("page_token") != "p2" {
		t.Error("the continuation token was not passed on")
	}

	if _, err := c.Collections(context.Background(), []string{"bogus"}, nil); err == nil {
		t.Error("an unknown status must be rejected before any request")
	}
}

func TestCollectionsListErrors(t *testing.T) {
	ctx := context.Background()
	nop := func(components.Collection) error { return nil }

	denied, _ := newStub(t, "org", nil)
	if _, err := denied.Collections(ctx, nil, nop); !IsNotFound(err) {
		t.Errorf("err = %v", err)
	}
	empty, _ := newStub(t, "org", map[string][]route{"/v3/collections": {{body: map[string]any{}}}})
	if _, err := empty.Collections(ctx, nil, nop); err == nil || !strings.Contains(err.Error(), "no result") {
		t.Errorf("err = %v", err)
	}
	stop := errors.New("stop")
	one, _ := newStub(t, "org", map[string][]route{"/v3/collections": ok(map[string]any{"collections": []any{collection("c1", "one")}})})
	if _, err := one.Collections(ctx, nil, func(components.Collection) error { return stop }); !errors.Is(err, stop) {
		t.Errorf("err = %v", err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := one.Collections(cancelled, nil, nop); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v", err)
	}
}

func TestCollectionGetCreateDelete(t *testing.T) {
	ctx := context.Background()
	c, s := newStub(t, "org", map[string][]route{
		"/v3/collections/c1": {{body: result(collection("c1", "one"))}},
		"/v3/collections":    {{body: result(collection("c9", "new"))}},
	})

	col, err := c.Collection(ctx, " c1 ")
	if err != nil || col.Name != "one" {
		t.Fatalf("Collection = %+v, %v", col, err)
	}
	if _, err := c.Collection(ctx, " "); err == nil {
		t.Error("an empty ID must be rejected")
	}

	created, err := c.CreateCollection(ctx, CollectionParams{Name: "new", Query: "host.services.port=22", Description: "d", Privacy: "SHARED"})
	if err != nil || created.ID != "c9" {
		t.Fatalf("CreateCollection = %+v, %v", created, err)
	}
	var body map[string]any
	_ = json.Unmarshal([]byte(s.last().Body), &body)
	if body["name"] != "new" || body["privacy"] != "shared" || body["description"] != "d" || s.last().Method != http.MethodPost {
		t.Errorf("body = %v (%s)", body, s.last().Method)
	}

	if _, err := c.CreateCollection(ctx, CollectionParams{Query: "q"}); err == nil {
		t.Error("a missing name must be rejected")
	}
	if _, err := c.CreateCollection(ctx, CollectionParams{Name: "n"}); err == nil {
		t.Error("a missing query must be rejected")
	}
	if _, err := c.CreateCollection(ctx, CollectionParams{Name: "n", Query: "q", Privacy: "public"}); err == nil {
		t.Error("an unknown privacy must be rejected")
	}

	// Default privacy is private.
	if _, err := c.CreateCollection(ctx, CollectionParams{Name: "n", Query: "q"}); err != nil {
		t.Fatal(err)
	}
	_ = json.Unmarshal([]byte(s.last().Body), &body)
	if body["privacy"] != "private" {
		t.Errorf("privacy = %v", body["privacy"])
	}

	deleter, ds := newStub(t, "org", map[string][]route{"/v3/collections/c1": {{status: http.StatusNoContent}}})
	if err := deleter.DeleteCollection(ctx, "c1"); err != nil || ds.last().Method != http.MethodDelete {
		t.Errorf("delete: %v (%s)", err, ds.last().Method)
	}
	if err := deleter.DeleteCollection(ctx, ""); err == nil {
		t.Error("an empty ID must be rejected")
	}
	missing, _ := newStub(t, "org", nil)
	if err := missing.DeleteCollection(ctx, "c1"); !IsNotFound(err) {
		t.Errorf("err = %v", err)
	}
	if _, err := missing.Collection(ctx, "c1"); !IsNotFound(err) {
		t.Errorf("err = %v", err)
	}
	if _, err := missing.CreateCollection(ctx, CollectionParams{Name: "n", Query: "q"}); !IsNotFound(err) {
		t.Errorf("err = %v", err)
	}
	empty, _ := newStub(t, "org", map[string][]route{
		"/v3/collections/c1": {{body: map[string]any{}}}, "/v3/collections": {{body: map[string]any{}}},
	})
	if _, err := empty.Collection(ctx, "c1"); err == nil {
		t.Error("an empty result must be an error")
	}
	if _, err := empty.CreateCollection(ctx, CollectionParams{Name: "n", Query: "q"}); err == nil {
		t.Error("an empty result must be an error")
	}
}

func TestUpdateCollectionKeepsUntouchedFields(t *testing.T) {
	ctx := context.Background()
	c, s := newStub(t, "org", map[string][]route{"/v3/collections/c1": {
		{body: result(collection("c1", "one"))}, // GET
		{body: result(collection("c1", "renamed"))},
	}})

	col, err := c.UpdateCollection(ctx, "c1", CollectionParams{Name: "renamed"})
	if err != nil || col.Name != "renamed" {
		t.Fatalf("UpdateCollection = %+v, %v", col, err)
	}
	var body map[string]any
	_ = json.Unmarshal([]byte(s.last().Body), &body)
	if s.last().Method != http.MethodPut && s.last().Method != http.MethodPatch && s.last().Method != http.MethodPost {
		t.Errorf("method = %s", s.last().Method)
	}
	if body["name"] != "renamed" || body["query"] != "host.services.port=22" || body["description"] != "old" || body["privacy"] != "private" {
		t.Errorf("the fields that were not edited must be sent back unchanged: %v", body)
	}

	both, bs := newStub(t, "org", map[string][]route{"/v3/collections/c1": {
		{body: result(collection("c1", "one"))}, {body: result(collection("c1", "one"))},
	}})
	if _, err := both.UpdateCollection(ctx, "c1", CollectionParams{Query: "host.services.port=80", Description: "new", Privacy: "shared"}); err != nil {
		t.Fatal(err)
	}
	_ = json.Unmarshal([]byte(bs.last().Body), &body)
	if body["query"] != "host.services.port=80" || body["description"] != "new" || body["privacy"] != "shared" || body["name"] != "one" {
		t.Errorf("body = %v", body)
	}

	if _, err := c.UpdateCollection(ctx, "c1", CollectionParams{}); err == nil {
		t.Error("an update that changes nothing must be rejected")
	}
	if _, err := c.UpdateCollection(ctx, "", CollectionParams{Name: "x"}); err == nil {
		t.Error("an empty ID must be rejected")
	}
	bad, _ := newStub(t, "org", map[string][]route{"/v3/collections/c1": ok(collection("c1", "one"))})
	if _, err := bad.UpdateCollection(ctx, "c1", CollectionParams{Privacy: "public"}); err == nil {
		t.Error("an unknown privacy must be rejected")
	}
	missing, _ := newStub(t, "org", nil)
	if _, err := missing.UpdateCollection(ctx, "c1", CollectionParams{Name: "x"}); !IsNotFound(err) {
		t.Errorf("err = %v", err)
	}
	// The read succeeds but the write fails.
	half, _ := newStub(t, "org", map[string][]route{"/v3/collections/c1": {
		{body: result(collection("c1", "one"))}, problem(403)[0],
	}})
	if _, err := half.UpdateCollection(ctx, "c1", CollectionParams{Name: "x"}); !IsAuth(err) {
		t.Errorf("err = %v", err)
	}
	emptyWrite, _ := newStub(t, "org", map[string][]route{"/v3/collections/c1": {
		{body: result(collection("c1", "one"))}, {body: map[string]any{}},
	}})
	if _, err := emptyWrite.UpdateCollection(ctx, "c1", CollectionParams{Name: "x"}); err == nil {
		t.Error("an empty result must be an error")
	}
}

func TestCollectionSearchAndAggregate(t *testing.T) {
	ctx := context.Background()
	c, s := newStub(t, "org", map[string][]route{
		"/v3/collections/c1/search/query":     ok(map[string]any{"total_hits": 0, "hits": []any{}}),
		"/v3/collections/c1/search/aggregate": ok(map[string]any{"total_count": 3, "buckets": []any{map[string]any{"key": "PL", "count": 3}}}),
	})

	if _, err := c.Search(ctx, SearchParams{Query: "x", Collection: "c1"}, ""); err != nil {
		t.Fatalf("Search: %v", err)
	}
	if s.last().Path != "/v3/collections/c1/search/query" {
		t.Errorf("a collection search hit %s", s.last().Path)
	}

	res, err := c.AggregateCollection(ctx, "c1", "x", "host.location.country", 5)
	if err != nil || res.GetTotalCount() != 3 {
		t.Fatalf("AggregateCollection = %+v, %v", res, err)
	}
	if _, err := c.AggregateCollection(ctx, "", "x", "f", 5); err == nil {
		t.Error("an empty ID must be rejected")
	}
	if _, err := c.AggregateCollection(ctx, "c1", "x", "", 5); err == nil {
		t.Error("an empty field must be rejected")
	}

	missing, _ := newStub(t, "org", nil)
	if _, err := missing.Search(ctx, SearchParams{Query: "x", Collection: "c1"}, ""); !IsNotFound(err) {
		t.Errorf("err = %v", err)
	}
	if _, err := missing.AggregateCollection(ctx, "c1", "x", "f", 1); !IsNotFound(err) {
		t.Errorf("err = %v", err)
	}
	empty, _ := newStub(t, "org", map[string][]route{
		"/v3/collections/c1/search/query":     {{body: map[string]any{}}},
		"/v3/collections/c1/search/aggregate": {{body: map[string]any{}}},
	})
	if _, err := empty.Search(ctx, SearchParams{Query: "x", Collection: "c1"}, ""); err == nil {
		t.Error("an empty result must be an error")
	}
	if _, err := empty.AggregateCollection(ctx, "c1", "x", "f", 1); err == nil {
		t.Error("an empty result must be an error")
	}
}

func TestCollectionEvents(t *testing.T) {
	ctx := context.Background()
	asset := map[string]any{"asset_change": map[string]any{"change_type": "added", "event_time": day, "reason": "matched"}}
	status := map[string]any{"status_change": map[string]any{"new_status": "paused", "old_status": "active", "event_time": day}}
	c, s := newStub(t, "org", map[string][]route{"/v3/collections/c1/events": {
		{body: result(map[string]any{"events": []any{asset}, "next_page": "n2"})},
		{body: result(map[string]any{"events": []any{status}})},
	}})

	var n int
	pages, err := c.CollectionEvents(ctx, "c1", CollectionEventParams{
		Kinds: []string{"Asset"}, Start: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), End: time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC),
	}, func(components.CollectionEvent) error { n++; return nil })
	if err != nil || pages != 2 || n != 2 {
		t.Fatalf("pages=%d n=%d err=%v", pages, n, err)
	}
	q := s.calls[0].Query
	if q.Get("change_types") != "asset" || q.Get("start_time") != "2026-01-01T00:00:00Z" || q.Get("end_time") != "2026-02-01T00:00:00Z" {
		t.Errorf("query = %v", q)
	}
	if s.calls[1].Query.Get("page_token") != "n2" {
		t.Error("the continuation token was not passed on")
	}

	limited, _ := newStub(t, "org", map[string][]route{"/v3/collections/c1/events": {
		{body: result(map[string]any{"events": []any{}, "next_page": "n2"})}, {body: result(map[string]any{"events": []any{}})},
	}})
	if p, err := limited.CollectionEvents(ctx, "c1", CollectionEventParams{MaxPages: 1}, func(components.CollectionEvent) error { return nil }); err != nil || p != 1 {
		t.Errorf("MaxPages: pages=%d err=%v", p, err)
	}

	nop := func(components.CollectionEvent) error { return nil }
	if _, err := c.CollectionEvents(ctx, "", CollectionEventParams{}, nop); err == nil {
		t.Error("an empty ID must be rejected")
	}
	if _, err := c.CollectionEvents(ctx, "c1", CollectionEventParams{Kinds: []string{"other"}}, nop); err == nil {
		t.Error("an unknown kind must be rejected")
	}
	missing, _ := newStub(t, "org", nil)
	if _, err := missing.CollectionEvents(ctx, "c1", CollectionEventParams{}, nop); !IsNotFound(err) {
		t.Errorf("err = %v", err)
	}
	empty, _ := newStub(t, "org", map[string][]route{"/v3/collections/c1/events": {{body: map[string]any{}}}})
	if _, err := empty.CollectionEvents(ctx, "c1", CollectionEventParams{}, nop); err == nil {
		t.Error("an empty result must be an error")
	}
	stop := errors.New("stop")
	one, _ := newStub(t, "org", map[string][]route{"/v3/collections/c1/events": ok(map[string]any{"events": []any{asset}})})
	if _, err := one.CollectionEvents(ctx, "c1", CollectionEventParams{}, func(components.CollectionEvent) error { return stop }); !errors.Is(err, stop) {
		t.Errorf("err = %v", err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := one.CollectionEvents(cancelled, "c1", CollectionEventParams{}, nop); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v", err)
	}
}
