package cli

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func colJSON(id, name string) map[string]any {
	return map[string]any{
		"id": id, "name": name, "query": "host.services.port=22", "description": "d", "privacy": "private",
		"status": "active", "total_assets": 5, "added_assets_24_hours": 1, "removed_assets_24_hours": 0,
		"create_time": "2026-01-01T00:00:00Z",
	}
}

func TestCollectionsListAndGet(t *testing.T) {
	api, _ := stubAPI(t, map[string]any{
		"/v3/collections":    map[string]any{"result": map[string]any{"collections": []any{colJSON("c1", "one"), colJSON("c2", "two")}}},
		"/v3/collections/c1": map[string]any{"result": colJSON("c1", "one")},
	})

	stdout, stderr, err := runCLI(t, api, "", "collections", "list", "--status", "active", "--format", "csv")
	if err != nil || !strings.Contains(stdout, "c1,one,active,private,5,1,0,host.services.port=22") || !strings.Contains(stderr, "2 collections; 1 page(s)") {
		t.Errorf("list: err=%v\n%s\n%s", err, stdout, stderr)
	}
	stdout, _, err = runCLI(t, api, "", "collections", "get", "c1")
	if err != nil || !strings.Contains(stdout, `"name":"one"`) {
		t.Errorf("get: err=%v\n%s", err, stdout)
	}
}

func TestCollectionsCreateUpdateDelete(t *testing.T) {
	var methods, bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		methods = append(methods, r.Method+" "+r.URL.Path)
		bodies = append(bodies, string(raw))
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"result": colJSON("c9", "made")})
	}))
	t.Cleanup(srv.Close)

	_, stderr, err := runCLI(t, srv.URL, "", "collections", "create", "--name", "made", "--query", "host.services.port=22", "--privacy", "shared")
	if err != nil || !strings.Contains(stderr, "collection c9 created") || !strings.Contains(bodies[0], `"privacy":"shared"`) {
		t.Errorf("create: err=%v\n%s\n%v", err, stderr, bodies)
	}

	if _, _, err := runCLI(t, srv.URL, "", "collections", "update", "c9", "--name", "renamed"); err != nil {
		t.Errorf("update: %v", err)
	}

	before := len(methods)
	if _, _, err := runCLI(t, srv.URL, "", "collections", "delete", "c9"); !errors.Is(err, ErrUsage) || len(methods) != before {
		t.Errorf("delete without --yes: err=%v; nothing may be sent", err)
	}
	if _, stderr, err := runCLI(t, srv.URL, "", "collections", "delete", "c9", "--yes"); err != nil || !strings.Contains(stderr, "deleted") {
		t.Errorf("delete: err=%v\n%s", err, stderr)
	}
	if last := methods[len(methods)-1]; last != "DELETE /v3/collections/c9" {
		t.Errorf("last request = %s", last)
	}
}

func TestCollectionsEvents(t *testing.T) {
	api, _ := stubAPI(t, map[string]any{"/v3/collections/c1/events": map[string]any{"result": map[string]any{"events": []any{
		map[string]any{"asset_change": map[string]any{"change_type": "added", "event_time": "2026-01-02T00:00:00Z", "reason": "matched"}},
		map[string]any{"status_change": map[string]any{"new_status": "paused", "old_status": "active", "event_time": "2026-01-03T00:00:00Z"}},
		map[string]any{},
	}}}})

	stdout, stderr, err := runCLI(t, api, "", "collections", "events", "c1", "--kind", "asset,status",
		"--since", "2026-01-01", "--until", "2026-02-01", "--pages", "1", "--format", "csv")
	if err != nil {
		t.Fatalf("Run: %v\n%s", err, stderr)
	}
	for _, want := range []string{"2026-01-02T00:00:00Z,asset,added,matched", "2026-01-03T00:00:00Z,status,active -> paused,"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout missing %q:\n%s", want, stdout)
		}
	}
	if !strings.Contains(stderr, "3 events; 1 page(s)") {
		t.Errorf("stderr:\n%s", stderr)
	}
}

func TestCollectionsUsageErrors(t *testing.T) {
	for _, args := range [][]string{
		{"collections"},
		{"collections", "explode"},
		{"collections", "list", "extra"},
		{"collections", "get"},
		{"collections", "get", "a", "b"},
		{"collections", "create"},
		{"collections", "create", "--name", "n"},
		{"collections", "create", "x", "--name", "n", "--query", "q"},
		{"collections", "update"},
		{"collections", "delete"},
		{"collections", "events"},
		{"collections", "events", "c1", "--since", "yesterday"},
		{"collections", "events", "c1", "--pages", "-1"},
	} {
		if _, _, err := runCLI(t, "http://127.0.0.1:1", "", args...); !errors.Is(err, ErrUsage) {
			t.Errorf("%v: err = %v, want a usage error", args, err)
		}
	}
}

func TestCollectionsAPIFailuresAndInterrupt(t *testing.T) {
	api := failingAPI(t, http.StatusForbidden)
	for _, args := range [][]string{
		{"collections", "list"},
		{"collections", "get", "c1"},
		{"collections", "create", "--name", "n", "--query", "q"},
		{"collections", "update", "c1", "--name", "n"},
		{"collections", "delete", "c1", "--yes"},
		{"collections", "events", "c1"},
	} {
		if _, _, err := runCLI(t, api, "", args...); err == nil {
			t.Errorf("%v: a refused request must be an error", args)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := runCLICtx(ctx, t, api, "", "collections", "events", "c1"); !Interrupted(ctx, err) {
		t.Errorf("err = %v, want an interrupt", err)
	}
}

func TestSearchAndAggregateInsideACollection(t *testing.T) {
	api, paths := stubAPI(t, map[string]any{
		"/v3/collections/c1/search/query":     searchBody([]string{"198.51.100.1"}, ""),
		"/v3/collections/c1/search/aggregate": map[string]any{"result": map[string]any{"total_count": 2, "buckets": []any{map[string]any{"key": "PL", "count": 2}}}},
	})
	stdout, stderr, err := runCLI(t, api, "", "search", "-q", "x", "--collection", "c1")
	if err != nil || !strings.Contains(stdout, "198.51.100.1") {
		t.Fatalf("search: err=%v\n%s", err, stderr)
	}
	if _, stderr, err := runCLI(t, api, "", "aggregate", "-q", "x", "--collection", "c1"); err != nil {
		t.Fatalf("aggregate: %v\n%s", err, stderr)
	}
	if len(*paths) != 2 || (*paths)[0] != "/v3/collections/c1/search/query" || (*paths)[1] != "/v3/collections/c1/search/aggregate" {
		t.Errorf("paths = %v", *paths)
	}
}
