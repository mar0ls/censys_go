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

// call is one recorded request.
type call struct{ Method, Path, Query, Body string }

// scriptedAPI answers by "METHOD /path" with a status and a JSON body, so tests
// can reproduce the real API's 201s and 204s, and records what it was sent.
func scriptedAPI(t *testing.T, routes map[string]struct {
	Status int
	Body   any
}) (string, *[]call) {
	t.Helper()
	var calls []call
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		calls = append(calls, call{r.Method, r.URL.Path, r.URL.RawQuery, string(raw)})
		rt, ok := routes[r.Method+" "+r.URL.Path]
		if !ok {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{"status": 404, "title": "Not Found"})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if rt.Status != 0 {
			w.WriteHeader(rt.Status)
		}
		if rt.Body != nil {
			_ = json.NewEncoder(w).Encode(rt.Body)
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL, &calls
}

type resp = struct {
	Status int
	Body   any
}

func tagBody(id, name string) map[string]any {
	return map[string]any{"result": map[string]any{
		"id": id, "name": name, "privacy": "private", "created_by": "u1", "description": "d",
		"created_at": "2026-01-01T00:00:00Z", "updated_at": "2026-01-01T00:00:00Z",
	}}
}

func assignmentBody(id, asset string) map[string]any {
	return map[string]any{"id": id, "tag_id": "t1", "asset_id": asset, "asset_type": "host",
		"created_at": "2026-01-01T00:00:00Z", "created_by": "u", "platform_ref": "r"}
}

func TestTagsListGetCreateUpdateDelete(t *testing.T) {
	api, calls := scriptedAPI(t, map[string]resp{
		"GET /v3/tags":       {Body: map[string]any{"result": map[string]any{"tags": []any{tagBody("t1", "one")["result"]}, "total_size": 1}}},
		"GET /v3/tags/t1":    {Body: tagBody("t1", "one")},
		"POST /v3/tags":      {Status: 201, Body: tagBody("t9", "made")},
		"PATCH /v3/tags/t1":  {Body: tagBody("t1", "renamed")},
		"PUT /v3/tags/t1":    {Body: tagBody("t1", "renamed")},
		"DELETE /v3/tags/t1": {Status: 204},
	})

	stdout, stderr, err := runCLI(t, api, "", "tags", "list", "--name", "on", "--privacy", "private", "--created-by", "u1", "--format", "csv")
	if err != nil || !strings.Contains(stdout, "t1,one,private,d,u1,2026-01-01T00:00:00Z") || !strings.Contains(stderr, "1 tags; 1 page(s)") {
		t.Errorf("list: err=%v\n%s\n%s", err, stdout, stderr)
	}
	if q := (*calls)[0].Query; !strings.Contains(q, "name=on") || !strings.Contains(q, "created_by=u1") || !strings.Contains(q, "privacy=private") {
		t.Errorf("list query = %q", q)
	}

	if out, _, err := runCLI(t, api, "", "tags", "get", "t1"); err != nil || !strings.Contains(out, `"name":"one"`) {
		t.Errorf("get: %v\n%s", err, out)
	}
	if _, stderr, err := runCLI(t, api, "", "tags", "create", "--name", "made", "--description", "d"); err != nil || !strings.Contains(stderr, "tag t9 created") {
		t.Errorf("create: %v\n%s", err, stderr)
	}
	if out, _, err := runCLI(t, api, "", "tags", "update", "t1", "--name", "renamed"); err != nil || !strings.Contains(out, "renamed") {
		t.Errorf("update: %v\n%s", err, out)
	}

	before := len(*calls)
	if _, _, err := runCLI(t, api, "", "tags", "delete", "t1"); !errors.Is(err, ErrUsage) || len(*calls) != before {
		t.Errorf("delete without --yes must send nothing: %v", err)
	}
	if _, stderr, err := runCLI(t, api, "", "tags", "delete", "t1", "--yes"); err != nil || !strings.Contains(stderr, "tag t1 deleted") {
		t.Errorf("delete: %v\n%s", err, stderr)
	}
}

func TestTagsAssignAndAssignments(t *testing.T) {
	api, calls := scriptedAPI(t, map[string]resp{
		"POST /v3/tags/t1/assignments":      {Status: 201, Body: map[string]any{"result": assignmentBody("a1", "198.51.100.1")}},
		"GET /v3/tags/t1/assignments":       {Body: map[string]any{"result": map[string]any{"assignments": []any{assignmentBody("a1", "198.51.100.1")}, "total_size": 1}}},
		"DELETE /v3/tags/t1/assignments/a1": {Status: 204},
		"POST /v3/tags/t1/assignments/bulk-create": {Status: 202, Body: map[string]any{"result": map[string]any{
			"id": "o1", "tag_id": "t1", "tag_name": "x", "status": "running", "type": "bulk_create", "created_at": "2026-01-01T00:00:00Z",
			"processed_count": 5, "successful_count": 4, "total_count": 10, "status_message": "working"}}},
		"GET /v3/tags/t1/operations/o1": {Body: map[string]any{"result": map[string]any{
			"id": "o1", "tag_id": "t1", "tag_name": "x", "status": "succeeded", "type": "bulk_create", "created_at": "2026-01-01T00:00:00Z",
			"processed_count": 10, "successful_count": 10, "total_count": 10}}},
	})

	// One asset succeeds, one is unknown to the API.
	stdout, stderr, err := runCLI(t, api, "", "tags", "assign", "t1", "198.51.100.1", "--format", "csv")
	if err != nil || !strings.Contains(stdout, "a1,t1,198.51.100.1,host") || !strings.Contains(stderr, "1 assets tagged, 0 failed") {
		t.Errorf("assign: %v\n%s\n%s", err, stdout, stderr)
	}
	if !strings.Contains((*calls)[0].Body, `"asset_id":"198.51.100.1"`) {
		t.Errorf("body = %s", (*calls)[0].Body)
	}

	if out, _, err := runCLI(t, api, "", "tags", "assignments", "t1", "--asset", "198.51.100.1", "--format", "csv"); err != nil || !strings.Contains(out, "a1,t1") {
		t.Errorf("assignments: %v\n%s", err, out)
	}
	if _, stderr, err := runCLI(t, api, "", "tags", "unassign", "t1", "a1"); err != nil || !strings.Contains(stderr, "assignment a1 removed") {
		t.Errorf("unassign: %v\n%s", err, stderr)
	}

	_, stderr, err = runCLI(t, api, "", "tags", "bulk-assign", "t1", "--query", "host.services.port=22", "--max", "10")
	if err != nil || !strings.Contains(stderr, "censys_go tags operation t1 o1") {
		t.Errorf("bulk-assign: %v\n%s", err, stderr)
	}
	if out, _, err := runCLI(t, api, "", "tags", "operation", "t1", "o1", "--format", "csv"); err != nil || !strings.Contains(out, "o1,x,bulk_create,succeeded,10/10,10") {
		t.Errorf("operation: %v\n%s", err, out)
	}
}

func TestTagsAssignReportsPartialFailure(t *testing.T) {
	api, _ := scriptedAPI(t, map[string]resp{
		"POST /v3/tags/t1/assignments": {Status: 201, Body: map[string]any{"result": assignmentBody("a1", "x")}},
	})
	// Both go to the same route and succeed; a failing run is covered below.
	if _, stderr, err := runCLI(t, api, "", "tags", "assign", "t1", "a", "b"); err != nil || !strings.Contains(stderr, "2 assets tagged, 0 failed") {
		t.Errorf("err=%v\n%s", err, stderr)
	}

	nothing, _ := scriptedAPI(t, nil)
	_, stderr, err := runCLI(t, nothing, "", "tags", "assign", "t1", "a", "b")
	if err == nil || !strings.Contains(stderr, "0 assets tagged, 2 failed") {
		t.Errorf("a run that tagged nothing must fail: err=%v\n%s", err, stderr)
	}
	if _, _, err := runCLI(t, failingAPI(t, 401), "", "tags", "assign", "t1", "a", "b"); err == nil {
		t.Error("bad credentials must stop the run")
	}
}

func TestCommentsFlow(t *testing.T) {
	comment := map[string]any{"id": "c1", "asset_id": "198.51.100.1", "asset_type": "host", "body": "seen in IR-42",
		"created_at": "2026-01-01T00:00:00Z", "updated_at": "2026-01-01T00:00:00Z", "created_by": "u", "platform_ref": "r"}
	api, calls := scriptedAPI(t, map[string]resp{
		"GET /v3/comments":       {Body: map[string]any{"result": map[string]any{"comments": []any{comment}, "total_size": 1}}},
		"POST /v3/comments":      {Status: 201, Body: map[string]any{"result": comment}},
		"PUT /v3/comments/c1":    {Body: map[string]any{"result": comment}},
		"PATCH /v3/comments/c1":  {Body: map[string]any{"result": comment}},
		"DELETE /v3/comments/c1": {Status: 204},
	})

	out, stderr, err := runCLI(t, api, "", "comments", "list", "--asset", "198.51.100.1", "--format", "csv")
	if err != nil || !strings.Contains(out, "c1,198.51.100.1,host,seen in IR-42") || !strings.Contains(stderr, "1 comments; 1 page(s)") {
		t.Errorf("list: %v\n%s\n%s", err, out, stderr)
	}
	if _, _, err := runCLI(t, api, "", "comments", "add", "198.51.100.1", "seen", "in", "IR-42"); err != nil {
		t.Errorf("add: %v", err)
	}
	if body := (*calls)[len(*calls)-1].Body; !strings.Contains(body, `"body":"seen in IR-42"`) {
		t.Errorf("the words after the asset should be joined into one comment: %s", body)
	}
	if _, _, err := runCLI(t, api, "", "comments", "update", "c1", "edited", "text"); err != nil {
		t.Errorf("update: %v", err)
	}
	before := len(*calls)
	if _, _, err := runCLI(t, api, "", "comments", "delete", "c1"); !errors.Is(err, ErrUsage) || len(*calls) != before {
		t.Errorf("delete without --yes must send nothing: %v", err)
	}
	if _, stderr, err := runCLI(t, api, "", "comments", "delete", "c1", "--yes"); err != nil || !strings.Contains(stderr, "comment c1 deleted") {
		t.Errorf("delete: %v\n%s", err, stderr)
	}
}

func TestTagsAndCommentsUsageErrors(t *testing.T) {
	for _, args := range [][]string{
		{"tags"}, {"tags", "explode"}, {"tags", "list", "x"}, {"tags", "get"}, {"tags", "create"},
		{"tags", "create", "x", "--name", "n"}, {"tags", "update"}, {"tags", "delete"}, {"tags", "assign", "t1"},
		{"tags", "assignments"}, {"tags", "unassign", "t1"}, {"tags", "bulk-assign", "t1"},
		{"tags", "bulk-assign", "t1", "--query", "q", "--max", "-1"}, {"tags", "operation", "t1"},
		{"comments"}, {"comments", "explode"}, {"comments", "list", "x"}, {"comments", "add", "a"},
		{"comments", "update", "c1"}, {"comments", "delete"}, {"comments", "delete", "a", "b"},
	} {
		if _, _, err := runCLI(t, "http://127.0.0.1:1", "", args...); !errors.Is(err, ErrUsage) {
			t.Errorf("%v: err = %v, want a usage error", args, err)
		}
	}
}

func TestTagsAndCommentsAPIFailures(t *testing.T) {
	api := failingAPI(t, http.StatusForbidden)
	for _, args := range [][]string{
		{"tags", "list"}, {"tags", "get", "t1"}, {"tags", "create", "--name", "n"}, {"tags", "update", "t1", "--name", "n"},
		{"tags", "delete", "t1", "--yes"}, {"tags", "assignments", "t1"}, {"tags", "unassign", "t1", "a1"},
		{"tags", "bulk-assign", "t1", "--query", "q"}, {"tags", "operation", "t1", "o1"},
		{"comments", "list"}, {"comments", "add", "a", "x"}, {"comments", "update", "c1", "x"}, {"comments", "delete", "c1", "--yes"},
	} {
		if _, _, err := runCLI(t, api, "", args...); err == nil {
			t.Errorf("%v: a refused request must be an error", args)
		}
	}
}

func TestAssignStopsWhenInterrupted(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, stderr, err := runCLICtx(ctx, t, failingAPI(t, 500), "", "tags", "assign", "t1", "a", "b")
	if !Interrupted(ctx, err) || !strings.Contains(stderr, "interrupted after 0 assets") {
		t.Errorf("err=%v\n%s", err, stderr)
	}
}
