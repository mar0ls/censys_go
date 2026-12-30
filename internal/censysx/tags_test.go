package censysx

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/censys/censys-sdk-go/models/components"
)

func tagJSON(id, name string) map[string]any {
	return map[string]any{"id": id, "name": name, "privacy": "private", "created_by": "u1", "created_at": day, "updated_at": day}
}

func TestTagsListFiltersAndPaginates(t *testing.T) {
	c, s := newStub(t, "org", map[string][]route{"/v3/tags": {
		{body: result(map[string]any{"tags": []any{tagJSON("t1", "one")}, "next_page_token": "p2", "total_size": 2})},
		{body: result(map[string]any{"tags": []any{tagJSON("t2", "two")}, "total_size": 2})},
	}})

	var ids []string
	pages, err := c.Tags(context.Background(), TagFilter{Name: "o", Privacy: "SHARED", CreatedBy: "u1"},
		func(tg components.Tag) error { ids = append(ids, tg.ID); return nil })
	if err != nil || pages != 2 || strings.Join(ids, ",") != "t1,t2" {
		t.Fatalf("pages=%d ids=%v err=%v", pages, ids, err)
	}
	q := s.calls[0].Query
	if q.Get("name") != "o" || q.Get("privacy") != "shared" || q.Get("created_by") != "u1" {
		t.Errorf("query = %v", q)
	}
	if s.calls[1].Query.Get("page_token") != "p2" {
		t.Error("the continuation token was not passed on")
	}
	if _, err := c.Tags(context.Background(), TagFilter{Privacy: "public"}, nil); err == nil {
		t.Error("an unknown privacy must be rejected")
	}
}

func TestTagCRUD(t *testing.T) {
	ctx := context.Background()
	c, s := newStub(t, "org", map[string][]route{
		"/v3/tags":    {{status: http.StatusCreated, body: result(tagJSON("t9", "made"))}, {status: http.StatusCreated, body: result(tagJSON("t9", "made"))}},
		"/v3/tags/t1": {{body: result(tagJSON("t1", "one"))}, {body: result(tagJSON("t1", "renamed"))}, {status: http.StatusNoContent}},
	})

	tag, err := c.Tag(ctx, " t1 ")
	if err != nil || tag.Name != "one" {
		t.Fatalf("Tag = %+v, %v", tag, err)
	}

	created, err := c.CreateTag(ctx, TagParams{Name: "made", Description: "d", Privacy: "shared"})
	if err != nil || created.ID != "t9" {
		t.Fatalf("CreateTag = %+v, %v", created, err)
	}
	var body map[string]any
	_ = json.Unmarshal([]byte(s.last().Body), &body)
	if body["name"] != "made" || body["privacy"] != "shared" || body["description"] != "d" {
		t.Errorf("body = %v", body)
	}
	if _, err := c.CreateTag(ctx, TagParams{Name: "n"}); err != nil {
		t.Fatal(err)
	}
	_ = json.Unmarshal([]byte(s.last().Body), &body)
	if body["privacy"] != "private" {
		t.Errorf("privacy should default to private: %v", body["privacy"])
	}

	updated, err := c.UpdateTag(ctx, "t1", TagParams{Name: "renamed", Privacy: "shared", Description: "x"})
	if err != nil || updated.Name != "renamed" {
		t.Fatalf("UpdateTag = %+v, %v", updated, err)
	}
	_ = json.Unmarshal([]byte(s.last().Body), &body)
	if body["name"] != "renamed" || body["privacy"] != "shared" || body["description"] != "x" {
		t.Errorf("body = %v", body)
	}
	if err := c.DeleteTag(ctx, "t1"); err != nil || s.last().Method != http.MethodDelete {
		t.Errorf("delete: %v (%s)", err, s.last().Method)
	}

	for name, fn := range map[string]func() error{
		"tag empty":      func() error { _, err := c.Tag(ctx, ""); return err },
		"create no name": func() error { _, err := c.CreateTag(ctx, TagParams{}); return err },
		"create privacy": func() error { _, err := c.CreateTag(ctx, TagParams{Name: "n", Privacy: "x"}); return err },
		"update empty":   func() error { _, err := c.UpdateTag(ctx, "t1", TagParams{}); return err },
		"update no id":   func() error { _, err := c.UpdateTag(ctx, "", TagParams{Name: "n"}); return err },
		"update privacy": func() error { _, err := c.UpdateTag(ctx, "t1", TagParams{Privacy: "x"}); return err },
		"delete empty":   func() error { return c.DeleteTag(ctx, "") },
	} {
		if err := fn(); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestTagErrorPaths(t *testing.T) {
	ctx := context.Background()
	missing, _ := newStub(t, "org", nil)
	empty, _ := newStub(t, "org", map[string][]route{
		"/v3/tags": {{body: map[string]any{}}}, "/v3/tags/t1": {{body: map[string]any{}}},
		"/v3/tags/t1/assignments": {{status: http.StatusCreated, body: map[string]any{}}}, "/v3/comments": {{status: http.StatusCreated, body: map[string]any{}}},
		"/v3/tags/t1/operations/o1": {{body: map[string]any{}}}, "/v3/tags/t1/assignments/bulk-create": {{status: http.StatusAccepted, body: map[string]any{}}},
	})

	nop := func(components.Tag) error { return nil }
	if _, err := missing.Tags(ctx, TagFilter{}, nop); !IsNotFound(err) {
		t.Errorf("Tags err = %v", err)
	}
	if _, err := empty.Tags(ctx, TagFilter{}, nop); err == nil || !strings.Contains(err.Error(), "no result") {
		t.Errorf("Tags err = %v", err)
	}
	if _, err := missing.Tag(ctx, "t1"); !IsNotFound(err) {
		t.Errorf("Tag err = %v", err)
	}
	if _, err := empty.Tag(ctx, "t1"); err == nil {
		t.Error("an empty result must be an error")
	}
	if _, err := missing.CreateTag(ctx, TagParams{Name: "n"}); !IsNotFound(err) {
		t.Errorf("CreateTag err = %v", err)
	}
	if _, err := missing.UpdateTag(ctx, "t1", TagParams{Name: "n"}); !IsNotFound(err) {
		t.Errorf("UpdateTag err = %v", err)
	}
	if err := missing.DeleteTag(ctx, "t1"); !IsNotFound(err) {
		t.Errorf("DeleteTag err = %v", err)
	}
	if _, err := missing.TagAssignments(ctx, "t1", "", func(components.TagAssignment) error { return nil }); !IsNotFound(err) {
		t.Errorf("TagAssignments err = %v", err)
	}
	if _, err := empty.TagAssignments(ctx, "t1", "", func(components.TagAssignment) error { return nil }); err == nil {
		t.Error("an empty result must be an error")
	}
	if _, err := missing.Comments(ctx, "", func(components.Comment) error { return nil }); !IsNotFound(err) {
		t.Errorf("Comments err = %v", err)
	}
	if _, err := empty.Comments(ctx, "", func(components.Comment) error { return nil }); err == nil {
		t.Error("an empty result must be an error")
	}
	if _, err := missing.TagOperation(ctx, "t1", "o1"); !IsNotFound(err) {
		t.Errorf("TagOperation err = %v", err)
	}
	if _, err := empty.TagOperation(ctx, "t1", "o1"); err == nil {
		t.Error("an empty result must be an error")
	}
	if _, err := missing.BulkAssignTag(ctx, "t1", "q", 0); !IsNotFound(err) {
		t.Errorf("BulkAssignTag err = %v", err)
	}
	if _, err := empty.BulkAssignTag(ctx, "t1", "q", 0); err == nil {
		t.Error("an empty result must be an error")
	}
}

func TestAssignmentsAndBulkOperations(t *testing.T) {
	ctx := context.Background()
	assignment := map[string]any{"id": "a1", "tag_id": "t1", "asset_id": "198.51.100.1", "asset_type": "host", "created_at": day, "created_by": "u", "platform_ref": "r"}
	op := map[string]any{"id": "o1", "tag_id": "t1", "tag_name": "x", "status": "running", "type": "bulk_create", "created_at": day,
		"processed_count": 5, "successful_count": 5, "total_count": 10}
	c, s := newStub(t, "org", map[string][]route{
		"/v3/tags/t1/assignments": {
			{status: http.StatusCreated, body: result(assignment)}, // POST create
			{body: result(map[string]any{"assignments": []any{assignment}, "total_size": 1})},
			{status: http.StatusNoContent},
		},
		"/v3/tags/t1/assignments/a1": {{status: http.StatusNoContent}},
		"/v3/tags/t1/operations/o1":  {{body: result(op)}},
	})

	a, err := c.AssignTag(ctx, "t1", "198.51.100.1")
	if err != nil || a.ID != "a1" {
		t.Fatalf("AssignTag = %+v, %v", a, err)
	}
	if !strings.Contains(s.last().Body, `"asset_id":"198.51.100.1"`) {
		t.Errorf("body = %s", s.last().Body)
	}

	var got []string
	if _, err := c.TagAssignments(ctx, "t1", "198.51.100.1", func(a components.TagAssignment) error { got = append(got, a.ID); return nil }); err != nil || len(got) != 1 {
		t.Fatalf("TagAssignments = %v, %v", got, err)
	}
	if s.last().Query.Get("asset_id") != "198.51.100.1" {
		t.Errorf("query = %v", s.last().Query)
	}

	if err := c.UnassignTag(ctx, "t1", "a1"); err != nil || s.last().Method != http.MethodDelete {
		t.Errorf("unassign: %v", err)
	}

	got2, err := c.TagOperation(ctx, "t1", "o1")
	if err != nil || got2.ProcessedCount != 5 {
		t.Fatalf("TagOperation = %+v, %v", got2, err)
	}

	for name, fn := range map[string]func() error{
		"assign no tag":    func() error { _, err := c.AssignTag(ctx, "", "a"); return err },
		"assign no asset":  func() error { _, err := c.AssignTag(ctx, "t1", " "); return err },
		"unassign no tag":  func() error { return c.UnassignTag(ctx, "", "a1") },
		"unassign no id":   func() error { return c.UnassignTag(ctx, "t1", "") },
		"assignments none": func() error { _, err := c.TagAssignments(ctx, "", "", nil); return err },
		"operation no tag": func() error { _, err := c.TagOperation(ctx, "", "o"); return err },
		"operation no id":  func() error { _, err := c.TagOperation(ctx, "t1", ""); return err },
		"bulk no tag":      func() error { _, err := c.BulkAssignTag(ctx, "", "q", 0); return err },
		"bulk no query":    func() error { _, err := c.BulkAssignTag(ctx, "t1", " ", 0); return err },
		"bulk negative":    func() error { _, err := c.BulkAssignTag(ctx, "t1", "q", -1); return err },
	} {
		if err := fn(); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}

	missing, _ := newStub(t, "org", nil)
	if _, err := missing.AssignTag(ctx, "t1", "a"); !IsNotFound(err) {
		t.Errorf("AssignTag err = %v", err)
	}
	if err := missing.UnassignTag(ctx, "t1", "a1"); !IsNotFound(err) {
		t.Errorf("UnassignTag err = %v", err)
	}
	emptyAssign, _ := newStub(t, "org", map[string][]route{"/v3/tags/t1/assignments": {{status: http.StatusCreated, body: map[string]any{}}}})
	if _, err := emptyAssign.AssignTag(ctx, "t1", "a"); err == nil {
		t.Error("an empty result must be an error")
	}
}

func TestBulkAssignSendsQueryAndLimit(t *testing.T) {
	op := map[string]any{"id": "o1", "tag_id": "t1", "tag_name": "x", "status": "pending", "type": "bulk_create", "created_at": day}
	c, s := newStub(t, "org", map[string][]route{"/v3/tags/t1/assignments/bulk-create": {{status: http.StatusAccepted, body: result(op)}, {status: http.StatusAccepted, body: result(op)}}})
	got, err := c.BulkAssignTag(context.Background(), "t1", " host.services.port=22 ", 50)
	if err != nil || got.ID != "o1" {
		t.Fatalf("BulkAssignTag = %+v, %v", got, err)
	}
	var body map[string]any
	_ = json.Unmarshal([]byte(s.last().Body), &body)
	if body["query"] != "host.services.port=22" || body["max_assets"] != float64(50) {
		t.Errorf("body = %v", body)
	}
	if _, err := c.BulkAssignTag(context.Background(), "t1", "q", 0); err != nil {
		t.Fatal(err)
	}
	body = nil
	_ = json.Unmarshal([]byte(s.last().Body), &body)
	if _, present := body["max_assets"]; present {
		t.Errorf("a zero limit must be omitted so the API chooses: %v", body)
	}
}

func TestComments(t *testing.T) {
	ctx := context.Background()
	comment := map[string]any{"id": "c1", "asset_id": "198.51.100.1", "asset_type": "host", "body": "seen in IR-42",
		"created_at": day, "updated_at": day, "created_by": "u", "platform_ref": "r"}
	c, s := newStub(t, "org", map[string][]route{
		"/v3/comments": {
			{body: result(map[string]any{"comments": []any{comment}, "next_page_token": "n2", "total_size": 2})},
			{body: result(map[string]any{"comments": []any{comment}, "total_size": 2})},
			{status: http.StatusCreated, body: result(comment)},
		},
		"/v3/comments/c1": {{body: result(comment)}, {status: http.StatusNoContent}},
	})

	var n int
	pages, err := c.Comments(ctx, "198.51.100.1", func(components.Comment) error { n++; return nil })
	if err != nil || pages != 2 || n != 2 {
		t.Fatalf("pages=%d n=%d err=%v", pages, n, err)
	}
	if q := s.calls[0].Query; q.Get("asset_id") != "198.51.100.1" || q.Get("order_by") != "create_time_asc" {
		t.Errorf("query = %v", q)
	}

	added, err := c.AddComment(ctx, "198.51.100.1", " seen in IR-42 ")
	if err != nil || added.ID != "c1" || !strings.Contains(s.last().Body, `"body":"seen in IR-42"`) {
		t.Fatalf("AddComment = %+v, %v (%s)", added, err, s.last().Body)
	}
	if _, err := c.UpdateComment(ctx, "c1", "edited"); err != nil {
		t.Fatalf("UpdateComment: %v", err)
	}
	if err := c.DeleteComment(ctx, "c1"); err != nil || s.last().Method != http.MethodDelete {
		t.Errorf("delete: %v", err)
	}

	for name, fn := range map[string]func() error{
		"add no asset":   func() error { _, err := c.AddComment(ctx, "", "x"); return err },
		"add no text":    func() error { _, err := c.AddComment(ctx, "a", " "); return err },
		"update no id":   func() error { _, err := c.UpdateComment(ctx, "", "x"); return err },
		"update no text": func() error { _, err := c.UpdateComment(ctx, "c1", ""); return err },
		"delete no id":   func() error { return c.DeleteComment(ctx, "") },
	} {
		if err := fn(); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}

	missing, _ := newStub(t, "org", nil)
	if _, err := missing.AddComment(ctx, "a", "x"); !IsNotFound(err) {
		t.Errorf("AddComment err = %v", err)
	}
	if _, err := missing.UpdateComment(ctx, "c1", "x"); !IsNotFound(err) {
		t.Errorf("UpdateComment err = %v", err)
	}
	if err := missing.DeleteComment(ctx, "c1"); !IsNotFound(err) {
		t.Errorf("DeleteComment err = %v", err)
	}
	empty, _ := newStub(t, "org", map[string][]route{"/v3/comments": {{status: http.StatusCreated, body: map[string]any{}}}, "/v3/comments/c1": {{body: map[string]any{}}}})
	if _, err := empty.AddComment(ctx, "a", "x"); err == nil {
		t.Error("an empty result must be an error")
	}
	if _, err := empty.UpdateComment(ctx, "c1", "x"); err == nil {
		t.Error("an empty result must be an error")
	}
}

func TestWalkStopsOnCallbackErrorAndCancellation(t *testing.T) {
	ctx := context.Background()
	next := "more"
	fetch := func(*string) ([]int, *string, error) { return []int{1, 2}, &next, nil }

	stop := errors.New("stop")
	if _, err := walk(ctx, 0, fetch, func(int) error { return stop }); !errors.Is(err, stop) {
		t.Errorf("err = %v", err)
	}
	pages, err := walk(ctx, 3, fetch, func(int) error { return nil })
	if err != nil || pages != 3 {
		t.Errorf("maxPages: pages=%d err=%v", pages, err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := walk(cancelled, 0, fetch, func(int) error { return nil }); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v", err)
	}
	boom := errors.New("boom")
	if _, err := walk(ctx, 0, func(*string) ([]int, *string, error) { return nil, nil, boom }, func(int) error { return nil }); !errors.Is(err, boom) {
		t.Errorf("err = %v", err)
	}
}
