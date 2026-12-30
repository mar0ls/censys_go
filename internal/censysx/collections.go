package censysx

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	censys "github.com/censys/censys-sdk-go"
	"github.com/censys/censys-sdk-go/models/components"
	"github.com/censys/censys-sdk-go/models/operations"
)

// Collection statuses and privacy levels the API accepts.
var (
	collectionStatuses = []string{"populating", "active", "paused", "archived"}
	collectionPrivacy  = []string{"private", "shared"}
)

// CollectionParams is the editable part of a collection. Empty fields mean
// "leave as is" when updating and "use the default" when creating.
type CollectionParams struct {
	Name        string
	Query       string
	Description string
	Privacy     string
}

// checkUID trims a collection ID and rejects an empty one.
func checkUID(uid string) (string, error) {
	uid = strings.TrimSpace(uid)
	if uid == "" {
		return "", errors.New("collection ID cannot be empty")
	}
	return uid, nil
}

// normalizeChoice lower-cases value and checks it against the allowed ones; kind
// names it in the error.
func normalizeChoice(kind, value string, allowed []string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(value))
	for _, a := range allowed {
		if v == a {
			return v, nil
		}
	}
	return "", fmt.Errorf("%s %q is not one of %s", kind, value, strings.Join(allowed, ", "))
}

// Collections walks the organization's collections, newest page first as the
// API returns them, optionally filtered by status.
func (c *Client) Collections(ctx context.Context, statuses []string, fn func(components.Collection) error) (pages int, err error) {
	req := operations.V3CollectionsCrudListRequest{PageSize: censys.Pointer(int64(100))}
	for _, st := range statuses {
		norm, err := normalizeChoice("status", st, collectionStatuses)
		if err != nil {
			return 0, err
		}
		req.CollectionStatuses = append(req.CollectionStatuses, operations.CollectionStatuses(norm))
	}

	for {
		if err := ctx.Err(); err != nil {
			return pages, err
		}
		resp, err := c.sdk.Collections.List(ctx, req)
		if err != nil {
			return pages, fmt.Errorf("list collections: %w", err)
		}
		pages++

		result := resp.GetResponseEnvelopeListCollectionsResponseV1().GetResult()
		if result == nil {
			return pages, fmt.Errorf("list collections: %w", errNoResult)
		}
		for _, col := range result.Collections {
			if err := fn(col); err != nil {
				return pages, err
			}
		}
		if result.NextPageToken == "" {
			return pages, nil
		}
		req.PageToken = censys.Pointer(result.NextPageToken)
	}
}

// Collection fetches one collection.
func (c *Client) Collection(ctx context.Context, uid string) (*components.Collection, error) {
	uid, err := checkUID(uid)
	if err != nil {
		return nil, err
	}
	resp, err := c.sdk.Collections.Get(ctx, operations.V3CollectionsCrudGetRequest{CollectionUID: uid})
	if err != nil {
		return nil, fmt.Errorf("collection %s: %w", uid, err)
	}
	col := resp.GetResponseEnvelopeCollection().GetResult()
	if col == nil {
		return nil, fmt.Errorf("collection %s: %w", uid, errNoResult)
	}
	return col, nil
}

// CreateCollection creates a collection from a CenQL query. Name and query are
// required; privacy defaults to private.
func (c *Client) CreateCollection(ctx context.Context, p CollectionParams) (*components.Collection, error) {
	if strings.TrimSpace(p.Name) == "" {
		return nil, errors.New("collection name cannot be empty")
	}
	if strings.TrimSpace(p.Query) == "" {
		return nil, errors.New("collection query cannot be empty")
	}
	privacy := components.CrudCreateInputBodyPrivacyPrivate
	if p.Privacy != "" {
		norm, err := normalizeChoice("privacy", p.Privacy, collectionPrivacy)
		if err != nil {
			return nil, err
		}
		privacy = components.CrudCreateInputBodyPrivacy(norm)
	}

	body := &components.CrudCreateInputBody{Name: p.Name, Query: p.Query, Privacy: &privacy}
	if p.Description != "" {
		body.Description = censys.Pointer(p.Description)
	}
	resp, err := c.sdk.Collections.Create(ctx, operations.V3CollectionsCrudCreateRequest{CrudCreateInputBody: body})
	if err != nil {
		return nil, fmt.Errorf("create collection: %w", err)
	}
	col := resp.GetResponseEnvelopeCollection().GetResult()
	if col == nil {
		return nil, fmt.Errorf("create collection: %w", errNoResult)
	}
	return col, nil
}

// UpdateCollection changes the fields that are set in p and keeps the rest.
// The API replaces a collection wholesale, so this reads the current one first
// and sends it back with the edits applied.
func (c *Client) UpdateCollection(ctx context.Context, uid string, p CollectionParams) (*components.Collection, error) {
	if p == (CollectionParams{}) {
		return nil, errors.New("nothing to update: give a name, query, description or privacy")
	}
	current, err := c.Collection(ctx, uid)
	if err != nil {
		return nil, err
	}

	body := &components.CrudUpdateInputBody{Name: current.Name, Query: current.Query}
	desc := current.Description
	privacy := components.CrudUpdateInputBodyPrivacy(current.Privacy)
	if p.Name != "" {
		body.Name = p.Name
	}
	if p.Query != "" {
		body.Query = p.Query
	}
	if p.Description != "" {
		desc = p.Description
	}
	if p.Privacy != "" {
		norm, err := normalizeChoice("privacy", p.Privacy, collectionPrivacy)
		if err != nil {
			return nil, err
		}
		privacy = components.CrudUpdateInputBodyPrivacy(norm)
	}
	body.Description = &desc
	body.Privacy = &privacy

	resp, err := c.sdk.Collections.Update(ctx, operations.V3CollectionsCrudUpdateRequest{
		CollectionUID: strings.TrimSpace(uid), CrudUpdateInputBody: body,
	})
	if err != nil {
		return nil, fmt.Errorf("update collection %s: %w", uid, err)
	}
	col := resp.GetResponseEnvelopeCollection().GetResult()
	if col == nil {
		return nil, fmt.Errorf("update collection %s: %w", uid, errNoResult)
	}
	return col, nil
}

// DeleteCollection removes a collection. The assets in it are untouched.
func (c *Client) DeleteCollection(ctx context.Context, uid string) error {
	uid, err := checkUID(uid)
	if err != nil {
		return err
	}
	if _, err := c.sdk.Collections.Delete(ctx, operations.V3CollectionsCrudDeleteRequest{CollectionUID: uid}); err != nil {
		return fmt.Errorf("delete collection %s: %w", uid, err)
	}
	return nil
}

// AggregateCollection buckets a query by field within one collection.
func (c *Client) AggregateCollection(ctx context.Context, uid, query, field string, buckets int64) (*components.SearchAggregateResponse, error) {
	uid, err := checkUID(uid)
	if err != nil {
		return nil, err
	}
	if field == "" {
		return nil, errors.New("aggregation field cannot be empty")
	}
	resp, err := c.sdk.Collections.Aggregate(ctx, operations.V3CollectionsSearchAggregateRequest{
		CollectionUID: uid,
		SearchAggregateInputBody: components.SearchAggregateInputBody{
			Query: query, Field: field, NumberOfBuckets: buckets,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("aggregate %s in collection %s: %w", field, uid, err)
	}
	result := resp.GetResponseEnvelopeSearchAggregateResponse().GetResult()
	if result == nil {
		return nil, fmt.Errorf("aggregate in collection %s: %w", uid, errNoResult)
	}
	return result, nil
}

// CollectionEventParams narrows a collection's event history.
type CollectionEventParams struct {
	// Kinds filters on "asset" and "status" events; empty means both.
	Kinds []string
	// Start and End bound the window. Zero means unbounded.
	Start time.Time
	End   time.Time
	// MaxPages bounds how many pages are fetched. Zero means every page.
	MaxPages int
}

// CollectionEvents walks the additions, removals and status changes of a
// collection. The endpoint costs no credits.
func (c *Client) CollectionEvents(ctx context.Context, uid string, p CollectionEventParams, fn func(components.CollectionEvent) error) (pages int, err error) {
	uid, err = checkUID(uid)
	if err != nil {
		return 0, err
	}
	req := operations.V3CollectionsListEventsRequest{CollectionUID: uid, PageSize: censys.Pointer(100)}
	for _, k := range p.Kinds {
		norm, err := normalizeChoice("event kind", k, []string{"asset", "status"})
		if err != nil {
			return 0, err
		}
		req.ChangeTypes = append(req.ChangeTypes, operations.ChangeTypes(norm))
	}
	if !p.Start.IsZero() {
		req.StartTime = censys.Pointer(p.Start.UTC())
	}
	if !p.End.IsZero() {
		req.EndTime = censys.Pointer(p.End.UTC())
	}

	for p.MaxPages == 0 || pages < p.MaxPages {
		if err := ctx.Err(); err != nil {
			return pages, err
		}
		resp, err := c.sdk.Collections.ListEvents(ctx, req)
		if err != nil {
			return pages, fmt.Errorf("events for collection %s: %w", uid, err)
		}
		pages++

		result := resp.GetResponseEnvelopeCollectionEventsResponse().GetResult()
		if result == nil {
			return pages, fmt.Errorf("events for collection %s: %w", uid, errNoResult)
		}
		for _, ev := range result.Events {
			if err := fn(ev); err != nil {
				return pages, err
			}
		}
		if result.NextPage == "" {
			return pages, nil
		}
		req.PageToken = censys.Pointer(result.NextPage)
	}
	return pages, nil
}
