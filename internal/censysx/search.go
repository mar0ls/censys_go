package censysx

import (
	"context"
	"errors"
	"fmt"

	censys "github.com/censys/censys-sdk-go"
	"github.com/censys/censys-sdk-go/models/components"
	"github.com/censys/censys-sdk-go/models/operations"
)

// DefaultSearchFields is the field set requested from Search. Keeping it tight
// keeps responses small.
//
// Every name is a documented CenQL path and maps onto a field the response
// model carries. Note the certificate digest: the docs name
// host.services.cert.fingerprint_sha256 as the field to pivot on, and the
// flattener reads it from the same place.
//
// Only leaf fields work: asking for an object such as host.services.software
// is accepted, but the API answers with empty objects. A query can match hosts,
// certificates and web properties alike, so the set covers all three.
var DefaultSearchFields = []string{
	"host.ip",
	"host.dns.names",
	"host.location.country",
	"host.location.country_code",
	"host.location.city",
	"host.autonomous_system.name",
	"host.autonomous_system.asn",
	"host.services.port",
	"host.services.protocol",
	"host.services.transport_protocol",
	"host.services.software.vendor",
	"host.services.software.product",
	"host.services.software.version",
	"host.services.software.update",
	"host.services.cert.fingerprint_sha256",
	"host.services.jarm.fingerprint",
	"host.services.tls.ja3s",
	"host.services.tls.ja4s",
	"host.services.banner_hash_sha256",

	"cert.fingerprint_sha256",
	"cert.names",
	"cert.parsed.subject.common_name",
	"cert.parsed.subject.organization",
	"cert.parsed.subject.country",
	"cert.parsed.issuer.common_name",
	"cert.parsed.validity_period.not_before",
	"cert.parsed.validity_period.not_after",
	"cert.parsed.signature.self_signed",
	"cert.parsed.ja4x",
	"cert.ever_seen_in_scan",

	"web.hostname",
	"web.port",
	"web.scan_time",
	"web.software.vendor",
	"web.software.product",
	"web.software.version",
	"web.software.update",
	"web.labels.value",
	"web.cert.fingerprint_sha256",
	"web.jarm.fingerprint",
	"web.vulns.id",
}

// MaxSearchPageSize is the most results the API returns per page; it silently
// caps larger requests.
const MaxSearchPageSize = 100

// SearchParams describes one search request.
type SearchParams struct {
	Query string

	// Fields limits the response payload. Empty means DefaultSearchFields;
	// use AllFields to opt out of field selection entirely.
	Fields []string

	// AllFields requests the complete record instead of a field subset.
	AllFields bool

	// PageSize overrides the client default.
	PageSize int

	// Collection, when set, limits the search to one collection's assets.
	Collection string
}

// SearchPage is one page of results.
type SearchPage struct {
	Hits          []components.SearchQueryHit
	TotalHits     float64
	NextPageToken string
}

// ErrEmptyQuery is returned when a search is attempted without a query string.
var ErrEmptyQuery = errors.New("query cannot be empty")

// Search fetches a single page of results, starting from pageToken (empty for
// the first page).
func (c *Client) Search(ctx context.Context, p SearchParams, pageToken string) (*SearchPage, error) {
	if p.Query == "" {
		return nil, ErrEmptyQuery
	}

	body := components.SearchQueryInputBody{
		Query:    p.Query,
		PageSize: censys.Pointer(int64(c.pageSizeOr(p.PageSize))),
	}
	if !p.AllFields {
		body.Fields = p.Fields
		if len(body.Fields) == 0 {
			body.Fields = DefaultSearchFields
		}
	}
	if pageToken != "" {
		body.PageToken = censys.Pointer(pageToken)
	}

	var result *components.SearchQueryResponse
	if p.Collection != "" {
		resp, err := c.sdk.Collections.Search(ctx, operations.V3CollectionsSearchQueryRequest{
			CollectionUID:        p.Collection,
			SearchQueryInputBody: body,
		})
		if err != nil {
			return nil, fmt.Errorf("search in collection %s: %w", p.Collection, err)
		}
		result = resp.GetResponseEnvelopeSearchQueryResponse().GetResult()
	} else {
		resp, err := c.sdk.GlobalData.Search(ctx, operations.V3GlobaldataSearchQueryRequest{
			SearchQueryInputBody: body,
		})
		if err != nil {
			return nil, fmt.Errorf("search: %w", err)
		}
		result = resp.GetResponseEnvelopeSearchQueryResponse().GetResult()
	}
	if result == nil {
		return nil, errors.New("search: response carried no result")
	}
	return &SearchPage{
		Hits:          result.GetHits(),
		TotalHits:     result.GetTotalHits(),
		NextPageToken: result.GetNextPageToken(),
	}, nil
}

// SearchEach walks result pages, calling fn for each one. It stops after
// maxPages (0 means every page), when a page reports no continuation token, or
// as soon as fn returns an error, which is passed through to the caller.
//
// Each request gets the client's per-request timeout; ctx bounds the walk as a
// whole, so cancelling it stops the iteration between pages.
func (c *Client) SearchEach(ctx context.Context, p SearchParams, maxPages int, fn func(SearchPage) error) error {
	token := ""
	for page := 1; maxPages == 0 || page <= maxPages; page++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		result, err := c.Search(ctx, p, token)
		if err != nil {
			return err
		}
		if err := fn(*result); err != nil {
			return err
		}
		if result.NextPageToken == "" {
			return nil
		}
		token = result.NextPageToken
	}
	return nil
}

// Aggregate buckets a query by field, for quick distribution analysis.
func (c *Client) Aggregate(ctx context.Context, query, field string, buckets int64) (*components.SearchAggregateResponse, error) {
	if query == "" {
		return nil, ErrEmptyQuery
	}
	if field == "" {
		return nil, errors.New("aggregation field cannot be empty")
	}

	resp, err := c.sdk.GlobalData.Aggregate(ctx, operations.V3GlobaldataSearchAggregateRequest{
		SearchAggregateInputBody: components.SearchAggregateInputBody{
			Query:           query,
			Field:           field,
			NumberOfBuckets: buckets,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("aggregate %s: %w", field, err)
	}

	result := resp.GetResponseEnvelopeSearchAggregateResponse().GetResult()
	if result == nil {
		return nil, errors.New("aggregate: response carried no result")
	}
	return result, nil
}

func (c *Client) pageSizeOr(override int) int {
	if override > 0 {
		return override
	}
	return c.pageSize
}
