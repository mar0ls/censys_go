package censysx

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/censys/censys-sdk-go/models/components"
)

// HostLookup says how FindHosts treats a list of addresses.
type HostLookup struct {
	// At asks for a historical snapshot, which only the lookup endpoint has.
	At *time.Time

	// Unscanned also looks up, for one credit each, the addresses a search does
	// not return because Censys has no scanned services for them.
	Unscanned bool
}

// SearchesHosts reports whether FindHosts would fetch count hosts by searching.
//
// A page of search results costs one credit and holds 100 complete records,
// while a lookup costs one credit per address, known or not. Search needs an
// organization and has no history. For a single address the price is the same,
// and a lookup also answers for an address without services.
func (c *Client) SearchesHosts(count int, at *time.Time) bool {
	return c.orgID != "" && at == nil && count > 1
}

// HostsCost returns what FindHosts charges for count addresses. With
// opts.Unscanned, each address without scanned services adds one more.
func (c *Client) HostsCost(count int, opts HostLookup) int {
	if !c.SearchesHosts(count, opts.At) {
		return count
	}
	return (count + MaxSearchPageSize - 1) / MaxSearchPageSize
}

// FindHosts fetches the hosts in ids the cheapest way available, calling fn for
// each one. missing counts the addresses that produced no record: those without
// scanned services when it searched, those unknown to Censys otherwise.
func (c *Client) FindHosts(ctx context.Context, ids []string, opts HostLookup, fn func(components.Host) error) (found, missing int, err error) {
	if !c.SearchesHosts(len(ids), opts.At) {
		return c.HostsEach(ctx, ids, opts.At, fn)
	}

	for start := 0; start < len(ids); start += MaxSearchPageSize {
		chunk := ids[start:min(start+MaxSearchPageSize, len(ids))]
		seen, err := c.searchHosts(ctx, chunk, fn)
		found += len(seen)
		if err != nil {
			return found, missing, err
		}

		var rest []string
		for _, id := range chunk {
			if !seen[canonicalIP(id)] {
				rest = append(rest, id)
			}
		}
		if !opts.Unscanned {
			missing += len(rest)
			continue
		}
		more, absent, err := c.HostsEach(ctx, rest, nil, fn)
		found, missing = found+more, missing+absent
		if err != nil {
			return found, missing, err
		}
	}
	return found, missing, nil
}

// searchHosts fetches up to a page of hosts with one query, returning the
// addresses fn accepted.
func (c *Client) searchHosts(ctx context.Context, ids []string, fn func(components.Host) error) (map[string]bool, error) {
	quoted := make([]string, len(ids))
	for i, id := range ids {
		quoted[i] = fmt.Sprintf("%q", id)
	}
	params := SearchParams{
		Query:     "host.ip: {" + strings.Join(quoted, ", ") + "}",
		AllFields: true,
		PageSize:  MaxSearchPageSize,
	}

	seen := make(map[string]bool, len(ids))
	for token := ""; ; {
		if err := ctx.Err(); err != nil {
			return seen, err
		}
		page, err := c.Search(ctx, params, token)
		if err != nil {
			return seen, err
		}
		for _, hit := range page.Hits {
			if hit.HostV1 == nil {
				continue
			}
			host := hit.HostV1.Resource
			if err := fn(host); err != nil {
				return seen, err
			}
			seen[canonicalIP(deref(host.GetIP()))] = true
		}
		// Every page is charged, so a token is followed only while hosts that
		// the query is known to match are still outstanding.
		token = page.NextPageToken
		if token == "" || len(page.Hits) == 0 || float64(len(seen)) >= page.TotalHits {
			return seen, nil
		}
	}
}

// canonicalIP spells an address one way, so that IPv6 forms compare equal.
func canonicalIP(ip string) string {
	if addr, err := netip.ParseAddr(ip); err == nil {
		return addr.String()
	}
	return ip
}
