package censysx

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	censys "github.com/censys/censys-sdk-go"
	"github.com/censys/censys-sdk-go/models/components"
	"github.com/censys/censys-sdk-go/models/operations"
)

// maxAggregateBuckets is the most buckets the aggregate endpoint returns.
const maxAggregateBuckets = 2000

// Subdomain is one name found under a domain, with the datasets it was seen in:
// "dns" (host DNS names), "web" (web properties) and "cert" (certificates).
type Subdomain struct {
	Name    string   `json:"name"`
	Sources []string `json:"sources"`
}

// SubdomainReport is what Subdomains found, and what it could not cover.
type SubdomainReport struct {
	Names []Subdomain
	// Incomplete says which datasets hold more than was read, and why.
	Incomplete []string
}

var domainPattern = regexp.MustCompile(`^([a-z0-9_]([a-z0-9_-]*[a-z0-9_])?\.)+[a-z0-9-]*[a-z0-9]$`)

// NormalizeDomain lower-cases a domain name, drops a trailing dot, and rejects
// anything that is not a plain name.
func NormalizeDomain(domain string) (string, error) {
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if !domainPattern.MatchString(domain) {
		return "", fmt.Errorf("%q is not a domain name", domain)
	}
	return domain, nil
}

// Subdomains lists the names Censys has seen under domain.
//
// Host DNS names and web properties are read with one aggregation each, which
// returns up to 2000 distinct names per call. Certificates are paged through
// instead: they carry unrelated names next to the matching one, and those would
// crowd the matches out of an aggregation. certPages of 0 reads every page.
//
// On an error the report still holds what was found before it. One failing
// dataset does not stop the others, except for a credential error.
func (c *Client) Subdomains(ctx context.Context, domain string, certPages int) (*SubdomainReport, error) {
	domain, err := NormalizeDomain(domain)
	if err != nil {
		return nil, err
	}

	found := map[string][]string{}
	report := &SubdomainReport{}
	add := func(source, name string) {
		name = strings.TrimPrefix(strings.TrimSuffix(strings.ToLower(name), "."), "*.")
		// The leading dot matters: notexample.com is not under example.com.
		if !strings.HasSuffix(name, "."+domain) || slices.Contains(found[name], source) {
			return
		}
		found[name] = append(found[name], source)
	}

	aggregate := func(source, field string) error {
		resp, err := c.sdk.GlobalData.Aggregate(ctx, operations.V3GlobaldataSearchAggregateRequest{
			SearchAggregateInputBody: components.SearchAggregateInputBody{
				Query: fmt.Sprintf("%s: %q", field, domain), Field: field,
				NumberOfBuckets: maxAggregateBuckets, FilterByQuery: censys.Pointer(true),
			},
		})
		if err != nil {
			return fmt.Errorf("%s names: %w", source, err)
		}
		result := resp.GetResponseEnvelopeSearchAggregateResponse().GetResult()
		if result == nil {
			return fmt.Errorf("%s names: %w", source, errNoResult)
		}
		for _, b := range result.Buckets {
			add(source, b.Key)
		}
		if len(result.Buckets) >= maxAggregateBuckets {
			report.Incomplete = append(report.Incomplete,
				fmt.Sprintf("%s: more than the %d names one aggregation returns", source, maxAggregateBuckets))
		}
		return nil
	}

	certs := func() error {
		read, total, more := 0, 0.0, false
		err := c.SearchEach(ctx, SearchParams{
			Query:  fmt.Sprintf("cert.names: %q", domain),
			Fields: []string{"cert.names"},
		}, certPages, func(page SearchPage) error {
			for _, hit := range page.Hits {
				if cert := hit.GetCertificateV1(); cert != nil {
					for _, name := range cert.Resource.GetNames() {
						add("cert", name)
					}
				}
			}
			read += len(page.Hits)
			total, more = page.TotalHits, page.NextPageToken != ""
			return nil
		})
		if err != nil {
			return fmt.Errorf("certificate names: %w", err)
		}
		if more {
			report.Incomplete = append(report.Incomplete,
				fmt.Sprintf("cert: read %d of %.0f certificates; raise --pages for more", read, total))
		}
		return nil
	}

	var errs []error
	for _, step := range []func() error{
		func() error { return aggregate("dns", "host.dns.names") },
		func() error { return aggregate("web", "web.hostname") },
		certs,
	} {
		if err := step(); err != nil {
			errs = append(errs, err)
			if IsAuth(err) || ctx.Err() != nil {
				break
			}
		}
	}

	for name, sources := range found {
		report.Names = append(report.Names, Subdomain{Name: name, Sources: sources})
	}
	slices.SortFunc(report.Names, func(a, b Subdomain) int { return strings.Compare(a.Name, b.Name) })
	return report, errors.Join(errs...)
}
