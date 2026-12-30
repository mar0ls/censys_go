package censysx

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	censys "github.com/censys/censys-sdk-go"
	"github.com/censys/censys-sdk-go/models/operations"
)

// maxDNSPageSize is the page cap the DNS endpoints document.
const maxDNSPageSize = 100

// Record types the DNS endpoints accept. A name has all six; an address only
// has forward records pointing at it.
var (
	nameRecordTypes = []string{"A", "AAAA", "MX", "NS", "SOA", "TXT"}
	ipRecordTypes   = []string{"A", "AAAA"}
)

// DNSParams describes one DNS resolution lookup.
type DNSParams struct {
	// Target is a domain name, or an IP address to find the names that
	// resolved to it. The kind is detected from the text.
	Target string

	// RecordTypes filters the answer. Empty means every type the target supports.
	RecordTypes []string

	// Start and End bound the window. Zero means the API default.
	Start time.Time
	End   time.Time

	// Ranges breaks each record into its separate observation windows. Without
	// it, windows for the same record are folded into one first/last pair.
	Ranges bool

	PageSize int

	// MaxPages bounds how many pages are fetched. Zero means every page.
	MaxPages int
}

// DNSRecord is one DNS resolution, flattened across the four response shapes
// the API uses (name or address, folded or ranged).
type DNSRecord struct {
	Target     string    `json:"target"`
	RecordType string    `json:"record_type"`
	Value      string    `json:"value"`
	Priority   *int64    `json:"priority,omitempty"`
	FirstSeen  time.Time `json:"first_seen"`
	LastSeen   time.Time `json:"last_seen"`
}

// IsIPTarget reports whether target parses as an IP address.
func IsIPTarget(target string) bool {
	_, err := netip.ParseAddr(strings.TrimSpace(target))
	return err == nil
}

// NormalizeRecordTypes upper-cases and validates record types for a target
// kind, returning them de-duplicated in input order.
func NormalizeRecordTypes(types []string, ip bool) ([]string, error) {
	allowed := nameRecordTypes
	if ip {
		allowed = ipRecordTypes
	}

	var out []string
	for _, t := range types {
		t = strings.ToUpper(strings.TrimSpace(t))
		if t == "" || slices.Contains(out, t) {
			continue
		}
		if !slices.Contains(allowed, t) {
			return nil, fmt.Errorf("record type %q is not supported here (want one of %s)", t, strings.Join(allowed, ", "))
		}
		out = append(out, t)
	}
	return out, nil
}

// dnsQuery is the part of a request every one of the four endpoints shares.
type dnsQuery struct {
	target string
	types  []string
	start  *string
	end    *string
	size   int
	token  *string
}

// dnsPage is one decoded page, already flattened.
type dnsPage struct {
	records []DNSRecord
	next    string
	total   int64
}

// DNS walks the resolution records for a name or an address, calling fn for
// each. It returns the total the API reports and how many pages were fetched.
//
// These endpoints are only available to Censys Search and Core organizations.
func (c *Client) DNS(ctx context.Context, p DNSParams, fn func(DNSRecord) error) (total int64, pages int, err error) {
	target := strings.TrimSpace(p.Target)
	if target == "" {
		return 0, 0, errors.New("DNS target cannot be empty")
	}
	ip := IsIPTarget(target)

	types, err := NormalizeRecordTypes(p.RecordTypes, ip)
	if err != nil {
		return 0, 0, err
	}
	if !p.Start.IsZero() && !p.End.IsZero() && p.Start.After(p.End) {
		return 0, 0, fmt.Errorf("DNS window starts after it ends: %s to %s",
			p.Start.Format(time.RFC3339), p.End.Format(time.RFC3339))
	}

	q := dnsQuery{target: target, types: types, size: p.PageSize}
	if q.size <= 0 || q.size > maxDNSPageSize {
		q.size = maxDNSPageSize
	}
	if !p.Start.IsZero() {
		q.start = censys.Pointer(p.Start.UTC().Format(time.RFC3339))
	}
	if !p.End.IsZero() {
		q.end = censys.Pointer(p.End.UTC().Format(time.RFC3339))
	}

	fetch := c.dnsNameBounds
	switch {
	case ip && p.Ranges:
		fetch = c.dnsIPRanges
	case ip:
		fetch = c.dnsIPBounds
	case p.Ranges:
		fetch = c.dnsNameRanges
	}

	for p.MaxPages == 0 || pages < p.MaxPages {
		if err := ctx.Err(); err != nil {
			return total, pages, err
		}

		page, err := fetch(ctx, q)
		if err != nil {
			return total, pages, fmt.Errorf("dns %s: %w", target, err)
		}
		pages++
		total = page.total

		for _, r := range page.records {
			if err := fn(r); err != nil {
				return total, pages, err
			}
		}
		if page.next == "" {
			return total, pages, nil
		}
		q.token = censys.Pointer(page.next)
	}
	return total, pages, nil
}

// dnsNameBounds fetches a name's records, each with one first/last pair.
func (c *Client) dnsNameBounds(ctx context.Context, q dnsQuery) (*dnsPage, error) {
	req := operations.V3GlobaldataDNSNameResolutionBoundRequest{
		Name: q.target, StartTime: q.start, EndTime: q.end, PageSize: &q.size, PageToken: q.token,
	}
	for _, t := range q.types {
		req.RecordTypes = append(req.RecordTypes, operations.V3GlobaldataDNSNameResolutionBoundQueryParamRecordTypes(t))
	}
	resp, err := c.sdk.GlobalData.ListDNSNameResolutionBounds(ctx, req)
	if err != nil {
		return nil, err
	}
	res := resp.GetResponseEnvelopeDNSNameResolutionBoundResponse().GetResult()
	if res == nil {
		return nil, errNoResult
	}
	page := &dnsPage{next: res.NextPageToken, total: res.TotalRecords}
	for _, r := range res.Records {
		page.records = append(page.records, nameRecord(q.target, string(r.RecordType), r.FirstSeen, r.LastSeen,
			r.IP, r.MailServer, r.Mname, r.NameServer, r.Rname, r.Value, r.Priority))
	}
	return page, nil
}

// dnsNameRanges fetches a name's records with every observation window.
func (c *Client) dnsNameRanges(ctx context.Context, q dnsQuery) (*dnsPage, error) {
	req := operations.V3GlobaldataDNSNameResolutionRangesRequest{
		Name: q.target, StartTime: q.start, EndTime: q.end, PageSize: &q.size, PageToken: q.token,
	}
	for _, t := range q.types {
		req.RecordTypes = append(req.RecordTypes, operations.V3GlobaldataDNSNameResolutionRangesQueryParamRecordTypes(t))
	}
	resp, err := c.sdk.GlobalData.ListDNSNameResolutionRanges(ctx, req)
	if err != nil {
		return nil, err
	}
	res := resp.GetResponseEnvelopeDNSNameResolutionRangeResponse().GetResult()
	if res == nil {
		return nil, errNoResult
	}
	page := &dnsPage{next: res.NextPageToken, total: res.TotalRecords}
	for _, r := range res.Records {
		page.records = append(page.records, nameRecord(q.target, string(r.RecordType), r.FirstObserved, r.LastObserved,
			r.IP, r.MailServer, r.Mname, r.NameServer, r.Rname, r.Value, r.Priority))
	}
	return page, nil
}

// dnsIPBounds fetches the names pointing at an address, folded.
func (c *Client) dnsIPBounds(ctx context.Context, q dnsQuery) (*dnsPage, error) {
	req := operations.V3GlobaldataDNSIPResolutionBoundRequest{
		IP: q.target, StartTime: q.start, EndTime: q.end, PageSize: &q.size, PageToken: q.token,
	}
	for _, t := range q.types {
		req.RecordTypes = append(req.RecordTypes, operations.RecordTypes(t))
	}
	resp, err := c.sdk.GlobalData.ListDNSIPResolutionBounds(ctx, req)
	if err != nil {
		return nil, err
	}
	res := resp.GetResponseEnvelopeDNSIPResolutionBoundResponse().GetResult()
	if res == nil {
		return nil, errNoResult
	}
	page := &dnsPage{next: res.NextPageToken, total: res.TotalRecords}
	for _, r := range res.Records {
		page.records = append(page.records, DNSRecord{
			Target: q.target, RecordType: string(r.RecordType), Value: r.Domain,
			FirstSeen: r.FirstSeen, LastSeen: r.LastSeen,
		})
	}
	return page, nil
}

// dnsIPRanges fetches the names pointing at an address, window by window.
func (c *Client) dnsIPRanges(ctx context.Context, q dnsQuery) (*dnsPage, error) {
	req := operations.V3GlobaldataDNSIPResolutionRangesRequest{
		IP: q.target, StartTime: q.start, EndTime: q.end, PageSize: &q.size, PageToken: q.token,
	}
	for _, t := range q.types {
		req.RecordTypes = append(req.RecordTypes, operations.QueryParamRecordTypes(t))
	}
	resp, err := c.sdk.GlobalData.ListDNSIPResolutionRanges(ctx, req)
	if err != nil {
		return nil, err
	}
	res := resp.GetResponseEnvelopeDNSIPResolutionRangeResponse().GetResult()
	if res == nil {
		return nil, errNoResult
	}
	page := &dnsPage{next: res.NextPageToken, total: res.TotalRecords}
	for _, r := range res.Records {
		page.records = append(page.records, DNSRecord{
			Target: q.target, RecordType: string(r.RecordType), Value: r.Domain,
			FirstSeen: r.FirstSeen, LastSeen: r.LastSeen,
		})
	}
	return page, nil
}

// nameRecord flattens the type-specific answer fields into one printable value:
// the address for A and AAAA, the exchange for MX, the server for NS, "mname
// rname" for SOA and the text for TXT.
func nameRecord(name, rtype string, first, last time.Time, ip, mail, mname, ns, rname, value *string, priority *int64) DNSRecord {
	var v string
	switch rtype {
	case "A", "AAAA":
		v = deref(ip)
	case "MX":
		v = deref(mail)
	case "NS":
		v = deref(ns)
	case "SOA":
		v = strings.TrimSpace(deref(mname) + " " + deref(rname))
	default:
		v = deref(value)
	}
	return DNSRecord{Target: name, RecordType: rtype, Value: v, Priority: priority, FirstSeen: first, LastSeen: last}
}
