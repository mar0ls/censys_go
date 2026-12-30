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

// maxServiceHistoryPageSize is the page cap the service-history endpoint documents.
const maxServiceHistoryPageSize = 100

// ServiceHistoryParams narrows a service-history lookup.
type ServiceHistoryParams struct {
	Host string

	// Start and End bound the window. Zero means the API default, the longest
	// window the account's history allows.
	Start time.Time
	End   time.Time

	// Port, Protocol and Transport filter the ranges. Zero and empty mean any.
	Port      int
	Protocol  string
	Transport string

	PageSize int

	// MaxPages bounds how many pages are fetched. Zero means every page.
	MaxPages int
}

// ServiceHistory reports the time ranges during which services were observed on
// a host. Where Timeline lists individual change events, this answers "was port
// 8443 open on this address during the incident window".
func (c *Client) ServiceHistory(ctx context.Context, p ServiceHistoryParams, fn func(components.ServiceOnHostRange) error) (pages int, err error) {
	host := strings.TrimSpace(p.Host)
	if host == "" {
		return 0, errors.New("host ID cannot be empty")
	}
	if !p.Start.IsZero() && !p.End.IsZero() && p.Start.After(p.End) {
		return 0, fmt.Errorf("history window starts after it ends: %s to %s",
			p.Start.Format(time.RFC3339), p.End.Format(time.RFC3339))
	}

	size := p.PageSize
	if size <= 0 || size > maxServiceHistoryPageSize {
		size = maxServiceHistoryPageSize
	}
	req := operations.V3GlobaldataServiceOnHostRequest{HostID: host, PageSize: &size}
	if !p.Start.IsZero() {
		req.StartTime = censys.Pointer(p.Start.UTC().Format(time.RFC3339))
	}
	if !p.End.IsZero() {
		req.EndTime = censys.Pointer(p.End.UTC().Format(time.RFC3339))
	}
	if p.Port > 0 {
		req.Port = censys.Pointer(p.Port)
	}
	if p.Protocol != "" {
		// The API matches case, and every protocol name is in upper case.
		req.Protocol = censys.Pointer(strings.ToUpper(p.Protocol))
	}
	if p.Transport != "" {
		transport := operations.TransportProtocol(strings.ToLower(p.Transport))
		if !validTransport(transport) {
			return 0, fmt.Errorf("transport %q is not supported (want tcp, udp or quic)", p.Transport)
		}
		// Filtered below instead of in the request: the endpoint accepts only
		// "tcp" but compares it with a stored "TCP", so it finds nothing.
	}

	for p.MaxPages == 0 || pages < p.MaxPages {
		if err := ctx.Err(); err != nil {
			return pages, err
		}

		resp, err := c.sdk.GlobalData.ListServicesOnHost(ctx, req)
		if err != nil {
			return pages, fmt.Errorf("service history for %s: %w", host, err)
		}
		pages++

		result := resp.GetResponseEnvelopeServicesOnHostResponse().GetResult()
		if result == nil {
			return pages, fmt.Errorf("service history for %s: %w", host, errNoResult)
		}
		for _, r := range result.Ranges {
			if p.Transport != "" && !strings.EqualFold(r.TransportProtocol, p.Transport) {
				continue
			}
			if err := fn(r); err != nil {
				return pages, err
			}
		}
		if result.NextPageToken == "" {
			return pages, nil
		}
		req.PageToken = censys.Pointer(result.NextPageToken)
	}
	return pages, nil
}

func validTransport(t operations.TransportProtocol) bool {
	for _, known := range operations.TransportProtocolValues() {
		if t == known {
			return true
		}
	}
	return false
}
