package censysx

import (
	"context"
	"errors"
	"fmt"
	"strings"

	censys "github.com/censys/censys-sdk-go"
	"github.com/censys/censys-sdk-go/models/components"
	"github.com/censys/censys-sdk-go/models/operations"
)

// EnrichParams narrows a host enrichment lookup.
type EnrichParams struct {
	// IP is the address to enrich.
	IP string

	// Fields limits the response to these dot-notation paths, for example
	// "services.port". Empty returns every field.
	Fields []string

	// ExcludeFields drops these paths from the response. The API rejects a
	// request that sets both Fields and ExcludeFields, so this wrapper does too.
	ExcludeFields []string
}

// Enrich fetches enrichment data for one host.
//
// The enrichment endpoint is built for high-volume SIEM and SOAR lookups and is
// documented as not consuming standard credits; Core organizations are capped
// at 20,000 calls a day. That makes it the cheap way to put location, ASN,
// labels and reputation next to an address, where Host returns the full record
// for one credit.
func (c *Client) Enrich(ctx context.Context, p EnrichParams) (*components.HostEnrichment, error) {
	if strings.TrimSpace(p.IP) == "" {
		return nil, errors.New("host IP cannot be empty")
	}
	if len(p.Fields) > 0 && len(p.ExcludeFields) > 0 {
		return nil, errors.New("fields and exclude_fields cannot be combined")
	}

	req := operations.V3GlobaldataAssetHostEnrichmentRequest{HostIP: strings.TrimSpace(p.IP)}
	if len(p.Fields) > 0 {
		req.Fields = censys.Pointer(strings.Join(p.Fields, ","))
	}
	if len(p.ExcludeFields) > 0 {
		req.ExcludeFields = censys.Pointer(strings.Join(p.ExcludeFields, ","))
	}

	resp, err := c.sdk.GlobalData.GetHostEnrichment(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("enrich %s: %w", p.IP, err)
	}

	asset := resp.GetResponseEnvelopeHostEnrichmentAsset().GetResult()
	if asset == nil {
		return nil, fmt.Errorf("enrich %s: response carried no result", p.IP)
	}
	return &asset.Resource, nil
}
