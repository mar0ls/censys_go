package censysx

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/censys/censys-sdk-go/models/components"
	"github.com/censys/censys-sdk-go/models/operations"
)

// maxPEMBytes bounds a raw certificate read. A real chain is a few kilobytes;
// the cap stops a misbehaving server from filling memory.
const maxPEMBytes = 1 << 20

// WebProperty fetches one web property, a hostname and port joined by a colon.
// at selects a historical snapshot; nil means current.
func (c *Client) WebProperty(ctx context.Context, id string, at *time.Time) (*components.Webproperty, error) {
	id = strings.TrimSpace(id)
	if err := checkWebPropertyID(id); err != nil {
		return nil, err
	}

	resp, err := c.sdk.GlobalData.GetWebProperty(ctx, operations.V3GlobaldataAssetWebpropertyRequest{
		WebpropertyID: id,
		AtTime:        at,
	})
	if err != nil {
		return nil, fmt.Errorf("web property %s: %w", id, err)
	}
	asset := resp.GetResponseEnvelopeWebpropertyAsset().GetResult()
	if asset == nil {
		return nil, fmt.Errorf("web property %s: %w", id, errNoResult)
	}
	return &asset.Resource, nil
}

// WebProperties fetches up to MaxBatchSize web properties in one request. Ones
// Censys has no record of are absent from the answer.
func (c *Client) WebProperties(ctx context.Context, ids []string, at *time.Time) ([]components.Webproperty, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	if len(ids) > MaxBatchSize {
		return nil, fmt.Errorf("batch of %d exceeds the %d-item limit", len(ids), MaxBatchSize)
	}
	for _, id := range ids {
		if err := checkWebPropertyID(id); err != nil {
			return nil, err
		}
	}

	body := components.AssetWebpropertyListInputBody{WebpropertyIds: ids}
	if at != nil {
		utc := at.UTC()
		body.AtTime = &utc
	}
	resp, err := c.sdk.GlobalData.GetWebProperties(ctx, operations.V3GlobaldataAssetWebpropertyListPostRequest{
		AssetWebpropertyListInputBody: body,
	})
	if err != nil {
		return nil, fmt.Errorf("web property batch: %w", err)
	}

	assets := resp.GetResponseEnvelopeListWebpropertyAsset().GetResult()
	out := make([]components.Webproperty, 0, len(assets))
	for i := range assets {
		out = append(out, assets[i].Resource)
	}
	return out, nil
}

// checkWebPropertyID rejects an ID without a hostname or a port.
func checkWebPropertyID(id string) error {
	host, port, ok := strings.Cut(id, ":")
	if !ok || host == "" || port == "" {
		return fmt.Errorf("web property %q must be hostname:port", id)
	}
	return nil
}

// Certificates fetches up to MaxBatchSize certificates in one request, each
// named by its SHA-256 fingerprint. Unknown ones are absent from the answer.
func (c *Client) Certificates(ctx context.Context, fingerprints []string) ([]components.Certificate, error) {
	if len(fingerprints) == 0 {
		return nil, nil
	}
	if len(fingerprints) > MaxBatchSize {
		return nil, fmt.Errorf("batch of %d exceeds the %d-item limit", len(fingerprints), MaxBatchSize)
	}

	ids := make([]string, len(fingerprints))
	for i, fp := range fingerprints {
		norm, err := NormalizeFingerprint(fp)
		if err != nil {
			return nil, err
		}
		ids[i] = norm
	}

	resp, err := c.sdk.GlobalData.GetCertificates(ctx, operations.V3GlobaldataAssetCertificateListPostRequest{
		AssetCertificateListInputBody: components.AssetCertificateListInputBody{CertificateIds: ids},
	})
	if err != nil {
		return nil, fmt.Errorf("certificate batch: %w", err)
	}

	assets := resp.GetResponseEnvelopeListCertificateAsset().GetResult()
	out := make([]components.Certificate, 0, len(assets))
	for i := range assets {
		out = append(out, assets[i].Resource)
	}
	return out, nil
}

// CertificatePEM returns a certificate in PEM form.
func (c *Client) CertificatePEM(ctx context.Context, fingerprint string) (string, error) {
	fingerprint, err := NormalizeFingerprint(fingerprint)
	if err != nil {
		return "", err
	}

	resp, err := c.sdk.GlobalData.GetCertificateRaw(ctx, operations.V3GlobaldataAssetCertificateRawRequest{
		CertificateID: fingerprint,
	})
	if err != nil {
		return "", fmt.Errorf("certificate %s: %w", fingerprint, err)
	}
	if resp.ResponseStream == nil {
		return "", fmt.Errorf("certificate %s: %w", fingerprint, errNoResult)
	}
	defer func() { _ = resp.ResponseStream.Close() }()

	data, err := io.ReadAll(io.LimitReader(resp.ResponseStream, maxPEMBytes+1))
	if err != nil {
		return "", fmt.Errorf("certificate %s: reading PEM: %w", fingerprint, err)
	}
	if len(data) > maxPEMBytes {
		return "", fmt.Errorf("certificate %s: PEM larger than %d bytes", fingerprint, maxPEMBytes)
	}
	if !strings.Contains(string(data), "BEGIN CERTIFICATE") {
		return "", fmt.Errorf("certificate %s: response is not a PEM certificate", fingerprint)
	}
	return string(data), nil
}

// ConvertQueries translates legacy Censys Search queries into CenQL. Queries
// that cannot be converted come back with Errors set rather than failing the
// call, so a file of queries converts as far as it can.
func (c *Client) ConvertQueries(ctx context.Context, queries []string) ([]components.SearchConvertQueryResponse, error) {
	var clean []string
	for _, q := range queries {
		if q = strings.TrimSpace(q); q != "" {
			clean = append(clean, q)
		}
	}
	if len(clean) == 0 {
		return nil, errors.New("no queries to convert")
	}

	resp, err := c.sdk.GlobalData.ConvertLegacySearchQueries(ctx, operations.V3GlobaldataSearchConvertRequest{
		SearchConvertQueryInputBody: components.SearchConvertQueryInputBody{Queries: clean},
	})
	if err != nil {
		return nil, fmt.Errorf("convert: %w", err)
	}
	result := resp.GetResponseEnvelopeListSearchConvertQueryResponse().GetResult()
	if result == nil {
		return nil, fmt.Errorf("convert: %w", errNoResult)
	}
	return result, nil
}
