package censysx

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	censys "github.com/censys/censys-sdk-go"
	"github.com/censys/censys-sdk-go/models/components"
	"github.com/censys/censys-sdk-go/models/operations"
)

// Threats lists the active threats Censys has observed, optionally narrowed by a
// CenQL query. It needs the Adversary Investigation module.
func (c *Client) Threats(ctx context.Context, query string) ([]components.ThreatListItem, error) {
	req := operations.V3ThreathuntingThreatsListRequest{}
	if q := strings.TrimSpace(query); q != "" {
		req.Query = censys.Pointer(q)
	}
	resp, err := c.sdk.ThreatHunting.ListThreats(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("list threats: %w", err)
	}
	res := resp.GetResponseEnvelopeThreatsListResponse().GetResult()
	if res == nil {
		return nil, fmt.Errorf("list threats: %w", errNoResult)
	}
	return res.Threats, nil
}

// maxCountPairs is the documented cap on field-value pairs in one condition.
const maxCountPairs = 5

// ParseFieldValue splits "field=value" on the first "=", so a value may itself
// contain one.
func ParseFieldValue(s string) (components.FieldValuePair, error) {
	field, value, ok := strings.Cut(s, "=")
	field, value = strings.TrimSpace(field), strings.TrimSpace(value)
	if !ok || field == "" || value == "" {
		return components.FieldValuePair{}, fmt.Errorf("%q must be field=value", s)
	}
	return components.FieldValuePair{Field: field, Value: value}, nil
}

// ValueCounts counts the web assets matching each condition, a condition being a
// set of field-value pairs that must all hold on the same nested object. The
// answer is one count per condition, in order. It is the CensEye pivot with the
// fields chosen by the caller.
func (c *Client) ValueCounts(ctx context.Context, query string, conditions [][]components.FieldValuePair) ([]float64, error) {
	if len(conditions) == 0 {
		return nil, errors.New("give at least one condition")
	}
	body := components.SearchValueCountsInputBody{}
	for i, pairs := range conditions {
		if len(pairs) == 0 {
			return nil, fmt.Errorf("condition %d is empty", i+1)
		}
		if len(pairs) > maxCountPairs {
			return nil, fmt.Errorf("condition %d has %d pairs; the limit is %d", i+1, len(pairs), maxCountPairs)
		}
		body.AndCountConditions = append(body.AndCountConditions, components.CountCondition{FieldValuePairs: pairs})
	}
	if q := strings.TrimSpace(query); q != "" {
		body.Query = censys.Pointer(q)
	}

	resp, err := c.sdk.ThreatHunting.ValueCounts(ctx, operations.V3ThreathuntingValueCountsRequest{SearchValueCountsInputBody: body})
	if err != nil {
		return nil, fmt.Errorf("value counts: %w", err)
	}
	res := resp.GetResponseEnvelopeValueCountsResponse().GetResult()
	if res == nil {
		return nil, fmt.Errorf("value counts: %w", errNoResult)
	}
	return res.AndCountResults, nil
}

// censeyeTarget works out which kind of asset an identifier names: an IP address
// is a host, a 64-character hex string a certificate, and hostname:port a web
// property.
func censeyeTarget(id string) (components.CenseyeTarget, error) {
	id = strings.TrimSpace(id)
	if _, err := netip.ParseAddr(id); err == nil {
		return components.CenseyeTarget{HostID: censys.Pointer(id)}, nil
	}
	if fp, err := NormalizeFingerprint(id); err == nil {
		return components.CenseyeTarget{CertificateID: censys.Pointer(fp)}, nil
	}
	if checkWebPropertyID(id) == nil {
		return components.CenseyeTarget{WebpropertyID: censys.Pointer(id)}, nil
	}
	return components.CenseyeTarget{}, fmt.Errorf("%q is not an IP address, a SHA-256 certificate fingerprint or hostname:port", id)
}

// CenseyeStart starts a CensEye pivot analysis of one asset. The job runs in the
// background; follow it with CenseyeJob or CenseyeWait.
func (c *Client) CenseyeStart(ctx context.Context, target string) (*components.CenseyeJob, error) {
	t, err := censeyeTarget(target)
	if err != nil {
		return nil, err
	}
	resp, err := c.sdk.ThreatHunting.CreateCenseyeJob(ctx, operations.V3ThreathuntingCenseyeJobsCreateRequest{
		CreateCenseyeJobInputBody: components.CreateCenseyeJobInputBody{Target: t},
	})
	if err != nil {
		return nil, fmt.Errorf("censeye %s: %w", target, err)
	}
	job := resp.GetResponseEnvelopeCenseyeJob().GetResult()
	if job == nil {
		return nil, fmt.Errorf("censeye %s: %w", target, errNoResult)
	}
	return job, nil
}

// CenseyeJob fetches the state of a CensEye job.
func (c *Client) CenseyeJob(ctx context.Context, id string) (*components.CenseyeJob, error) {
	id, err := need("job ID", id)
	if err != nil {
		return nil, err
	}
	resp, err := c.sdk.ThreatHunting.GetCenseyeJob(ctx, operations.V3ThreathuntingCenseyeJobsGetRequest{JobID: id})
	if err != nil {
		return nil, fmt.Errorf("censeye job %s: %w", id, err)
	}
	job := resp.GetResponseEnvelopeCenseyeJob().GetResult()
	if job == nil {
		return nil, fmt.Errorf("censeye job %s: %w", id, errNoResult)
	}
	return job, nil
}

// ErrJobFailed is returned by CenseyeWait when the job ended in failure.
var ErrJobFailed = errors.New("censeye job failed")

// CenseyeWait polls a job until it leaves the started state, checking every
// interval, and gives up after timeout. A failed job is reported as ErrJobFailed
// carrying the API's message.
func (c *Client) CenseyeWait(ctx context.Context, id string, interval, timeout time.Duration) (*components.CenseyeJob, error) {
	if interval <= 0 {
		interval = 3 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	for {
		job, err := c.CenseyeJob(ctx, id)
		if err != nil {
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return nil, fmt.Errorf("censeye job %s did not finish within %s", id, timeout)
			}
			return nil, err
		}
		switch job.State {
		case components.StateCompleted:
			return job, nil
		case components.StateFailed:
			msg := "no reason given"
			if job.Error != nil {
				msg = *job.Error
			}
			return job, fmt.Errorf("%w: %s", ErrJobFailed, msg)
		}

		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return job, fmt.Errorf("censeye job %s did not finish within %s", id, timeout)
			}
			return job, ctx.Err()
		case <-timer.C:
		}
	}
}

// CenseyeResults walks the pivots a finished job found, each a set of
// field-value pairs with the number of assets sharing them.
func (c *Client) CenseyeResults(ctx context.Context, id string, fn func(components.CenseyeResult) error) (int, error) {
	id, err := need("job ID", id)
	if err != nil {
		return 0, err
	}
	req := operations.V3ThreathuntingCenseyeJobResultsRequest{JobID: id, PageSize: censys.Pointer(100)}
	return walk(ctx, 0, func(token *string) ([]components.CenseyeResult, *string, error) {
		req.PageToken = token
		resp, err := c.sdk.ThreatHunting.GetCenseyeJobResults(ctx, req)
		if err != nil {
			return nil, nil, fmt.Errorf("censeye results %s: %w", id, err)
		}
		res := resp.GetResponseEnvelopeCenseyeResultsResponse().GetResult()
		if res == nil {
			return nil, nil, fmt.Errorf("censeye results %s: %w", id, errNoResult)
		}
		return res.Results, res.NextPageToken, nil
	}, fn)
}

// CenseyeJobs lists CensEye jobs, optionally only those for one asset.
func (c *Client) CenseyeJobs(ctx context.Context, target string, fn func(components.CenseyeJob) error) (int, error) {
	req := operations.V3ThreathuntingCenseyeJobsListRequest{PageSize: censys.Pointer(100)}
	if strings.TrimSpace(target) != "" {
		t, err := censeyeTarget(target)
		if err != nil {
			return 0, err
		}
		req.HostID, req.CertificateID, req.WebpropertyID = t.HostID, t.CertificateID, t.WebpropertyID
	}
	return walk(ctx, 0, func(token *string) ([]components.CenseyeJob, *string, error) {
		req.PageToken = token
		resp, err := c.sdk.ThreatHunting.ListCenseyeJobs(ctx, req)
		if err != nil {
			return nil, nil, fmt.Errorf("list censeye jobs: %w", err)
		}
		res := resp.GetResponseEnvelopeCenseyeJobsListResponse().GetResult()
		if res == nil {
			return nil, nil, fmt.Errorf("list censeye jobs: %w", errNoResult)
		}
		return res.Jobs, res.NextPageToken, nil
	}, fn)
}

// Discover starts a Live Discovery scan, which looks for a service not yet
// observed at an address and port, or a web origin at a hostname and port. The
// scan runs for several minutes; follow it with ScanStatus.
func (c *Client) Discover(ctx context.Context, host string, port int) (*components.TrackedScan, error) {
	host = strings.TrimSpace(host)
	if host == "" {
		return nil, errors.New("discovery host cannot be empty")
	}
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("port %d is not between 1 and 65535", port)
	}

	var target components.ScansDiscoveryInputBodyTarget
	if addr, err := netip.ParseAddr(host); err == nil {
		target = components.CreateScansDiscoveryInputBodyTargetTarget1(components.Target1{
			HostPort: components.HostPort{IP: addr.String(), Port: port},
		})
	} else {
		target = components.CreateScansDiscoveryInputBodyTargetTarget2(components.Target2{
			HostnamePort: components.HostnamePort{Hostname: host, Port: port},
		})
	}

	resp, err := c.sdk.ThreatHunting.CreateTrackedScan(ctx, operations.V3ThreathuntingScansDiscoveryRequest{
		ScansDiscoveryInputBody: components.ScansDiscoveryInputBody{Target: target},
	})
	if err != nil {
		return nil, fmt.Errorf("discover %s:%d: %w", host, port, err)
	}
	scan := resp.GetResponseEnvelopeTrackedScan().GetResult()
	if scan == nil {
		return nil, fmt.Errorf("discover %s:%d: %w", host, port, errNoResult)
	}
	return scan, nil
}
