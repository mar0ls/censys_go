package censysx

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/censys/censys-sdk-go/models/components"
	"github.com/censys/censys-sdk-go/models/operations"
)

// RescanCredits is what a Live Rescan costs, per the endpoint's documentation.
// It is Enterprise-only, so callers surface the cost before starting one.
const RescanCredits = 10

// RescanTarget identifies what to rescan: a service at an address, or a web
// origin at a hostname.
type RescanTarget struct {
	// Host is an IP address or a hostname.
	Host string
	Port int

	// Protocol and Transport describe a service on an IP address ("HTTP",
	// "tcp"). They are required for an address and ignored for a hostname.
	Protocol  string
	Transport string
}

// ParseRescanTarget splits "host:port" or "[v6]:port" and fills the transport
// default. Whether the host is an address or a name decides which kind of
// target the API receives.
func ParseRescanTarget(spec, protocol, transport string) (RescanTarget, error) {
	host, portText, err := net.SplitHostPort(strings.TrimSpace(spec))
	if err != nil {
		return RescanTarget{}, fmt.Errorf("target %q must be host:port (IPv6 as [addr]:port)", spec)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return RescanTarget{}, fmt.Errorf("port %q is not between 1 and 65535", portText)
	}

	t := RescanTarget{Host: host, Port: port}
	if IsIPTarget(host) {
		if protocol == "" {
			return RescanTarget{}, errors.New("rescanning an IP address needs --protocol, for example http or ssh")
		}
		if transport == "" {
			transport = "tcp"
		}
		t.Protocol = strings.ToUpper(protocol) // the API matches case
		t.Transport = strings.ToLower(transport)
	}
	return t, nil
}

// Rescan starts a Live Rescan and returns the tracked scan, whose ID can be
// passed to ScanStatus. The scan runs for several minutes.
func (c *Client) Rescan(ctx context.Context, t RescanTarget) (*components.TrackedScan, error) {
	var target components.ScansRescanInputBodyTarget

	if addr, err := netip.ParseAddr(t.Host); err == nil {
		transport := components.TargetTransportProtocol(t.Transport)
		if !validScanTransport(transport) {
			return nil, fmt.Errorf("transport %q is not supported (want tcp, udp or quic)", t.Transport)
		}
		target = components.CreateScansRescanInputBodyTargetOne(components.One{
			ServiceID: components.TargetServiceID{
				IP: addr.String(), Port: t.Port, Protocol: t.Protocol, TransportProtocol: transport,
			},
		})
	} else {
		if t.Host == "" {
			return nil, errors.New("rescan host cannot be empty")
		}
		target = components.CreateScansRescanInputBodyTargetTwo(components.Two{
			WebOrigin: components.TargetWebOrigin{Hostname: t.Host, Port: t.Port},
		})
	}

	resp, err := c.sdk.GlobalData.CreateTrackedScan(ctx, operations.V3GlobaldataScansRescanRequest{
		ScansRescanInputBody: components.ScansRescanInputBody{Target: target},
	})
	if err != nil {
		return nil, fmt.Errorf("rescan %s:%d: %w", t.Host, t.Port, err)
	}
	scan := resp.GetResponseEnvelopeTrackedScan().GetResult()
	if scan == nil {
		return nil, fmt.Errorf("rescan %s:%d: %w", t.Host, t.Port, errNoResult)
	}
	return scan, nil
}

// ScanStatus fetches a tracked scan by ID. The endpoint costs no credits.
func (c *Client) ScanStatus(ctx context.Context, id string) (*components.TrackedScan, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, errors.New("scan ID cannot be empty")
	}
	resp, err := c.sdk.GlobalData.GetTrackedScan(ctx, operations.V3GlobaldataScansGetRequest{ScanID: id})
	if err != nil {
		return nil, fmt.Errorf("scan %s: %w", id, err)
	}
	scan := resp.GetResponseEnvelopeTrackedScan().GetResult()
	if scan == nil {
		return nil, fmt.Errorf("scan %s: %w", id, errNoResult)
	}
	return scan, nil
}

func validScanTransport(t components.TargetTransportProtocol) bool {
	for _, known := range components.TargetTransportProtocolValues() {
		if t == known {
			return true
		}
	}
	return false
}
