package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/censys/censys-sdk-go/models/components"

	"github.com/mar0ls/censys_go/internal/censysx"
	"github.com/mar0ls/censys_go/internal/render"
)

// publicIPURL answers with the caller's public address. It is the same service
// the legacy Python CLI uses, and it is sent no Censys credentials.
var publicIPURL = "https://api.ipify.org?format=json"

// startBrowser opens a URL in the default browser.
var startBrowser = func(url string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url) // #nosec G204 -- the URL is built from a fixed base with escaped parts
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url) // #nosec G204 -- as above
	default:
		cmd = exec.Command("xdg-open", url) // #nosec G204 -- as above
	}
	return cmd.Run()
}

// openInBrowser opens url, printing it as well so it is usable over SSH.
func openInBrowser(s *session, url string) error {
	s.infof("opening %s", url)
	if err := startBrowser(url); err != nil {
		return fmt.Errorf("could not open a browser (%w); the page is %s", err, url)
	}
	return nil
}

// parityCommands are the commands people know from the legacy Python CLI.
func parityCommands() []command {
	var (
		atTime  string
		openWeb bool
		fields  string
		pages   int
	)

	return []command{
		{
			name:    "view",
			args:    "IP | SHA256 | HOST:PORT [--at T] [--open]",
			summary: "show the complete record of one asset, working out its kind from the identifier",
			register: func(fs *flag.FlagSet) {
				fs.StringVar(&atTime, "at", "", "snapshot time, RFC3339 or YYYY-MM-DD (not for certificates)")
				fs.BoolVar(&openWeb, "open", false, "open the asset in the browser instead of fetching it")
				fs.StringVar(&fields, "fields", "", "comma-separated CenQL fields to write instead of the whole record")
			},
			run: func(ctx context.Context, s *session, args []string) error {
				if len(args) != 1 {
					return fmt.Errorf("%w: view takes exactly one IP, SHA-256 fingerprint or HOST:PORT", ErrUsage)
				}
				at, err := parseAtTime(atTime)
				if err != nil {
					return err
				}
				show, err := newShape(false, fields)
				if err != nil {
					return err
				}
				show.full = len(show.fields) == 0
				return runView(ctx, s, strings.TrimSpace(args[0]), at, openWeb, show)
			},
		},
		{
			name:    "subdomains",
			args:    "DOMAIN [--pages N]",
			summary: "list the names under a domain seen in DNS, web properties and certificates",
			register: func(fs *flag.FlagSet) {
				fs.IntVar(&pages, "pages", 1, "pages of 100 certificates to read, 0 for every page")
			},
			run: func(ctx context.Context, s *session, args []string) error {
				if len(args) != 1 {
					return fmt.Errorf("%w: subdomains takes exactly one domain", ErrUsage)
				}
				if pages < 0 {
					return fmt.Errorf("%w: --pages cannot be negative", ErrUsage)
				}
				domain, err := censysx.NormalizeDomain(args[0])
				if err != nil {
					return fmt.Errorf("%w: %v", ErrUsage, err)
				}
				return runSubdomains(ctx, s, domain, pages)
			},
		},
		{
			name:    "hnri",
			args:    "[IP] [--open]",
			summary: "show what your own network exposes to the internet (asks api.ipify.org for your address)",
			register: func(fs *flag.FlagSet) {
				fs.BoolVar(&openWeb, "open", false, "open the host in the browser instead of fetching it")
			},
			run: func(ctx context.Context, s *session, args []string) error {
				if len(args) > 1 {
					return fmt.Errorf("%w: hnri takes at most one address", ErrUsage)
				}
				var ip string
				if len(args) == 1 {
					addr, err := netip.ParseAddr(args[0])
					if err != nil {
						return fmt.Errorf("%w: %q is not an IP address", ErrUsage, args[0])
					}
					ip = addr.String()
				} else {
					var err error
					if ip, err = publicIP(ctx); err != nil {
						return fmt.Errorf("finding your public address: %w; pass it as an argument instead", err)
					}
				}
				if openWeb {
					return openInBrowser(s, censysx.HostURL(ip))
				}
				return runHNRI(ctx, s, ip)
			},
		},
	}
}

// runView fetches one asset, or opens its page.
func runView(ctx context.Context, s *session, id string, at *time.Time, openWeb bool, show shape) error {
	var (
		none  components.SearchQueryHit
		page  string
		fetch func() (components.SearchQueryHit, error)
	)
	if addr, err := netip.ParseAddr(id); err == nil {
		page = censysx.HostURL(addr.String())
		fetch = func() (components.SearchQueryHit, error) {
			host, err := s.client.Host(ctx, addr.String(), at)
			if err != nil {
				return none, err
			}
			return render.HostHit(*host), nil
		}
	} else if fp, err := censysx.NormalizeFingerprint(id); err == nil {
		if at != nil {
			return fmt.Errorf("%w: --at does not apply to certificates, which never change", ErrUsage)
		}
		page = censysx.CertificateURL(fp)
		fetch = func() (components.SearchQueryHit, error) {
			cert, err := s.client.Certificate(ctx, fp)
			if err != nil {
				return none, err
			}
			return render.CertificateHit(*cert), nil
		}
	} else if host, port, ok := strings.Cut(id, ":"); ok && host != "" && port != "" {
		page = censysx.WebPropertyURL(id)
		fetch = func() (components.SearchQueryHit, error) {
			prop, err := s.client.WebProperty(ctx, id, at)
			if err != nil {
				return none, err
			}
			return render.WebPropertyHit(*prop), nil
		}
	} else {
		return fmt.Errorf("%w: %q is not an IP address, a SHA-256 fingerprint or HOST:PORT", ErrUsage, id)
	}

	if openWeb {
		return openInBrowser(s, page)
	}
	hit, err := fetch()
	if err != nil {
		return err
	}
	rec, _, err := show.hit(hit)
	if err != nil {
		return err
	}
	stream := s.stream()
	if err := stream.Record(rec); err != nil {
		_ = stream.Close()
		return err
	}
	return stream.Close()
}

// runSubdomains writes the names found, including those found before a failure.
func runSubdomains(ctx context.Context, s *session, domain string, pages int) error {
	report, runErr := s.client.Subdomains(ctx, domain, pages)
	if report == nil {
		return runErr
	}

	stream := s.stream()
	for _, name := range report.Names {
		if err := stream.Record(render.Subdomain(name)); err != nil {
			_ = stream.Close()
			return err
		}
	}
	if err := stream.Close(); err != nil {
		return err
	}
	for _, note := range report.Incomplete {
		s.warnf("incomplete, %s", note)
	}
	if Interrupted(ctx, runErr) {
		s.warnf("interrupted after %d names; results so far are written", len(report.Names))
		return ctx.Err()
	}
	if runErr != nil {
		s.warnf("%d names written before the failure", len(report.Names))
		return runErr
	}
	s.okf("%d names under %s", len(report.Names), domain)
	return nil
}

// runHNRI grades the services Censys sees on one address.
func runHNRI(ctx context.Context, s *session, ip string) error {
	s.infof("looking up %s", ip)
	host, err := s.client.Host(ctx, ip, nil)
	if err != nil && !censysx.IsNotFound(err) {
		return err
	}

	exposures := censysx.AssessExposure(censysx.NewHostRecord(host))
	stream := s.stream()
	high := 0
	for _, e := range exposures {
		if e.Risk == censysx.RiskHigh {
			high++
		}
		if err := stream.Record(render.Exposure(e)); err != nil {
			_ = stream.Close()
			return err
		}
	}
	if err := stream.Close(); err != nil {
		return err
	}
	if len(exposures) == 0 {
		s.okf("Censys sees no services on %s", ip)
		return nil
	}
	s.okf("%d services reachable on %s, %d of them high risk", len(exposures), ip, high)
	return nil
}

// publicIP asks an outside service which address this machine appears as.
func publicIP(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, publicIPURL, nil)
	if err != nil {
		return "", err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("the lookup service answered HTTP %d", resp.StatusCode)
	}

	var body struct {
		IP string `json:"ip"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&body); err != nil {
		return "", err
	}
	addr, err := netip.ParseAddr(body.IP)
	if err != nil {
		return "", errors.New("the lookup service did not answer with an address")
	}
	return addr.String(), nil
}
