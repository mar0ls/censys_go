package cli

import (
	"context"
	"flag"
	"fmt"
	"strings"
	"time"

	"github.com/mar0ls/censys_go/internal/censysx"
	"github.com/mar0ls/censys_go/internal/render"
)

// assetCommands are the lookups for single assets and the helpers around them:
// certificates, web properties, snapshots and legacy-query conversion.
func assetCommands() []command {
	var (
		inputFile string
		atTime    string
		pem       bool
		since     string
		until     string
	)

	return []command{
		{
			name:    "cert",
			args:    "SHA256 [SHA256 ...] [-f FILE] [--pem]",
			summary: "look up certificates by SHA-256 fingerprint; --pem prints the certificate itself",
			register: func(fs *flag.FlagSet) {
				fs.StringVar(&inputFile, "f", "", "read fingerprints from a file, one per line")
				fs.BoolVar(&pem, "pem", false, "print each certificate as PEM instead of a record")
			},
			run: func(ctx context.Context, s *session, args []string) error {
				if len(args) == 0 && inputFile == "" {
					return fmt.Errorf("%w: cert needs at least one fingerprint", ErrUsage)
				}
				fingerprints, err := collectLines(s, args, inputFile)
				if err != nil {
					return err
				}
				if pem {
					return runCertPEM(ctx, s, fingerprints)
				}
				return runCerts(ctx, s, fingerprints)
			},
		},
		{
			name:    "webprop",
			args:    "HOST:PORT [HOST:PORT ...] [-f FILE] [--at T]",
			summary: "fetch web properties (hostname and port), in batches of a hundred",
			register: func(fs *flag.FlagSet) {
				fs.StringVar(&inputFile, "f", "", "read web properties from a file, one per line")
				fs.StringVar(&atTime, "at", "", "snapshot time as RFC3339 or YYYY-MM-DD, for a historical view")
			},
			run: func(ctx context.Context, s *session, args []string) error {
				if len(args) == 0 && inputFile == "" {
					return fmt.Errorf("%w: webprop needs at least one HOST:PORT", ErrUsage)
				}
				at, err := parseAtTime(atTime)
				if err != nil {
					return err
				}
				ids, err := collectLines(s, args, inputFile)
				if err != nil {
					return err
				}
				for _, id := range ids {
					if host, port, ok := strings.Cut(id, ":"); !ok || host == "" || port == "" {
						return fmt.Errorf("%w: %q is not HOST:PORT", ErrUsage, id)
					}
				}
				return runWebProps(ctx, s, ids, at)
			},
		},
		{
			name:    "host-diff",
			args:    "IP [--since D] [--until D]",
			summary: "show which services appeared, vanished or changed on a host between two moments",
			register: func(fs *flag.FlagSet) {
				fs.StringVar(&since, "since", "", "earlier snapshot, RFC3339 or YYYY-MM-DD (default 7 days before --until)")
				fs.StringVar(&until, "until", "", "later snapshot (default now)")
			},
			run: func(ctx context.Context, s *session, args []string) error {
				if len(args) != 1 {
					return fmt.Errorf("%w: host-diff takes exactly one host", ErrUsage)
				}
				from, to, err := sinceUntil(since, until, 7)
				if err != nil {
					return err
				}
				changes, err := s.client.HostDiff(ctx, args[0], from, to)
				if err != nil {
					return err
				}

				stream := s.stream()
				for _, c := range changes {
					if err := stream.Record(render.HostChange(c)); err != nil {
						_ = stream.Close()
						return err
					}
				}
				if err := stream.Close(); err != nil {
					return err
				}
				if len(changes) == 0 {
					s.okf("no service changes between %s and %s", from.Format("2006-01-02"), whenText(to))
					return nil
				}
				s.okf("%d changes between %s and %s", len(changes), from.Format("2006-01-02"), whenText(to))
				return nil
			},
		},
		{
			name:    "convert-query",
			args:    "QUERY [QUERY ...] [-f FILE]",
			summary: "translate legacy Censys Search queries into CenQL",
			register: func(fs *flag.FlagSet) {
				fs.StringVar(&inputFile, "f", "", "read queries from a file, one per line")
			},
			run: func(ctx context.Context, s *session, args []string) error {
				queries, err := collectLines(s, args, inputFile)
				if err != nil {
					return err
				}
				results, err := s.client.ConvertQueries(ctx, queries)
				if err != nil {
					return err
				}

				stream := s.stream()
				failed := 0
				for _, r := range results {
					if len(r.Errors) > 0 || r.ConvertedQuery == nil {
						failed++
					}
					if err := stream.Record(render.Conversion(r)); err != nil {
						_ = stream.Close()
						return err
					}
				}
				if err := stream.Close(); err != nil {
					return err
				}
				s.okf("%d queries converted, %d could not be", len(results)-failed, failed)
				return nil
			},
		},
	}
}

// whenText renders an instant for a summary line, with the zero time meaning now.
func whenText(t time.Time) string {
	if t.IsZero() {
		return "now"
	}
	return t.Format("2006-01-02")
}

// runCerts looks certificates up one at a time for a single fingerprint and in
// batches otherwise.
func runCerts(ctx context.Context, s *session, fingerprints []string) error {
	if len(fingerprints) == 1 {
		cert, err := s.client.Certificate(ctx, fingerprints[0])
		if err != nil {
			return err
		}
		stream := s.stream()
		if err := stream.Record(render.Certificate(cert)); err != nil {
			_ = stream.Close()
			return err
		}
		return stream.Close()
	}

	stream := s.stream()
	found := 0

	s.infof("%d certificates to fetch in %d request(s)", len(fingerprints), len(chunk(fingerprints, censysx.MaxBatchSize)))
	var runErr error
	for _, batch := range chunk(fingerprints, censysx.MaxBatchSize) {
		if ctx.Err() != nil {
			runErr = ctx.Err()
			break
		}
		certs, err := s.client.Certificates(ctx, batch)
		if err != nil {
			runErr = err
			break
		}
		for i := range certs {
			if err := stream.Record(render.Certificate(&certs[i])); err != nil {
				runErr = err
				break
			}
			found++
		}
		if runErr != nil {
			break
		}
	}
	if closeErr := stream.Close(); runErr == nil {
		runErr = closeErr
	}
	if Interrupted(ctx, runErr) {
		s.warnf("interrupted after %d certificates; results so far are written", found)
		return ctx.Err()
	}
	if runErr != nil {
		return runErr
	}
	s.okf("%d certificates written, %d not present in Censys", found, len(fingerprints)-found)
	return nil
}

// runCertPEM prints each certificate as PEM to the result stream. PEM is not a
// record, so --format does not apply.
func runCertPEM(ctx context.Context, s *session, fingerprints []string) error {
	for _, fp := range fingerprints {
		pem, err := s.client.CertificatePEM(ctx, fp)
		if err != nil {
			return err
		}
		if _, err := fmt.Fprint(s.out, pem); err != nil {
			return fmt.Errorf("writing PEM: %w", err)
		}
		if !strings.HasSuffix(pem, "\n") {
			_, _ = fmt.Fprintln(s.out)
		}
	}
	return nil
}

// runWebProps fetches web properties through the batch endpoint.
func runWebProps(ctx context.Context, s *session, ids []string, at *time.Time) error {
	batches := chunk(ids, censysx.MaxBatchSize)
	s.infof("%d web properties to fetch in %d request(s)", len(ids), len(batches))

	stream := s.stream()
	found := 0
	var runErr error
	for _, batch := range batches {
		if ctx.Err() != nil {
			runErr = ctx.Err()
			break
		}
		props, err := s.client.WebProperties(ctx, batch, at)
		if err != nil {
			runErr = err
			break
		}
		for i := range props {
			if err := stream.Record(render.WebProperty(&props[i])); err != nil {
				runErr = err
				break
			}
			found++
		}
		if runErr != nil {
			break
		}
	}
	if closeErr := stream.Close(); runErr == nil {
		runErr = closeErr
	}
	if Interrupted(ctx, runErr) {
		s.warnf("interrupted after %d web properties; results so far are written", found)
		return ctx.Err()
	}
	if runErr != nil {
		return runErr
	}
	s.okf("%d web properties written, %d not present in Censys", found, len(ids)-found)
	return nil
}
