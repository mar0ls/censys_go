package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/censys/censys-sdk-go/models/components"

	"github.com/mar0ls/censys_go/internal/censysx"
	"github.com/mar0ls/censys_go/internal/render"
)

// threatCommands cover the Adversary Investigation module: active threats,
// CensEye pivots, value counts and Live Discovery. Per the Censys docs these
// need a Core organization with the module.
func threatCommands() []command {
	var (
		query    string
		where    []string
		interval time.Duration
		wait     time.Duration
	)

	return []command{
		{
			name:    "threats",
			args:    "[-q QUERY]",
			summary: "list the active threats Censys currently observes (Adversary Investigation module)",
			register: func(fs *flag.FlagSet) {
				fs.StringVar(&query, "q", "", "CenQL query narrowing the threats")
			},
			run: func(ctx context.Context, s *session, _ []string) error {
				threats, err := s.client.Threats(ctx, query)
				if err != nil {
					return err
				}
				stream := s.stream()
				for _, t := range threats {
					if err := stream.Record(render.Threat(t)); err != nil {
						_ = stream.Close()
						return err
					}
				}
				if err := stream.Close(); err != nil {
					return err
				}
				s.okf("%d active threats", len(threats))
				return nil
			},
		},
		{
			name:    "censeye",
			args:    "run TARGET | start TARGET | status JOB | results JOB | list [TARGET]",
			summary: "find the rare attributes an asset shares with others, to pivot to related infrastructure",
			register: func(fs *flag.FlagSet) {
				fs.DurationVar(&interval, "interval", 3*time.Second, "run: how often to check whether the job finished")
				fs.DurationVar(&wait, "wait", 10*time.Minute, "run: give up waiting after this long")
			},
			run: func(ctx context.Context, s *session, args []string) error {
				if len(args) == 0 {
					return fmt.Errorf("%w: censeye needs an action: run, start, status, results or list", ErrUsage)
				}
				action, rest := args[0], args[1:]
				one := func() (string, error) {
					if len(rest) != 1 {
						return "", fmt.Errorf("%w: censeye %s takes exactly one argument", ErrUsage, action)
					}
					return rest[0], nil
				}

				switch action {
				case "start":
					target, err := one()
					if err != nil {
						return err
					}
					job, err := s.client.CenseyeStart(ctx, target)
					if err != nil {
						return err
					}
					s.okf("job %s started; follow it with: %s censeye status %s", job.JobID, progName, job.JobID)
					return writeOne(s, render.CenseyeJob(*job))

				case "status":
					id, err := one()
					if err != nil {
						return err
					}
					job, err := s.client.CenseyeJob(ctx, id)
					if err != nil {
						return err
					}
					return writeOne(s, render.CenseyeJob(*job))

				case "results":
					id, err := one()
					if err != nil {
						return err
					}
					return streamCenseyeResults(ctx, s, id)

				case "list":
					if len(rest) > 1 {
						return fmt.Errorf("%w: censeye list takes at most one target", ErrUsage)
					}
					target := ""
					if len(rest) == 1 {
						target = rest[0]
					}
					stream := s.stream()
					pages, err := s.client.CenseyeJobs(ctx, target, func(j components.CenseyeJob) error { return stream.Record(render.CenseyeJob(j)) })
					return finishList(s, stream, err, "jobs", pages)

				case "run":
					target, err := one()
					if err != nil {
						return err
					}
					if interval <= 0 || wait <= 0 {
						return fmt.Errorf("%w: --interval and --wait must be positive", ErrUsage)
					}
					job, err := s.client.CenseyeStart(ctx, target)
					if err != nil {
						return err
					}
					s.infof("job %s started; waiting up to %s", job.JobID, wait)
					done, err := s.client.CenseyeWait(ctx, job.JobID, interval, wait)
					if err != nil {
						if errors.Is(err, censysx.ErrJobFailed) {
							return err
						}
						s.warnf("stopped waiting; the job keeps running: %s censeye results %s", progName, job.JobID)
						return err
					}
					if done.ResultCount != nil {
						s.infof("job finished with %d pivots", *done.ResultCount)
					}
					return streamCenseyeResults(ctx, s, job.JobID)

				default:
					return fmt.Errorf("%w: unknown censeye action %q", ErrUsage, action)
				}
			},
		},
		{
			name:    "value-counts",
			args:    "--where FIELD=VALUE[,FIELD=VALUE...] [--where ...] [-q QUERY]",
			summary: "count assets sharing chosen field values, to test a pivot before hunting with it",
			register: func(fs *flag.FlagSet) {
				fs.Func("where", "one condition: field=value pairs, comma-separated, all on the same nested object (repeatable; up to 5 pairs each)",
					func(v string) error { where = append(where, v); return nil })
				fs.StringVar(&query, "q", "", "CenQL query restricting the assets counted")
			},
			run: func(ctx context.Context, s *session, _ []string) error {
				if len(where) == 0 {
					return fmt.Errorf("%w: value-counts needs at least one --where", ErrUsage)
				}
				var conditions [][]components.FieldValuePair
				for _, w := range where {
					var pairs []components.FieldValuePair
					for _, part := range splitList(w) {
						p, err := censysx.ParseFieldValue(part)
						if err != nil {
							return fmt.Errorf("%w: %v", ErrUsage, err)
						}
						pairs = append(pairs, p)
					}
					if len(pairs) == 0 {
						return fmt.Errorf("%w: --where %q has no field=value pairs", ErrUsage, w)
					}
					conditions = append(conditions, pairs)
				}

				counts, err := s.client.ValueCounts(ctx, query, conditions)
				if err != nil {
					return err
				}
				stream := s.stream()
				for i, n := range counts {
					if i >= len(conditions) {
						break
					}
					if err := stream.Record(render.ValueCount(conditions[i], n)); err != nil {
						_ = stream.Close()
						return err
					}
				}
				return stream.Close()
			},
		},
		{
			name:    "discover",
			args:    "HOST:PORT",
			summary: "start a live discovery scan for a service not yet observed at an address or hostname",
			run: func(ctx context.Context, s *session, args []string) error {
				if len(args) != 1 {
					return fmt.Errorf("%w: discover takes exactly one HOST:PORT", ErrUsage)
				}
				host, portText, err := net.SplitHostPort(strings.TrimSpace(args[0]))
				if err != nil {
					return fmt.Errorf("%w: %q must be host:port (IPv6 as [addr]:port)", ErrUsage, args[0])
				}
				port, err := strconv.Atoi(portText)
				if err != nil || port < 1 || port > 65535 {
					return fmt.Errorf("%w: port %q is not between 1 and 65535", ErrUsage, portText)
				}
				scan, err := s.client.Discover(ctx, host, port)
				if err != nil {
					return err
				}
				s.okf("discovery started; follow it with: %s scan-status %s", progName, derefStr(scan.TrackedScanID))
				return writeOne(s, render.Scan(scan))
			},
		},
	}
}

// streamCenseyeResults writes every pivot a finished job found.
func streamCenseyeResults(ctx context.Context, s *session, id string) error {
	stream := s.stream()
	pages, err := s.client.CenseyeResults(ctx, id, func(r components.CenseyeResult) error {
		return stream.Record(render.CenseyeResult(r))
	})
	return finishList(s, stream, err, "pivots", pages)
}
