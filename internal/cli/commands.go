package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"strings"
	"time"

	"github.com/censys/censys-sdk-go/models/components"

	"github.com/mar0ls/censys_go/internal/censysx"
	"github.com/mar0ls/censys_go/internal/config"
	"github.com/mar0ls/censys_go/internal/hunt"
	"github.com/mar0ls/censys_go/internal/render"
	"github.com/mar0ls/censys_go/internal/ui"
)

// commands returns the subcommand table.
func commands() []command {
	var (
		query      string
		pages      int
		pageSize   int
		allFields  bool
		field      string
		buckets    int
		inputFile  string
		atTime     string
		days       int
		since      string
		until      string
		port       int
		protocol   string
		noBatch    bool
		unscanned  bool
		collection string
		openWeb    bool
		full       bool

		transport   string
		recordTypes string
		ranges      bool
		fieldList   string
		excludeList string
	)

	core := []command{
		{
			name:    "search",
			args:    "QUERY [--pages N] [--fields F,..]",
			summary: "run a CenQL query and stream matching hosts, certificates and web properties",
			register: func(fs *flag.FlagSet) {
				fs.StringVar(&query, "q", "", "CenQL query (required)")
				fs.IntVar(&pages, "pages", 1, "pages to fetch, 0 for every page")
				fs.IntVar(&pageSize, "page-size", 0, "results per page, at most 100 (0 for the maximum)")
				fs.BoolVar(&allFields, "full", false, "write complete records, as view does for one asset; costs no more than the default")
				fs.BoolVar(&allFields, "all-fields", false, "same as --full")
				fs.StringVar(&fieldList, "fields", "", "comma-separated CenQL fields to return, which also become the table and csv columns")
				fs.BoolVar(&openWeb, "open", false, "open the query in the browser instead of running it")
				fs.StringVar(&collection, "collection", "", "search only the assets in this collection ID")
			},
			run: func(ctx context.Context, s *session, args []string) error {
				if query == "" && len(args) > 0 {
					query = strings.Join(args, " ")
				}
				if query == "" {
					return fmt.Errorf("%w: search needs a query (-q)", ErrUsage)
				}
				if pages < 0 {
					return fmt.Errorf("%w: --pages cannot be negative", ErrUsage)
				}
				if pageSize < 0 || pageSize > censysx.MaxSearchPageSize {
					return fmt.Errorf("%w: --page-size must be between 1 and %d", ErrUsage, censysx.MaxSearchPageSize)
				}
				if openWeb {
					return openInBrowser(s, censysx.SearchURL(query))
				}
				show, err := newShape(allFields, fieldList)
				if err != nil {
					return err
				}
				return runSearch(ctx, s, censysx.SearchParams{
					Query:      query,
					Fields:     show.request,
					PageSize:   pageSize,
					AllFields:  allFields,
					Collection: collection,
				}, pages, show)
			},
		},
		{
			name:    "host",
			args:    "[IP|CIDR ...] [-f FILE]",
			summary: "fetch hosts by address; reads stdin when given neither arguments nor a file",
			register: func(fs *flag.FlagSet) {
				fs.StringVar(&inputFile, "f", "", "read targets from a file, one per line")
				fs.StringVar(&atTime, "at", "", "snapshot time as RFC3339, for a historical view")
				fs.BoolVar(&noBatch, "no-batch", false, "fetch one host per request instead of in batches")
				fs.BoolVar(&unscanned, "unscanned", false, "in a list, also look up the addresses without scanned services, 1 credit each")
				fs.BoolVar(&full, "full", false, "write the complete record in the JSON formats, not the summary")
				fs.StringVar(&fieldList, "fields", "", "comma-separated CenQL fields to write, which also become the table and csv columns")
			},
			run: func(ctx context.Context, s *session, args []string) error {
				targets, err := collectTargets(s, args, inputFile)
				if err != nil {
					return err
				}
				at, err := parseAtTime(atTime)
				if err != nil {
					return err
				}
				show, err := newShape(full, fieldList)
				if err != nil {
					return err
				}
				if noBatch {
					return runHostsOneByOne(ctx, s, targets, at, show)
				}
				return runHosts(ctx, s, targets, censysx.HostLookup{At: at, Unscanned: unscanned}, show)
			},
		},
		{
			name:    "cert-hosts",
			args:    "SHA256 [--since D] [--until D] [--port N]",
			summary: "list every host observed serving a certificate, including ones now dark",
			register: func(fs *flag.FlagSet) {
				fs.StringVar(&since, "since", "", "only ranges ending at or after this time")
				fs.StringVar(&until, "until", "", "only ranges starting at or before this time")
				fs.IntVar(&port, "port", 0, "restrict to one port")
				fs.StringVar(&protocol, "protocol", "", "restrict to one transport protocol")
				fs.IntVar(&pages, "pages", 0, "pages of 100 to fetch, 0 for every page; each costs 5 credits")
			},
			run: func(ctx context.Context, s *session, args []string) error {
				if len(args) != 1 {
					return fmt.Errorf("%w: cert-hosts takes exactly one fingerprint", ErrUsage)
				}
				start, err := parseAtTime(since)
				if err != nil {
					return err
				}
				end, err := parseAtTime(until)
				if err != nil {
					return err
				}
				if pages < 0 {
					return fmt.Errorf("%w: --pages cannot be negative", ErrUsage)
				}
				return runCertHosts(ctx, s, censysx.CertObservationParams{
					Fingerprint: args[0],
					Start:       valueOrZero(start),
					End:         valueOrZero(end),
					Port:        port,
					Protocol:    protocol,
					MaxPages:    pages,
				})
			},
		},
		{
			name:    "timeline",
			args:    "IP [--since D] [--until D]",
			summary: "show a host's service and certificate changes over a window",
			register: func(fs *flag.FlagSet) {
				fs.StringVar(&since, "since", "", "window start, RFC3339 or YYYY-MM-DD (default 30 days ago)")
				fs.StringVar(&until, "until", "", "window end, RFC3339 or YYYY-MM-DD (default now)")
			},
			run: func(ctx context.Context, s *session, args []string) error {
				if len(args) != 1 {
					return fmt.Errorf("%w: timeline takes exactly one host", ErrUsage)
				}
				from, to, err := timelineWindow(since, until)
				if err != nil {
					return err
				}

				timeline, err := s.client.Timeline(ctx, args[0], from, to)
				if err != nil {
					return err
				}

				return writeEvents(s, timeline.Events, from, to)
			},
		},
		{
			name:    "enrich",
			args:    "[IP ...] [-f FILE] [--fields F,..] [--exclude F,..]",
			summary: "enrich addresses with location, ASN, labels and reputation, without spending credits",
			register: func(fs *flag.FlagSet) {
				fs.StringVar(&inputFile, "f", "", "read targets from a file, one per line")
				fs.StringVar(&fieldList, "fields", "", "comma-separated fields to keep, such as services.port")
				fs.StringVar(&excludeList, "exclude", "", "comma-separated fields to drop; cannot be combined with --fields")
			},
			run: func(ctx context.Context, s *session, args []string) error {
				if fieldList != "" && excludeList != "" {
					return fmt.Errorf("%w: --fields and --exclude cannot be combined", ErrUsage)
				}
				targets, err := collectTargets(s, args, inputFile)
				if err != nil {
					return err
				}
				return runEnrich(ctx, s, targets, splitList(fieldList), splitList(excludeList))
			},
		},
		{
			name:    "dns",
			args:    "NAME|IP [--type A,MX] [--ranges] [--since D] [--until D]",
			summary: "show the DNS records a name resolved to, or the names that resolved to an address",
			register: func(fs *flag.FlagSet) {
				fs.StringVar(&recordTypes, "type", "", "comma-separated record types: A, AAAA, MX, NS, SOA, TXT (addresses: A, AAAA)")
				fs.BoolVar(&ranges, "ranges", false, "list each observation window separately instead of folding them")
				fs.StringVar(&since, "since", "", "window start, RFC3339 or YYYY-MM-DD")
				fs.StringVar(&until, "until", "", "window end, RFC3339 or YYYY-MM-DD")
				fs.IntVar(&pages, "pages", 0, "pages of 100 to fetch, 0 for every page")
			},
			run: func(ctx context.Context, s *session, args []string) error {
				if len(args) != 1 {
					return fmt.Errorf("%w: dns takes exactly one name or address", ErrUsage)
				}
				start, err := parseAtTime(since)
				if err != nil {
					return err
				}
				end, err := parseAtTime(until)
				if err != nil {
					return err
				}
				if pages < 0 {
					return fmt.Errorf("%w: --pages cannot be negative", ErrUsage)
				}
				return runDNS(ctx, s, censysx.DNSParams{
					Target:      args[0],
					RecordTypes: splitList(recordTypes),
					Start:       valueOrZero(start),
					End:         valueOrZero(end),
					Ranges:      ranges,
					MaxPages:    pages,
				})
			},
		},
		{
			name:    "service-history",
			args:    "IP [--port N] [--protocol P] [--transport T] [--since D] [--until D]",
			summary: "show when services were open on a host, as time ranges",
			register: func(fs *flag.FlagSet) {
				fs.IntVar(&port, "port", 0, "restrict to one port")
				fs.StringVar(&protocol, "protocol", "", "restrict to one application protocol, such as http")
				fs.StringVar(&transport, "transport", "", "restrict to one transport: tcp, udp or quic")
				fs.StringVar(&since, "since", "", "window start, RFC3339 or YYYY-MM-DD")
				fs.StringVar(&until, "until", "", "window end, RFC3339 or YYYY-MM-DD")
				fs.IntVar(&pages, "pages", 0, "pages of 100 to fetch, 0 for every page")
			},
			run: func(ctx context.Context, s *session, args []string) error {
				if len(args) != 1 {
					return fmt.Errorf("%w: service-history takes exactly one host", ErrUsage)
				}
				start, err := parseAtTime(since)
				if err != nil {
					return err
				}
				end, err := parseAtTime(until)
				if err != nil {
					return err
				}
				if pages < 0 {
					return fmt.Errorf("%w: --pages cannot be negative", ErrUsage)
				}
				return runServiceHistory(ctx, s, censysx.ServiceHistoryParams{
					Host:      args[0],
					Start:     valueOrZero(start),
					End:       valueOrZero(end),
					Port:      port,
					Protocol:  protocol,
					Transport: transport,
					MaxPages:  pages,
				})
			},
		},
		{
			name:    "webprop-timeline",
			args:    "HOST:PORT [--since D] [--until D]",
			summary: "show a web property's scan and certificate changes over a window",
			register: func(fs *flag.FlagSet) {
				fs.StringVar(&since, "since", "", "window start, RFC3339 or YYYY-MM-DD (default 30 days ago)")
				fs.StringVar(&until, "until", "", "window end, RFC3339 or YYYY-MM-DD (default now)")
			},
			run: func(ctx context.Context, s *session, args []string) error {
				if len(args) != 1 {
					return fmt.Errorf("%w: webprop-timeline takes exactly one HOST:PORT", ErrUsage)
				}
				from, to, err := timelineWindow(since, until)
				if err != nil {
					return err
				}
				timeline, err := s.client.WebPropertyTimeline(ctx, args[0], from, to)
				if err != nil {
					return err
				}

				return writeEvents(s, timeline.Events, from, to)
			},
		},
		{
			name:    "rescan",
			args:    "HOST:PORT [--protocol P] [--transport T]",
			summary: "start a live rescan of a service (IP) or web origin (hostname)",
			register: func(fs *flag.FlagSet) {
				fs.StringVar(&protocol, "protocol", "", "application protocol; required when the target is an IP address")
				fs.StringVar(&transport, "transport", "", "transport protocol for an IP target (default tcp)")
			},
			run: func(ctx context.Context, s *session, args []string) error {
				if len(args) != 1 {
					return fmt.Errorf("%w: rescan takes exactly one HOST:PORT", ErrUsage)
				}
				target, err := censysx.ParseRescanTarget(args[0], protocol, transport)
				if err != nil {
					return fmt.Errorf("%w: %v", ErrUsage, err)
				}
				s.infof("starting a live rescan of %s:%d, %d credits", target.Host, target.Port, censysx.RescanCredits)
				scan, err := s.client.Rescan(ctx, target)
				if err != nil {
					return err
				}
				stream := s.stream()
				if err := stream.Record(render.Scan(scan)); err != nil {
					_ = stream.Close()
					return err
				}
				if err := stream.Close(); err != nil {
					return err
				}
				s.okf("rescan started; follow it with: %s scan-status %s", progName, derefStr(scan.TrackedScanID))
				return nil
			},
		},
		{
			name:    "scan-status",
			args:    "SCAN_ID",
			summary: "check a live rescan or discovery scan (costs no credits)",
			run: func(ctx context.Context, s *session, args []string) error {
				if len(args) != 1 {
					return fmt.Errorf("%w: scan-status takes exactly one scan ID", ErrUsage)
				}
				scan, err := s.client.ScanStatus(ctx, args[0])
				if err != nil {
					return err
				}
				stream := s.stream()
				if err := stream.Record(render.Scan(scan)); err != nil {
					_ = stream.Close()
					return err
				}
				return stream.Close()
			},
		},
		{
			name:    "aggregate",
			args:    "QUERY [--field F] [--buckets N]",
			summary: "bucket a query by field to see how a population is distributed",
			register: func(fs *flag.FlagSet) {
				fs.StringVar(&query, "q", "", "CenQL query (required)")
				fs.StringVar(&field, "field", "host.services.port", "field to aggregate on")
				fs.IntVar(&buckets, "buckets", 20, "number of buckets to return")
				fs.StringVar(&collection, "collection", "", "aggregate only the assets in this collection ID")
			},
			run: func(ctx context.Context, s *session, args []string) error {
				if query == "" {
					query = strings.Join(args, " ")
				}
				if query == "" {
					return fmt.Errorf("%w: aggregate needs a query (-q)", ErrUsage)
				}
				if buckets <= 0 {
					return fmt.Errorf("%w: --buckets must be positive", ErrUsage)
				}

				var result *components.SearchAggregateResponse
				var err error
				if collection != "" {
					result, err = s.client.AggregateCollection(ctx, collection, query, field, int64(buckets))
				} else {
					result, err = s.client.Aggregate(ctx, query, field, int64(buckets))
				}
				if err != nil {
					return err
				}

				stream := s.stream()
				for _, b := range result.GetBuckets() {
					if err := stream.Record(render.Bucket(field, b)); err != nil {
						_ = stream.Close()
						return err
					}
				}
				if err := stream.Close(); err != nil {
					return err
				}
				s.okf("%d buckets over %d matches", len(result.GetBuckets()), result.GetTotalCount())
				return nil
			},
		},
		{
			name:    "credits",
			args:    "[--days N]",
			summary: "report the credit balance and recent usage",
			register: func(fs *flag.FlagSet) {
				fs.IntVar(&days, "days", 30, "usage window in days")
			},
			run: func(ctx context.Context, s *session, _ []string) error {
				balance, err := s.client.Balance(ctx)
				if err != nil {
					return err
				}

				// The usage report is organization-scoped; a user wallet has no
				// equivalent, so its absence is not an error worth failing on.
				usage, err := s.client.CreditUsage(ctx, days)
				if err != nil {
					s.warnf("usage report unavailable: %s", censysx.Explain(err))
					usage = nil
				}

				stream := s.stream()
				if err := stream.Record(render.BalanceRow(balance, usage, days)); err != nil {
					_ = stream.Close()
					return err
				}
				return stream.Close()
			},
		},
		{
			name:    "ui",
			args:    "",
			summary: "start the interactive menu",
			run: func(ctx context.Context, s *session, _ []string) error {
				return ui.New(ui.Options{
					Client:  s.client,
					Format:  s.format,
					In:      s.env.In,
					Out:     s.out,
					Msg:     s.env.Msg,
					Explore: func(ctx context.Context, c *censysx.Client) error { return runTUI(ctx, s, c) },
					NewClient: func(c config.Credentials) *censysx.Client {
						return censysx.New(censysx.Options{OrgID: c.OrgID, Token: c.Token})
					},
				}).Run(ctx)
			},
		},
	}

	groups := [][]command{core, assetCommands(), parityCommands(), accountCommands(), collectionCommands(), tagCommands(), threatCommands(), {tuiCommand(), fieldsCommand(), completionCommand()}}
	var all []command
	for _, g := range groups {
		all = append(all, g...)
	}
	return all
}

// runSearch streams every page of a query through the session's renderer.
func runSearch(ctx context.Context, s *session, params censysx.SearchParams, pages int, show shape) error {
	stream := s.stream()
	count, unknown := 0, 0

	err := s.client.SearchEach(ctx, params, pages, func(page censysx.SearchPage) error {
		for _, hit := range page.Hits {
			rec, known, err := show.hit(hit)
			if err != nil {
				return err
			}
			if !known {
				unknown++
				continue
			}
			if err := stream.Record(rec); err != nil {
				return err
			}
			count++
		}
		s.infof("%d results written (%.0f match the query)", count, page.TotalHits)
		return nil
	})
	if closeErr := stream.Close(); err == nil {
		err = closeErr
	}
	// Whatever was written before the interrupt is valid and already flushed,
	// but the run did not complete, so the status still has to say so.
	if Interrupted(ctx, err) {
		s.warnf("interrupted after %d results; results so far are written", count)
		return ctx.Err()
	}
	if err != nil {
		return err
	}
	if unknown > 0 {
		s.warnf("%d results of a kind this version does not know were skipped", unknown)
	}

	if count == 0 {
		s.warnf("no results")
		return nil
	}
	s.okf("%d results written", count)
	return nil
}

// runHosts fetches targets the cheapest way available: by searching for them, a
// hundred for one credit, or through the batch endpoint at one credit each.
func runHosts(ctx context.Context, s *session, targets []string, opts censysx.HostLookup, show shape) error {
	extra := ""
	searched := s.client.SearchesHosts(len(targets), opts.At)
	if searched && opts.Unscanned {
		extra = ", plus 1 for each address without scanned services"
	}
	s.infof("%d hosts to fetch for %d credit(s)%s", len(targets), s.client.HostsCost(len(targets), opts), extra)

	stream := s.stream()
	passive := 0
	found, missing, err := s.client.FindHosts(ctx, targets, opts, func(host components.Host) error {
		rec := censysx.NewHostRecord(&host)
		if !rec.Scanned() {
			passive++
		}
		row, err := show.host(rec)
		if err != nil {
			return err
		}
		return stream.Record(row)
	})
	if closeErr := stream.Close(); err == nil {
		err = closeErr
	}
	if Interrupted(ctx, err) {
		s.warnf("interrupted after %d hosts; results so far are written", found)
		return ctx.Err()
	}
	if err != nil {
		return err
	}

	if searched && !opts.Unscanned {
		s.okf("%d hosts written", found)
		if missing > 0 {
			s.warnf("%d of %d have no scanned services and were left out; --unscanned looks them up for 1 credit each, enrich for none",
				missing, len(targets))
		}
		return nil
	}
	s.okf("%d hosts written, %d not present in Censys", found, missing)
	reportPassive(s, passive, found)
	return nil
}

// reportPassive flags records with no services. Censys answers for almost any
// address, sometimes with nothing but DNS and sometimes with routing data but
// no scan, so a target list that is mostly serviceless is a sign the list was
// wrong rather than that the hosts are quiet.
func reportPassive(s *session, passive, total int) {
	if passive == 0 {
		return
	}
	s.warnf("%d of %d have no scanned services", passive, total)
}

// runHostsOneByOne fetches each target separately. It costs one
// credit per host and many round trips; its value is that a failure names the host that
// caused it, which the batch endpoint cannot do.
func runHostsOneByOne(ctx context.Context, s *session, targets []string, at *time.Time, show shape) error {
	s.infof("%d hosts to fetch, one request each, 1 credit each", len(targets))

	stream := s.stream()
	fetched, failed, passive := 0, 0, 0
	interrupted := false

	for _, target := range targets {
		if ctx.Err() != nil {
			interrupted = true
			break
		}

		host, err := s.client.Host(ctx, target, at)
		if err != nil {
			// A request cut short by the interrupt is not a failure of that host.
			if Interrupted(ctx, err) {
				s.warnf("interrupted after %d hosts; results so far are written", fetched)
				interrupted = true
				break
			}
			failed++
			if censysx.IsNotFound(err) {
				s.warnf("%s: not present in Censys", target)
			} else {
				s.warnf("%s: %s", target, censysx.Explain(err))
			}
			// Bad credentials will not fix themselves on the next target.
			if censysx.IsAuth(err) {
				_ = stream.Close()
				return err
			}
			continue
		}

		rec := censysx.NewHostRecord(host)
		if !rec.Scanned() {
			passive++
		}
		row, err := show.host(rec)
		if err == nil {
			err = stream.Record(row)
		}
		if err != nil {
			_ = stream.Close()
			return err
		}
		fetched++
	}

	if err := stream.Close(); err != nil {
		return err
	}
	s.okf("%d hosts written, %d failed", fetched, failed)
	reportPassive(s, passive, fetched)
	if interrupted {
		return ctx.Err()
	}
	return nil
}

// runCertHosts streams the observation ranges for a certificate.
func runCertHosts(ctx context.Context, s *session, p censysx.CertObservationParams) error {
	if p.MaxPages > 0 {
		s.infof("up to %d page(s) of 100, %d credits each",
			p.MaxPages, censysx.ObservationCreditsPerPage)
	} else {
		s.infof("every page of 100, %d credits each; cap it with --pages",
			censysx.ObservationCreditsPerPage)
	}

	stream := s.stream()
	seen := map[string]struct{}{}

	total, pages, err := s.client.CertObservations(ctx, p, func(r components.HostObservationRange) error {
		seen[r.IP] = struct{}{}
		return stream.Record(render.Observation(r))
	})
	if closeErr := stream.Close(); err == nil {
		err = closeErr
	}
	if Interrupted(ctx, err) {
		s.warnf("interrupted after %d hosts; results so far are written", len(seen))
		return ctx.Err()
	}
	if err != nil {
		return err
	}

	s.okf("%d observation ranges across %d unique hosts (%d reported); %d page(s), about %d credits",
		stream.Count(), len(seen), total, pages, pages*censysx.ObservationCreditsPerPage)
	if p.MaxPages > 0 && pages == p.MaxPages && int64(stream.Count()) < total {
		s.warnf("stopped at the --pages limit; %d ranges were not fetched", total-int64(stream.Count()))
	}
	return nil
}

// writeEvents streams timeline events, whether a host's or a web property's,
// and reports how many fell in the window.
func writeEvents[E any](s *session, events []E, from, to time.Time) error {
	stream := s.stream()
	for _, event := range events {
		if err := stream.Value(event); err != nil {
			_ = stream.Close()
			return err
		}
	}
	if err := stream.Close(); err != nil {
		return err
	}
	s.okf("%d events between %s and %s", len(events),
		from.Format(time.RFC3339), to.Format(time.RFC3339))
	return nil
}

// timelineWindow resolves the --since/--until pair into a window, defaulting to
// the 30 days before now.
func timelineWindow(since, until string) (from, to time.Time, err error) {
	start, err := parseAtTime(since)
	if err != nil {
		return from, to, err
	}
	end, err := parseAtTime(until)
	if err != nil {
		return from, to, err
	}

	to = time.Now()
	if end != nil {
		to = *end
	}
	from = to.AddDate(0, 0, -30)
	if start != nil {
		from = *start
	}
	return from, to, nil
}

// splitList splits a comma-separated flag value, dropping blanks.
func splitList(value string) []string {
	var out []string
	for _, part := range strings.Split(value, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

func derefStr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// runEnrich enriches each target through the credit-free enrichment endpoint.
// There is no batch form, so it is one request per address; a failure names the
// address that caused it and the run carries on.
func runEnrich(ctx context.Context, s *session, targets, fields, exclude []string) error {
	s.infof("%d host(s) to enrich, no credits charged", len(targets))

	stream := s.stream()
	done, failed := 0, 0
	interrupted := false
	var lastErr error

	for _, target := range targets {
		if ctx.Err() != nil {
			interrupted = true
			break
		}

		enriched, err := s.client.Enrich(ctx, censysx.EnrichParams{IP: target, Fields: fields, ExcludeFields: exclude})
		if err != nil {
			if Interrupted(ctx, err) {
				interrupted = true
				break
			}
			failed++
			if censysx.IsNotFound(err) {
				s.warnf("%s: not present in Censys", target)
			} else {
				lastErr = err
				s.warnf("%s: %s", target, censysx.Explain(err))
			}
			if censysx.IsAuth(err) {
				_ = stream.Close()
				return err
			}
			continue
		}

		if err := stream.Record(render.Enrichment(target, enriched)); err != nil {
			_ = stream.Close()
			return err
		}
		done++
	}

	if err := stream.Close(); err != nil {
		return err
	}
	if interrupted {
		s.warnf("interrupted after %d hosts; results so far are written", done)
		return ctx.Err()
	}
	s.okf("%d hosts enriched, %d failed", done, failed)
	// A run in which every address failed for a reason other than "unknown to
	// Censys" (a plan or organization restriction, a server error) did not do
	// its job, so a calling script has to be able to see that in the exit status.
	if done == 0 && lastErr != nil {
		return lastErr
	}
	return nil
}

// runDNS streams DNS resolution records for a name or an address.
func runDNS(ctx context.Context, s *session, p censysx.DNSParams) error {
	stream := s.stream()

	total, pages, err := s.client.DNS(ctx, p, func(r censysx.DNSRecord) error {
		return stream.Record(render.DNS(r))
	})
	if closeErr := stream.Close(); err == nil {
		err = closeErr
	}
	if Interrupted(ctx, err) {
		s.warnf("interrupted after %d records; results so far are written", stream.Count())
		return ctx.Err()
	}
	if err != nil {
		return err
	}

	s.okf("%d records written (%d reported); %d page(s)", stream.Count(), total, pages)
	if p.MaxPages > 0 && pages == p.MaxPages && int64(stream.Count()) < total {
		s.warnf("stopped at the --pages limit; %d records were not fetched", total-int64(stream.Count()))
	}
	return nil
}

// runServiceHistory streams the ranges during which services were seen on a host.
func runServiceHistory(ctx context.Context, s *session, p censysx.ServiceHistoryParams) error {
	stream := s.stream()

	pages, err := s.client.ServiceHistory(ctx, p, func(r components.ServiceOnHostRange) error {
		return stream.Record(render.ServiceRange(r))
	})
	if closeErr := stream.Close(); err == nil {
		err = closeErr
	}
	if Interrupted(ctx, err) {
		s.warnf("interrupted after %d ranges; results so far are written", stream.Count())
		return ctx.Err()
	}
	if err != nil {
		return err
	}

	if stream.Count() == 0 {
		s.warnf("no service ranges in the window")
		return nil
	}
	s.okf("%d service ranges written; %d page(s)", stream.Count(), pages)
	return nil
}

// valueOrZero dereferences an optional time, yielding the zero value for nil.
func valueOrZero(t *time.Time) time.Time {
	if t == nil {
		return time.Time{}
	}
	return *t
}

// collectTargets gathers targets from arguments, a file, or stdin, in that order.
func collectTargets(s *session, args []string, file string) ([]string, error) {
	var (
		targets []string
		errs    []error
	)
	switch {
	case len(args) > 0:
		targets, errs = hunt.ParseTargets(args)
	case file != "":
		targets, errs = hunt.ReadTargetsFile(file)
	default:
		targets, errs = hunt.ReadTargets(s.env.In)
	}

	for _, err := range errs {
		s.warnf("%v", err)
	}
	if len(targets) == 0 {
		return nil, errors.New("no usable targets")
	}
	return targets, nil
}

// parseAtTime accepts an RFC3339 timestamp, a bare date, or a date with a time
// to the minute (UTC), which is what the legacy Python CLI took.
func parseAtTime(value string) (*time.Time, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil, nil
	}
	for _, layout := range []string{time.RFC3339, time.DateOnly, "2006-01-02 15:04"} {
		if t, err := time.Parse(layout, value); err == nil {
			return &t, nil
		}
	}
	return nil, fmt.Errorf("%w: times are RFC3339, YYYY-MM-DD or 'YYYY-MM-DD HH:MM', got %q", ErrUsage, value)
}
