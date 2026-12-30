package cli

import (
	"context"
	"flag"
	"fmt"
	"time"

	"github.com/censys/censys-sdk-go/models/components"

	"github.com/mar0ls/censys_go/internal/censysx"
	"github.com/mar0ls/censys_go/internal/render"
)

// collectionCommands manage saved searches ("collections") that Censys keeps
// up to date, and read what changed in them.
func collectionCommands() []command {
	var (
		name        string
		query       string
		description string
		privacy     string
		status      string
		kind        string
		since       string
		until       string
		pages       int
		yes         bool
	)

	return []command{{
		name:    "collections",
		args:    "list | get ID | create --name N --query Q | update ID | delete ID --yes | events ID",
		summary: "manage collections, saved queries Censys keeps up to date, and read their changes",
		register: func(fs *flag.FlagSet) {
			fs.StringVar(&name, "name", "", "create/update: collection name")
			fs.StringVar(&query, "query", "", "create/update: CenQL query that defines the collection")
			fs.StringVar(&description, "description", "", "create/update: free-text description")
			fs.StringVar(&privacy, "privacy", "", "create/update: private or shared")
			fs.StringVar(&status, "status", "", "list: only these statuses, comma-separated (populating, active, paused, archived)")
			fs.StringVar(&kind, "kind", "", "events: only these kinds, comma-separated (asset, status)")
			fs.StringVar(&since, "since", "", "events: window start, RFC3339 or YYYY-MM-DD")
			fs.StringVar(&until, "until", "", "events: window end, RFC3339 or YYYY-MM-DD")
			fs.IntVar(&pages, "pages", 0, "events: pages of 100 to fetch, 0 for every page")
			fs.BoolVar(&yes, "yes", false, "delete: confirm")
		},
		run: func(ctx context.Context, s *session, args []string) error {
			if len(args) == 0 {
				return fmt.Errorf("%w: collections needs an action: list, get, create, update, delete or events", ErrUsage)
			}
			action, rest := args[0], args[1:]
			needID := func() (string, error) {
				if len(rest) != 1 {
					return "", fmt.Errorf("%w: collections %s takes exactly one collection ID", ErrUsage, action)
				}
				return rest[0], nil
			}
			params := censysx.CollectionParams{Name: name, Query: query, Description: description, Privacy: privacy}

			switch action {
			case "list":
				if len(rest) != 0 {
					return fmt.Errorf("%w: collections list takes no arguments", ErrUsage)
				}
				stream := s.stream()
				n, err := s.client.Collections(ctx, splitList(status), func(c components.Collection) error {
					return stream.Record(render.Collection(c))
				})
				if closeErr := stream.Close(); err == nil {
					err = closeErr
				}
				if err != nil {
					return err
				}
				s.okf("%d collections; %d page(s)", stream.Count(), n)
				return nil

			case "get":
				id, err := needID()
				if err != nil {
					return err
				}
				col, err := s.client.Collection(ctx, id)
				if err != nil {
					return err
				}
				return writeOne(s, render.Collection(*col))

			case "create":
				if len(rest) != 0 {
					return fmt.Errorf("%w: collections create takes flags, not arguments", ErrUsage)
				}
				if name == "" || query == "" {
					return fmt.Errorf("%w: collections create needs --name and --query", ErrUsage)
				}
				col, err := s.client.CreateCollection(ctx, params)
				if err != nil {
					return err
				}
				s.okf("collection %s created", col.ID)
				return writeOne(s, render.Collection(*col))

			case "update":
				id, err := needID()
				if err != nil {
					return err
				}
				col, err := s.client.UpdateCollection(ctx, id, params)
				if err != nil {
					return err
				}
				return writeOne(s, render.Collection(*col))

			case "delete":
				id, err := needID()
				if err != nil {
					return err
				}
				if !yes {
					return fmt.Errorf("%w: collections delete removes the collection; add --yes to confirm", ErrUsage)
				}
				if err := s.client.DeleteCollection(ctx, id); err != nil {
					return err
				}
				s.okf("collection %s deleted", id)
				return nil

			case "events":
				id, err := needID()
				if err != nil {
					return err
				}
				from, to, err := parseWindow(since, until)
				if err != nil {
					return err
				}
				if pages < 0 {
					return fmt.Errorf("%w: --pages cannot be negative", ErrUsage)
				}
				stream := s.stream()
				n, err := s.client.CollectionEvents(ctx, id, censysx.CollectionEventParams{Kinds: splitList(kind), Start: from, End: to, MaxPages: pages},
					func(e components.CollectionEvent) error { return stream.Record(render.CollectionEvent(e)) })
				if closeErr := stream.Close(); err == nil {
					err = closeErr
				}
				if Interrupted(ctx, err) {
					s.warnf("interrupted after %d events; results so far are written", stream.Count())
					return ctx.Err()
				}
				if err != nil {
					return err
				}
				s.okf("%d events; %d page(s)", stream.Count(), n)
				return nil

			default:
				return fmt.Errorf("%w: unknown collections action %q", ErrUsage, action)
			}
		},
	}}
}

// writeOne streams a single record.
func writeOne(s *session, rec render.Record) error {
	stream := s.stream()
	if err := stream.Record(rec); err != nil {
		_ = stream.Close()
		return err
	}
	return stream.Close()
}

// parseWindow resolves optional --since and --until into zero-able times.
func parseWindow(since, until string) (from, to time.Time, err error) {
	start, err := parseAtTime(since)
	if err != nil {
		return from, to, err
	}
	end, err := parseAtTime(until)
	if err != nil {
		return from, to, err
	}
	return valueOrZero(start), valueOrZero(end), nil
}
