package cli

import (
	"context"
	"flag"
	"fmt"
	"strings"

	"github.com/censys/censys-sdk-go/models/components"

	"github.com/mar0ls/censys_go/internal/censysx"
	"github.com/mar0ls/censys_go/internal/render"
)

// tagCommands cover tags and comments, the notes an analyst leaves on assets.
func tagCommands() []command {
	var (
		name        string
		description string
		privacy     string
		createdBy   string
		asset       string
		query       string
		maxAssets   int
		yes         bool
	)

	tags := command{
		name:    "tags",
		args:    "list | get ID | create --name N | update ID | delete ID --yes | assign ID ASSET... | assignments ID | unassign ID ASSIGNMENT | bulk-assign ID --query Q | operation ID OP",
		summary: "label assets with tags, one at a time or by query",
		register: func(fs *flag.FlagSet) {
			fs.StringVar(&name, "name", "", "list: filter by name; create/update: the tag name")
			fs.StringVar(&description, "description", "", "create/update: free-text description")
			fs.StringVar(&privacy, "privacy", "", "list/create/update: private or shared")
			fs.StringVar(&createdBy, "created-by", "", "list: only tags created by this user ID")
			fs.StringVar(&asset, "asset", "", "assignments: only this asset")
			fs.StringVar(&query, "query", "", "bulk-assign: CenQL query selecting the assets to tag")
			fs.IntVar(&maxAssets, "max", 0, "bulk-assign: stop after this many assets (0 lets the API decide)")
			fs.BoolVar(&yes, "yes", false, "delete: confirm")
		},
		run: func(ctx context.Context, s *session, args []string) error {
			if len(args) == 0 {
				return fmt.Errorf("%w: tags needs an action: list, get, create, update, delete, assign, assignments, unassign, bulk-assign or operation", ErrUsage)
			}
			action, rest := args[0], args[1:]
			exactly := func(n int, what string) error {
				if len(rest) != n {
					return fmt.Errorf("%w: tags %s takes %s", ErrUsage, action, what)
				}
				return nil
			}
			params := censysx.TagParams{Name: name, Description: description, Privacy: privacy}

			switch action {
			case "list":
				if err := exactly(0, "no arguments"); err != nil {
					return err
				}
				stream := s.stream()
				pages, err := s.client.Tags(ctx, censysx.TagFilter{Name: name, Privacy: privacy, CreatedBy: createdBy},
					func(t components.Tag) error { return stream.Record(render.Tag(t)) })
				return finishList(s, stream, err, "tags", pages)

			case "get":
				if err := exactly(1, "exactly one tag ID"); err != nil {
					return err
				}
				t, err := s.client.Tag(ctx, rest[0])
				if err != nil {
					return err
				}
				return writeOne(s, render.Tag(*t))

			case "create":
				if err := exactly(0, "flags, not arguments"); err != nil {
					return err
				}
				if name == "" {
					return fmt.Errorf("%w: tags create needs --name", ErrUsage)
				}
				t, err := s.client.CreateTag(ctx, params)
				if err != nil {
					return err
				}
				s.okf("tag %s created", t.ID)
				return writeOne(s, render.Tag(*t))

			case "update":
				if err := exactly(1, "exactly one tag ID"); err != nil {
					return err
				}
				t, err := s.client.UpdateTag(ctx, rest[0], params)
				if err != nil {
					return err
				}
				return writeOne(s, render.Tag(*t))

			case "delete":
				if err := exactly(1, "exactly one tag ID"); err != nil {
					return err
				}
				if !yes {
					return fmt.Errorf("%w: tags delete removes the tag and everything it is attached to; add --yes to confirm", ErrUsage)
				}
				if err := s.client.DeleteTag(ctx, rest[0]); err != nil {
					return err
				}
				s.okf("tag %s deleted", rest[0])
				return nil

			case "assign":
				if len(rest) < 2 {
					return fmt.Errorf("%w: tags assign takes a tag ID and at least one asset", ErrUsage)
				}
				return assignTag(ctx, s, rest[0], rest[1:])

			case "assignments":
				if err := exactly(1, "exactly one tag ID"); err != nil {
					return err
				}
				stream := s.stream()
				pages, err := s.client.TagAssignments(ctx, rest[0], asset,
					func(a components.TagAssignment) error { return stream.Record(render.TagAssignment(a)) })
				return finishList(s, stream, err, "assignments", pages)

			case "unassign":
				if err := exactly(2, "a tag ID and an assignment ID"); err != nil {
					return err
				}
				if err := s.client.UnassignTag(ctx, rest[0], rest[1]); err != nil {
					return err
				}
				s.okf("assignment %s removed", rest[1])
				return nil

			case "bulk-assign":
				if err := exactly(1, "exactly one tag ID"); err != nil {
					return err
				}
				if query == "" {
					return fmt.Errorf("%w: tags bulk-assign needs --query", ErrUsage)
				}
				if maxAssets < 0 {
					return fmt.Errorf("%w: --max cannot be negative", ErrUsage)
				}
				op, err := s.client.BulkAssignTag(ctx, rest[0], query, int64(maxAssets))
				if err != nil {
					return err
				}
				s.okf("operation %s started; follow it with: %s tags operation %s %s", op.ID, progName, rest[0], op.ID)
				return writeOne(s, render.TagOperation(*op))

			case "operation":
				if err := exactly(2, "a tag ID and an operation ID"); err != nil {
					return err
				}
				op, err := s.client.TagOperation(ctx, rest[0], rest[1])
				if err != nil {
					return err
				}
				return writeOne(s, render.TagOperation(*op))

			default:
				return fmt.Errorf("%w: unknown tags action %q", ErrUsage, action)
			}
		},
	}

	comments := command{
		name:    "comments",
		args:    "list [--asset A] | add ASSET TEXT... | update ID TEXT... | delete ID --yes",
		summary: "read and write comments on assets",
		register: func(fs *flag.FlagSet) {
			fs.StringVar(&asset, "asset", "", "list: only comments on this asset")
			fs.BoolVar(&yes, "yes", false, "delete: confirm")
		},
		run: func(ctx context.Context, s *session, args []string) error {
			if len(args) == 0 {
				return fmt.Errorf("%w: comments needs an action: list, add, update or delete", ErrUsage)
			}
			action, rest := args[0], args[1:]

			switch action {
			case "list":
				if len(rest) != 0 {
					return fmt.Errorf("%w: comments list takes no arguments", ErrUsage)
				}
				stream := s.stream()
				pages, err := s.client.Comments(ctx, asset, func(c components.Comment) error { return stream.Record(render.Comment(c)) })
				return finishList(s, stream, err, "comments", pages)

			case "add":
				if len(rest) < 2 {
					return fmt.Errorf("%w: comments add takes an asset and the text", ErrUsage)
				}
				c, err := s.client.AddComment(ctx, rest[0], strings.Join(rest[1:], " "))
				if err != nil {
					return err
				}
				return writeOne(s, render.Comment(*c))

			case "update":
				if len(rest) < 2 {
					return fmt.Errorf("%w: comments update takes a comment ID and the new text", ErrUsage)
				}
				c, err := s.client.UpdateComment(ctx, rest[0], strings.Join(rest[1:], " "))
				if err != nil {
					return err
				}
				return writeOne(s, render.Comment(*c))

			case "delete":
				if len(rest) != 1 {
					return fmt.Errorf("%w: comments delete takes exactly one comment ID", ErrUsage)
				}
				if !yes {
					return fmt.Errorf("%w: comments delete removes the comment; add --yes to confirm", ErrUsage)
				}
				if err := s.client.DeleteComment(ctx, rest[0]); err != nil {
					return err
				}
				s.okf("comment %s deleted", rest[0])
				return nil

			default:
				return fmt.Errorf("%w: unknown comments action %q", ErrUsage, action)
			}
		},
	}

	return []command{tags, comments}
}

// assignTag attaches a tag to each asset, reporting the ones that failed rather
// than stopping at the first.
func assignTag(ctx context.Context, s *session, tagID string, assets []string) error {
	stream := s.stream()
	done, failed := 0, 0
	var lastErr error
	for _, a := range assets {
		if ctx.Err() != nil {
			break
		}
		got, err := s.client.AssignTag(ctx, tagID, a)
		if err != nil {
			if Interrupted(ctx, err) {
				break
			}
			failed++
			lastErr = err
			s.warnf("%s: %s", a, censysx.Explain(err))
			if censysx.IsAuth(err) {
				_ = stream.Close()
				return err
			}
			continue
		}
		if err := stream.Record(render.TagAssignment(*got)); err != nil {
			_ = stream.Close()
			return err
		}
		done++
	}
	if err := stream.Close(); err != nil {
		return err
	}
	if ctx.Err() != nil {
		s.warnf("interrupted after %d assets; results so far are written", done)
		return ctx.Err()
	}
	s.okf("%d assets tagged, %d failed", done, failed)
	if done == 0 && lastErr != nil {
		return lastErr
	}
	return nil
}

// finishList closes a list stream and reports its outcome in the standard way.
func finishList(s *session, stream *render.Stream, err error, noun string, pages int) error {
	if closeErr := stream.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	s.okf("%d %s; %d page(s)", stream.Count(), noun, pages)
	return nil
}
