package tui

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"

	"github.com/mar0ls/censys_go/internal/censysx"
	"github.com/mar0ls/censys_go/internal/render"
)

// exportJob is one export, from records already loaded and, optionally, from
// the pages of the query that were not.
type exportJob struct {
	path   string
	format render.Format
	fields []string // nil for complete records
	assets []render.Asset

	client *censysx.Client
	query  string
	token  string // the page to continue from; "" writes only assets
}

// run writes the export next to its destination and moves it into place once it
// is complete, so a failure never damages an earlier export. Records written
// before a failure stay in a .part file, whose unique name the error carries.
func (j exportJob) run(ctx context.Context, done *atomic.Int64) (err error) {
	f, err := os.CreateTemp(filepath.Dir(j.path), filepath.Base(j.path)+".*.part")
	if err != nil {
		return err
	}
	part := f.Name()
	stream := render.NewStream(f, j.format)
	write := func(a render.Asset) error {
		rec := a.Full()
		if len(j.fields) > 0 {
			rec = a.Pick(j.fields)
		}
		if err := stream.Record(rec); err != nil {
			return err
		}
		done.Add(1)
		return nil
	}

	err = func() error {
		for _, a := range j.assets {
			if err := write(a); err != nil {
				return err
			}
		}
		for token := j.token; token != ""; {
			page, err := j.client.Search(ctx, censysx.SearchParams{Query: j.query, AllFields: true}, token)
			if err != nil {
				return err
			}
			for _, hit := range page.Hits {
				a, known, err := render.NewAsset(hit)
				if err != nil {
					return err
				}
				if known {
					if err := write(a); err != nil {
						return err
					}
				}
			}
			token = page.NextPageToken
		}
		return nil
	}()

	err = errors.Join(err, stream.Close(), f.Close())
	if err == nil {
		return os.Rename(part, j.path)
	}
	if stream.Count() == 0 {
		_ = os.Remove(part)
		return err
	}
	return partialError{err: err, count: stream.Count(), path: part}
}

// partialError is a failed export that left usable records behind.
type partialError struct {
	err   error
	count int
	path  string
}

// Error reports the cause alone; the caller words the rest.
func (e partialError) Error() string { return e.err.Error() }

// Unwrap gives access to the cause.
func (e partialError) Unwrap() error { return e.err }

// expandHome resolves a leading ~, which only a shell would do otherwise.
func expandHome(path string) string {
	path = strings.TrimSpace(path)
	if path != "~" && !strings.HasPrefix(path, "~/") {
		return path
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return path
	}
	return filepath.Join(home, strings.TrimPrefix(path, "~"))
}

// shellQuote quotes a word for a POSIX shell.
func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// commandLine is the command that repeats an export without the explorer.
func (j exportJob) commandLine(all bool) string {
	parts := []string{"censys_go search", shellQuote(j.query)}
	if all {
		parts = append(parts, "--pages 0")
	} else {
		parts = append(parts, fmt.Sprintf("--pages %d", (len(j.assets)+censysx.MaxSearchPageSize-1)/censysx.MaxSearchPageSize))
	}
	if len(j.fields) > 0 {
		parts = append(parts, "--fields "+strings.Join(j.fields, ","))
	} else {
		parts = append(parts, "--full")
	}
	return strings.Join(append(parts, "--format "+string(j.format), "--output "+shellQuote(j.path)), " ")
}
