package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

// maxLineBytes bounds one input line. A legacy query or an identifier is short;
// the cap keeps a binary file piped in by mistake from ballooning memory.
const maxLineBytes = 64 * 1024

// collectLines gathers input lines from arguments, a file, or stdin, in that
// order. Blank lines and #-comments are dropped and repeats are removed, with
// first-seen order kept.
func collectLines(s *session, args []string, file string) ([]string, error) {
	var raw []string
	switch {
	case len(args) > 0:
		raw = args
	case file != "":
		f, err := os.Open(file) // #nosec G304 -- the path is supplied by the operator running the tool
		if err != nil {
			return nil, fmt.Errorf("opening %s: %w", file, err)
		}
		defer func() { _ = f.Close() }()
		lines, err := readLines(f)
		if err != nil {
			return nil, err
		}
		raw = lines
	default:
		lines, err := readLines(s.env.In)
		if err != nil {
			return nil, err
		}
		raw = lines
	}

	seen := make(map[string]struct{}, len(raw))
	var out []string
	for _, line := range raw {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if _, dup := seen[line]; dup {
			continue
		}
		seen[line] = struct{}{}
		out = append(out, line)
	}
	if len(out) == 0 {
		return nil, errors.New("no input given")
	}
	return out, nil
}

func readLines(r io.Reader) ([]string, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 4096), maxLineBytes)
	var lines []string
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("reading input: %w", err)
	}
	return lines, nil
}

// chunk splits items into slices of at most size.
func chunk(items []string, size int) [][]string {
	var out [][]string
	for len(items) > size {
		out = append(out, items[:size])
		items = items[size:]
	}
	if len(items) > 0 {
		out = append(out, items)
	}
	return out
}

// sinceUntil resolves --since/--until with a default look-back when --since is
// unset. An unset --until means "now" and is reported as the zero time.
func sinceUntil(since, until string, lookbackDays int) (from, to time.Time, err error) {
	start, err := parseAtTime(since)
	if err != nil {
		return from, to, err
	}
	end, err := parseAtTime(until)
	if err != nil {
		return from, to, err
	}
	if end != nil {
		to = *end
	}
	if start != nil {
		return *start, to, nil
	}
	anchor := to
	if anchor.IsZero() {
		anchor = time.Now()
	}
	return anchor.AddDate(0, 0, -lookbackDays), to, nil
}
