// Package hunt turns loosely typed operator input into the target lists the
// Censys API expects.
package hunt

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"strings"
	"unicode"
)

// MaxCIDRHosts caps how many addresses one prefix may expand to. Every expanded
// address becomes a metered lookup, so an accidental /8 must fail loudly rather
// than silently queue 16 million billable requests.
const MaxCIDRHosts = 4096

// ParseTargets turns operator input into a deduplicated list of IP addresses.
//
// Each entry may be a single IPv4/IPv6 address or a CIDR prefix, which is
// expanded. Blank lines and lines starting with '#' are ignored. Unusable
// entries are collected and returned alongside the targets that did parse, so
// one typo in a large list does not discard the rest.
func ParseTargets(entries []string) ([]string, []error) {
	var (
		targets []string
		errs    []error
		seen    = map[string]struct{}{}
	)

	add := func(addr netip.Addr) {
		s := addr.String()
		if _, dup := seen[s]; dup {
			return
		}
		seen[s] = struct{}{}
		targets = append(targets, s)
	}

	for _, raw := range entries {
		entry := strings.TrimSpace(raw)
		if entry == "" || strings.HasPrefix(entry, "#") {
			continue
		}

		if addr, err := netip.ParseAddr(entry); err == nil {
			add(addr)
			continue
		}

		prefix, err := netip.ParsePrefix(entry)
		if err != nil {
			errs = append(errs, fmt.Errorf("%q is neither an IP address nor a CIDR prefix", entry))
			continue
		}

		expanded, err := ExpandPrefix(prefix)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, addr := range expanded {
			add(addr)
		}
	}

	return targets, errs
}

// ExpandPrefix lists every address in a prefix, refusing prefixes wider than
// MaxCIDRHosts.
func ExpandPrefix(prefix netip.Prefix) ([]netip.Addr, error) {
	prefix = prefix.Masked()

	// Reject on the exponent before computing the count: an IPv6 prefix has more
	// host bits than a uint64 can hold, so 1<<hostBits would overflow.
	hostBits := prefix.Addr().BitLen() - prefix.Bits()
	if hostBits < 0 || hostBits > 32 || uint64(1)<<hostBits > MaxCIDRHosts {
		return nil, fmt.Errorf("%s expands to more than %d addresses; narrow the prefix", prefix, MaxCIDRHosts)
	}

	var addrs []netip.Addr
	for addr := prefix.Addr(); prefix.Contains(addr); addr = addr.Next() {
		addrs = append(addrs, addr)
	}
	return addrs, nil
}

// maxLineBytes bounds one line of a plain list. It is generous because the
// caller may point at any text file.
const maxLineBytes = 1 << 20

// ReadTargets parses targets from a reader. It takes a plain list with one
// address or prefix per line, a CSV or TSV with an ip column, and JSON or
// NDJSON records carrying an ip, so an earlier export can be fed straight back.
func ReadTargets(r io.Reader) ([]string, []error) {
	br := bufio.NewReaderSize(r, 64*1024)
	head, _ := br.Peek(64 * 1024)
	head = bytes.TrimPrefix(head, []byte("\xef\xbb\xbf")) // a BOM, as Excel writes
	text := bytes.TrimSpace(head)

	var (
		entries []string
		err     error
	)
	first, _, _ := bytes.Cut(text, []byte("\n"))
	comma, column := csvLayout(string(first))
	switch {
	case len(text) > 0 && (text[0] == '{' || text[0] == '['):
		entries, err = jsonTargets(br)
	case column >= 0:
		entries, err = csvTargets(br, comma, column)
	default:
		entries, err = lineTargets(br)
	}

	targets, errs := ParseTargets(entries)
	if err != nil {
		errs = append(errs, fmt.Errorf("reading input: %w", err))
	}
	return targets, errs
}

// lineTargets reads a plain list.
func lineTargets(r io.Reader) ([]string, error) {
	var entries []string
	scanner := bufio.NewScanner(r)
	scanner.Buffer(nil, maxLineBytes)
	for scanner.Scan() {
		entries = append(entries, strings.TrimPrefix(scanner.Text(), "\ufeff"))
	}
	return entries, scanner.Err()
}

// ipColumns are the header names that mark the address column.
var ipColumns = []string{"ip", "host.ip", "ip_address", "address"}

// csvLayout finds the separator and the address column in a header line, or a
// column of -1 when the line is not such a header.
func csvLayout(header string) (comma rune, column int) {
	for _, comma := range []rune{',', ';', '\t'} {
		for i, name := range strings.Split(header, string(comma)) {
			name = strings.ToLower(strings.Trim(strings.TrimSpace(name), `"`))
			if slices.Contains(ipColumns, name) {
				return comma, i
			}
		}
	}
	return 0, -1
}

// csvTargets reads one column of a CSV, skipping its header.
func csvTargets(r io.Reader, comma rune, column int) ([]string, error) {
	cr := csv.NewReader(r)
	cr.Comma, cr.FieldsPerRecord, cr.LazyQuotes = comma, -1, true
	var entries []string
	for line := 0; ; line++ {
		row, err := cr.Read()
		if errors.Is(err, io.EOF) {
			return entries, nil
		}
		if err != nil {
			return entries, err
		}
		if line > 0 && column < len(row) {
			entries = append(entries, row[column])
		}
	}
}

// jsonTargets reads a JSON array or a sequence of JSON values.
func jsonTargets(r *bufio.Reader) ([]string, error) {
	if bom, _ := r.Peek(3); bytes.Equal(bom, []byte("\xef\xbb\xbf")) {
		_, _ = r.Discard(3)
	}
	var entries []string
	dec := json.NewDecoder(r)
	take := func() error {
		var v any
		if err := dec.Decode(&v); err != nil {
			return err
		}
		entries = append(entries, recordTarget(v))
		return nil
	}

	start, err := r.Peek(1)
	for err == nil && unicode.IsSpace(rune(start[0])) {
		_, _ = r.Discard(1)
		start, err = r.Peek(1)
	}
	if err != nil {
		return nil, err
	}
	if start[0] == '[' {
		// Element by element, so a large export is never held in memory whole.
		if _, err := dec.Token(); err != nil {
			return nil, err
		}
		for dec.More() {
			if err := take(); err != nil {
				return entries, err
			}
		}
		_, err := dec.Token()
		return entries, err
	}
	for {
		if err := take(); errors.Is(err, io.EOF) {
			return entries, nil
		} else if err != nil {
			return entries, err
		}
	}
}

// recordTarget finds the address in one JSON value: the value itself, or its ip
// field, which the raw search response nests under host. A record without one,
// such as a certificate, gives "", which ParseTargets skips.
func recordTarget(v any) string {
	switch v := v.(type) {
	case string:
		return v
	case map[string]any:
		for _, name := range ipColumns {
			if ip, ok := v[name].(string); ok {
				return ip
			}
		}
		if host, ok := v["host"].(map[string]any); ok {
			return recordTarget(host)
		}
	}
	return ""
}

// ReadTargetsFile parses targets from a file, in any form ReadTargets takes.
func ReadTargetsFile(path string) ([]string, []error) {
	if path == "" {
		return nil, []error{errors.New("no input file given")}
	}
	f, err := os.Open(path) // #nosec G304 -- the path is supplied by the operator running the tool
	if err != nil {
		return nil, []error{fmt.Errorf("opening %s: %w", path, err)}
	}
	defer func() { _ = f.Close() }()

	return ReadTargets(f)
}
