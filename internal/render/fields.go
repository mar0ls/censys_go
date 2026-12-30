package render

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
	"unicode"

	"github.com/censys/censys-sdk-go/models/components"
)

// Asset is a host, certificate or web property whose fields can be picked by
// CenQL path.
type Asset struct {
	Kind string // host, cert or web: the dataset prefix of its fields
	ID   string // address, fingerprint, or hostname:port

	hit  components.SearchQueryHit
	tree any
}

// NewAsset prepares a search hit for field selection. It reports false for a
// kind this version does not know.
func NewAsset(hit components.SearchQueryHit) (Asset, bool, error) {
	a := Asset{hit: hit}
	var doc any
	switch {
	case hit.HostV1 != nil:
		a.Kind, a.ID, doc = "host", derefString(hit.HostV1.Resource.IP), &hit.HostV1.Resource
	case hit.CertificateV1 != nil:
		a.Kind, a.ID, doc = "cert", derefString(hit.CertificateV1.Resource.FingerprintSha256), &hit.CertificateV1.Resource
	case hit.WebpropertyV1 != nil:
		w := &hit.WebpropertyV1.Resource
		a.Kind, a.ID, doc = "web", derefString(w.Hostname), w
		if w.Port != nil {
			a.ID = fmt.Sprintf("%s:%d", a.ID, *w.Port)
		}
	default:
		return Asset{}, false, nil
	}

	raw, err := json.Marshal(doc)
	if err != nil {
		return Asset{}, true, err
	}
	// UseNumber keeps large integers exact.
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	return a, true, dec.Decode(&a.tree)
}

// HostHit, CertificateHit and WebPropertyHit wrap a looked-up asset as a search
// hit, so that it can go through the same code as search results.
func HostHit(h components.Host) components.SearchQueryHit {
	return components.SearchQueryHit{HostV1: &components.HostAssetWithMatchedServices{Resource: h}}
}

// CertificateHit wraps a certificate; see HostHit.
func CertificateHit(c components.Certificate) components.SearchQueryHit {
	return components.SearchQueryHit{CertificateV1: &components.CertificateAsset{Resource: c}}
}

// WebPropertyHit wraps a web property; see HostHit.
func WebPropertyHit(w components.Webproperty) components.SearchQueryHit {
	return components.SearchQueryHit{WebpropertyV1: &components.WebpropertyAsset{Resource: w}}
}

// Values returns the distinct values under a CenQL path, going through every
// element of any list on the way. A path of another dataset has none.
func (a Asset) Values(field string) []string {
	prefix, path, ok := strings.Cut(field, ".")
	if !ok || prefix != a.Kind {
		return nil
	}
	var out []string
	collectPath(a.tree, strings.Split(path, "."), map[string]struct{}{}, &out)
	return out
}

// Full renders the complete record.
func (a Asset) Full() Record {
	r, _ := Hit(a.hit, true)
	return r
}

// Pick renders only the given fields: one column per path in the tabular
// formats, and in JSON the record cut down to them. A query can match several
// kinds of asset; fields of another kind leave an empty column, so the output
// is still one consistent table.
func (a Asset) Pick(fields []string) Record {
	values := make([]string, len(fields))
	keep := &pathTree{}
	for i, field := range fields {
		values[i] = strings.Join(a.Values(field), ",")
		if prefix, path, ok := strings.Cut(field, "."); ok && prefix == a.Kind {
			keep.add(strings.Split(path, "."))
		}
	}
	doc := prune(a.tree, keep)
	if doc == nil {
		doc = map[string]any{}
	}
	return Record{Columns: fields, Values: values, Doc: doc}
}

// pathTree is a set of field paths; a node without children keeps everything
// below it.
type pathTree struct {
	all  bool
	next map[string]*pathTree
}

// add marks one path, already split, to be kept.
func (t *pathTree) add(path []string) {
	if len(path) == 0 {
		t.all = true
		return
	}
	if t.next == nil {
		t.next = map[string]*pathTree{}
	}
	if t.next[path[0]] == nil {
		t.next[path[0]] = &pathTree{}
	}
	t.next[path[0]].add(path[1:])
}

// prune copies the parts of node that keep names, or returns nil for nothing.
func prune(node any, keep *pathTree) any {
	if keep.all {
		return node
	}
	switch v := node.(type) {
	case []any:
		var out []any
		for _, item := range v {
			if cut := prune(item, keep); cut != nil {
				out = append(out, cut)
			}
		}
		if out == nil {
			return nil
		}
		return out
	case map[string]any:
		out := map[string]any{}
		for name, below := range keep.next {
			if cut := prune(v[name], below); cut != nil {
				out[name] = cut
			}
		}
		if len(out) == 0 {
			return nil
		}
		return out
	}
	return nil
}

// collectPath gathers the distinct values under path, in document order.
func collectPath(node any, path []string, seen map[string]struct{}, out *[]string) {
	switch v := node.(type) {
	case []any:
		for _, item := range v {
			collectPath(item, path, seen, out)
		}
		return
	case map[string]any:
		if len(path) > 0 {
			collectPath(v[path[0]], path[1:], seen, out)
			return
		}
		if len(v) == 0 {
			return
		}
	case nil:
		return
	}
	if len(path) > 0 {
		return
	}

	text := scalar(node)
	if _, dup := seen[text]; dup || text == "" {
		return
	}
	seen[text] = struct{}{}
	*out = append(*out, text)
}

// scalar renders a plain value as text, and anything larger as compact JSON.
func scalar(node any) string {
	switch node.(type) {
	case map[string]any, []any:
		encoded, err := json.Marshal(node)
		if err == nil {
			return string(encoded)
		}
	}
	return fmt.Sprint(node)
}

// Line is one row of an asset laid out for reading.
type Line struct {
	Depth int
	Field string // CenQL path, usable as a column
	Label string
	Value string // empty for the heading of an object or list
}

// Lines lays the complete record out as an indented tree. The identifying
// fields come first in lists, so that a service is headed by its port.
func (a Asset) Lines() []Line {
	var out []Line
	layOut(a.tree, a.Kind, 0, &out)
	return out
}

// layOut appends the lines of one object and everything below it.
func layOut(node any, field string, depth int, out *[]Line) {
	object, ok := node.(map[string]any)
	if !ok {
		return
	}
	names := make([]string, 0, len(object))
	for name := range object {
		names = append(names, name)
	}
	sort.Strings(names)
	// Plain values before nested objects keeps the short facts together.
	slices.SortStableFunc(names, func(x, y string) int { return nested(object[x]) - nested(object[y]) })

	for _, name := range names {
		path := field + "." + name
		switch v := object[name].(type) {
		case map[string]any:
			if len(v) > 0 {
				*out = append(*out, Line{Depth: depth, Field: path, Label: name})
				layOut(v, path, depth+1, out)
			}
		case []any:
			if nested(v) == 0 {
				// One line each, so that every value can be pivoted on.
				for _, item := range v {
					*out = append(*out, Line{Depth: depth, Field: path, Label: name, Value: scalar(item)})
				}
				continue
			}
			for i, item := range v {
				if m, ok := item.(map[string]any); ok && len(m) == 0 {
					continue
				}
				*out = append(*out, Line{Depth: depth, Field: path, Label: fmt.Sprintf("%s [%d/%d]%s", name, i+1, len(v), headline(item))})
				layOut(item, path, depth+1, out)
			}
		case nil:
		default:
			*out = append(*out, Line{Depth: depth, Field: path, Label: name, Value: scalar(v)})
		}
	}
}

// nested is 1 for an object or a list of objects and 0 for plain values.
func nested(node any) int {
	switch v := node.(type) {
	case map[string]any:
		return 1
	case []any:
		for _, item := range v {
			if nested(item) == 1 {
				return 1
			}
		}
	}
	return 0
}

// headline names a list element by whichever identifying fields it has.
func headline(item any) string {
	object, ok := item.(map[string]any)
	if !ok {
		return ""
	}
	var parts []string
	for _, key := range []string{"port", "transport_protocol", "protocol", "vendor", "product", "version", "id", "name", "value"} {
		if v, present := object[key]; present && nested(v) == 0 {
			if _, list := v.([]any); !list {
				parts = append(parts, scalar(v))
			}
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return " " + strings.Join(parts, " ")
}

// Printable makes text safe for one line of a terminal: line breaks and tabs
// become spaces, other control and formatting characters are dropped.
func Printable(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			return ' '
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
			return -1
		}
		return r
	}, s)
}
