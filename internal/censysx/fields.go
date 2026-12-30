package censysx

import (
	"fmt"
	"reflect"
	"sort"
	"strings"
	"sync"

	"github.com/censys/censys-sdk-go/models/components"
)

// catalogue holds every field path, sorted, and which of them are maps with
// free-form keys below them.
type catalogue struct {
	paths []string
	open  map[string]bool
}

// fieldCatalogue derives the CenQL field paths from the response model, whose
// JSON names are the query names. It needs no network, and cannot list a field
// that this version would then fail to decode.
var fieldCatalogue = sync.OnceValue(func() catalogue {
	c := catalogue{open: map[string]bool{}}
	var walk func(t reflect.Type, path string, parents []reflect.Type)
	walk = func(t reflect.Type, path string, parents []reflect.Type) {
		for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice {
			t = t.Elem()
		}
		if t.Kind() != reflect.Struct || t.PkgPath() == "time" {
			c.paths = append(c.paths, path)
			c.open[path] = t.Kind() == reflect.Map || t.Kind() == reflect.Interface
			return
		}
		for _, p := range parents {
			if p == t {
				return // a recursive type
			}
		}
		parents = append(parents[:len(parents):len(parents)], t)
		for i := range t.NumField() {
			name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
			if name != "" && name != "-" {
				walk(t.Field(i).Type, path+"."+name, parents)
			}
		}
	}
	walk(reflect.TypeFor[components.Host](), "host", nil)
	walk(reflect.TypeFor[components.Certificate](), "cert", nil)
	walk(reflect.TypeFor[components.Webproperty](), "web", nil)
	sort.Strings(c.paths)
	return c
})

// Fields lists every field that can be returned, as CenQL paths in order.
func Fields() []string { return append([]string(nil), fieldCatalogue().paths...) }

// ExpandField returns the leaf fields under a path: the path itself for a leaf,
// everything below it for an object such as host.location. The API has to be
// asked for leaves, because it answers an object path with empty objects.
func ExpandField(field string) ([]string, error) {
	c := fieldCatalogue()
	var out []string
	for _, p := range c.paths {
		if p == field || strings.HasPrefix(p, field+".") || (c.open[p] && strings.HasPrefix(field, p+".")) {
			out = append(out, p)
		}
	}
	if len(out) > 0 {
		return out, nil
	}
	msg := fmt.Sprintf("unknown field %q", field)
	if near := similarFields(field, 3); len(near) > 0 {
		msg += "; did you mean " + strings.Join(near, ", ") + "?"
	}
	return nil, fmt.Errorf("%s", msg)
}

// ExpandFields is ExpandField over a list, without repeats.
func ExpandFields(fields []string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, f := range fields {
		leaves, err := ExpandField(f)
		if err != nil {
			return nil, err
		}
		for _, l := range leaves {
			if !seen[l] {
				seen[l] = true
				out = append(out, l)
			}
		}
	}
	return out, nil
}

// similarFields suggests fields that end the way the given one does, which
// covers the usual mistake: a missing or wrong prefix.
func similarFields(field string, limit int) []string {
	parts := strings.Split(field, ".")
	last := parts[len(parts)-1]
	var out []string
	for i := range parts {
		suffix := "." + strings.Join(parts[i:], ".")
		for _, p := range fieldCatalogue().paths {
			if strings.HasSuffix(p, suffix) {
				out = append(out, p)
			}
		}
		if len(out) > 0 || last == "" {
			break
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return len(out[i]) < len(out[j]) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}
