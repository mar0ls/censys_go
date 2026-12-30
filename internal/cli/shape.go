package cli

import (
	"fmt"
	"io"
	"strings"

	"github.com/censys/censys-sdk-go/models/components"

	"github.com/mar0ls/censys_go/internal/censysx"
	"github.com/mar0ls/censys_go/internal/render"
)

// shape is how much of each asset a command writes: the summary, the complete
// record (--full), or chosen fields (--fields).
type shape struct {
	full    bool
	fields  []string
	request []string // the leaves behind fields, which is what the API wants
}

// newShape validates --full and --fields before anything is requested.
func newShape(full bool, fieldList string) (shape, error) {
	fields := splitList(fieldList)
	if full && len(fields) > 0 {
		return shape{}, fmt.Errorf("%w: --full and --fields cannot be combined", ErrUsage)
	}
	request, err := censysx.ExpandFields(fields)
	if err != nil {
		return shape{}, fmt.Errorf("%w: %v; list them with: %s fields", ErrUsage, err, progName)
	}
	return shape{full: full, fields: fields, request: request}, nil
}

// hit renders one asset; known is false for a kind this version cannot read.
func (sh shape) hit(hit components.SearchQueryHit) (rec render.Record, known bool, err error) {
	if len(sh.fields) == 0 {
		rec, known = render.Hit(hit, sh.full)
		return rec, known, nil
	}
	asset, known, err := render.NewAsset(hit)
	if err != nil || !known {
		return render.Record{}, known, err
	}
	return asset.Pick(sh.fields), true, nil
}

// host renders a host that was looked up rather than searched for.
func (sh shape) host(rec censysx.HostRecord) (render.Record, error) {
	if len(sh.fields) == 0 || rec.Raw == nil {
		return render.HostRecord(rec, sh.full), nil
	}
	out, _, err := sh.hit(render.HostHit(*rec.Raw))
	return out, err
}

// fieldsCommand lists the fields that --fields and queries can use.
func fieldsCommand() command {
	return command{
		name:    "fields",
		args:    "[WORD ...]",
		summary: "list the fields usable in queries and --fields, filtered by words; works offline",
		local: func(env Env, _ *globals, args []string) error {
			found := 0
			for _, field := range censysx.Fields() {
				if !containsAll(field, args) {
					continue
				}
				found++
				if _, err := io.WriteString(env.Out, field+"\n"); err != nil {
					return err
				}
			}
			if found == 0 {
				return fmt.Errorf("no field contains %q", strings.Join(args, " "))
			}
			return nil
		},
	}
}

// containsAll reports whether s contains every word, ignoring the words' case.
func containsAll(s string, words []string) bool {
	for _, w := range words {
		if !strings.Contains(s, strings.ToLower(w)) {
			return false
		}
	}
	return true
}
