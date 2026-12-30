package censysx

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"
)

// Change kinds reported by DiffHosts.
const (
	ChangeAdded   = "added"
	ChangeRemoved = "removed"
	ChangeChanged = "changed"
)

// HostChange is one difference between two snapshots of a host.
type HostChange struct {
	Kind      string `json:"change"`
	Port      int    `json:"port"`
	Transport string `json:"transport"`
	Protocol  string `json:"protocol,omitempty"`

	// Field, Before and After are set for ChangeChanged: which attribute of the
	// service moved, and from what to what.
	Field  string `json:"field,omitempty"`
	Before string `json:"before,omitempty"`
	After  string `json:"after,omitempty"`
}

// serviceKey identifies a service across snapshots.
type serviceKey struct {
	port      int
	transport string
}

// DiffHosts compares the services of two host records and lists what appeared,
// disappeared or changed. Services are matched on port and transport; for those
// present in both it compares protocol, software, certificate and JARM.
//
// The result is ordered by port, then transport, then kind, so two runs over the
// same data print the same thing.
func DiffHosts(before, after HostRecord) []HostChange {
	index := func(rec HostRecord) map[serviceKey]ServiceRecord {
		m := make(map[serviceKey]ServiceRecord, len(rec.Services))
		for _, s := range rec.Services {
			m[serviceKey{s.Port, s.Transport}] = s
		}
		return m
	}
	was, now := index(before), index(after)

	var changes []HostChange
	for key, old := range was {
		cur, present := now[key]
		if !present {
			changes = append(changes, HostChange{Kind: ChangeRemoved, Port: key.port, Transport: key.transport, Protocol: old.Protocol})
			continue
		}
		for _, f := range []struct{ name, a, b string }{
			{"protocol", old.Protocol, cur.Protocol},
			{"software", old.Software, cur.Software},
			{"cert_sha256", old.CertSHA256, cur.CertSHA256},
			{"jarm", old.JARM, cur.JARM},
		} {
			if f.a != f.b {
				changes = append(changes, HostChange{
					Kind: ChangeChanged, Port: key.port, Transport: key.transport, Protocol: cur.Protocol,
					Field: f.name, Before: f.a, After: f.b,
				})
			}
		}
	}
	for key, cur := range now {
		if _, present := was[key]; !present {
			changes = append(changes, HostChange{Kind: ChangeAdded, Port: key.port, Transport: key.transport, Protocol: cur.Protocol})
		}
	}

	sort.Slice(changes, func(i, j int) bool {
		a, b := changes[i], changes[j]
		if a.Port != b.Port {
			return a.Port < b.Port
		}
		if a.Transport != b.Transport {
			return a.Transport < b.Transport
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return a.Field < b.Field
	})
	return changes
}

// HostDiff fetches a host at two instants and diffs them. A zero to means now.
func (c *Client) HostDiff(ctx context.Context, id string, from, to time.Time) ([]HostChange, error) {
	if id == "" {
		return nil, errors.New("host ID cannot be empty")
	}
	if !to.IsZero() && from.After(to) {
		return nil, fmt.Errorf("diff window starts after it ends: %s to %s",
			from.Format(time.RFC3339), to.Format(time.RFC3339))
	}

	older, err := c.Host(ctx, id, &from)
	if err != nil {
		return nil, fmt.Errorf("snapshot at %s: %w", from.Format(time.RFC3339), err)
	}
	var at *time.Time
	if !to.IsZero() {
		at = &to
	}
	newer, err := c.Host(ctx, id, at)
	if err != nil {
		return nil, fmt.Errorf("snapshot at %s: %w", when(to), err)
	}
	return DiffHosts(NewHostRecord(older), NewHostRecord(newer)), nil
}

// when words an instant for an error, with the zero time meaning now.
func when(t time.Time) string {
	if t.IsZero() {
		return "now"
	}
	return t.Format(time.RFC3339)
}
