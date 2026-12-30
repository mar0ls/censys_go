package censysx

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/censys/censys-sdk-go/models/components"
	"github.com/censys/censys-sdk-go/models/operations"
)

// WebPropertyTimeline returns the event history of a web property, which is a
// hostname and port joined with a colon such as "example.com:443".
//
// As with Timeline, the API names its window ends from the operator's point of
// view (StartTime is the end nearest to now), so this takes the range the
// ordinary way round and swaps it.
func (c *Client) WebPropertyTimeline(ctx context.Context, id string, from, to time.Time) (*components.WebpropertyTimeline, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, errors.New("web property ID cannot be empty")
	}
	if !strings.Contains(id, ":") {
		return nil, fmt.Errorf("web property %q needs a port, as hostname:port", id)
	}
	if from.After(to) {
		return nil, fmt.Errorf("timeline window starts after it ends: %s to %s",
			from.Format(time.RFC3339), to.Format(time.RFC3339))
	}

	resp, err := c.sdk.GlobalData.GetWebPropertyTimeline(ctx, operations.V3GlobaldataAssetWebpropertyTimelineRequest{
		WebpropertyID: id,
		StartTime:     to.UTC(),
		EndTime:       from.UTC(),
	})
	if err != nil {
		return nil, fmt.Errorf("timeline for %s: %w", id, err)
	}

	result := resp.GetResponseEnvelopeWebpropertyTimeline().GetResult()
	if result == nil {
		return nil, fmt.Errorf("timeline for %s: %w", id, errNoResult)
	}
	return result, nil
}
