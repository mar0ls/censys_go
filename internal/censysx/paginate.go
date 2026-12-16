package censysx

import "context"

// walk drives a token-paginated list call. fetch returns one page of items and
// the next page token (nil or empty when there is no more); walk feeds each item
// to fn, stops on the first error, honours cancellation between pages, and
// returns how many pages it fetched. maxPages of 0 means every page.
func walk[T any](ctx context.Context, maxPages int, fetch func(token *string) ([]T, *string, error), fn func(T) error) (pages int, err error) {
	var token *string
	for maxPages == 0 || pages < maxPages {
		if err := ctx.Err(); err != nil {
			return pages, err
		}
		items, next, err := fetch(token)
		if err != nil {
			return pages, err
		}
		pages++

		for _, item := range items {
			if err := fn(item); err != nil {
				return pages, err
			}
		}
		if next == nil || *next == "" {
			return pages, nil
		}
		token = next
	}
	return pages, nil
}
