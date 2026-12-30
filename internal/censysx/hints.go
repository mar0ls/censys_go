package censysx

import (
	"errors"
	"net/http"
	"strings"
)

// Hint returns one line of advice for an error whose cause is usually the
// account rather than the request, or "" when there is nothing useful to add.
//
// The wording follows Censys's own "get started" reference: Free accounts have
// no organization and reach only host, web property and certificate lookups;
// Starter adds the other Global Data and Collections endpoints except Live
// Rescan; Search and Core add everything; Adversary Investigation needs Core
// plus its module. Concurrency is capped per organization and requests per
// second per client IP.
func Hint(err error) string {
	if err == nil {
		return ""
	}

	switch StatusOf(err) {
	case http.StatusBadRequest:
		// The API gives no reason. Checked live in December 2026: a query with
		// 633 matches was accepted and one with 22,517 was not.
		if strings.Contains(err.Error(), "collection") {
			return "a query that is invalid or matches too many assets is refused this way; count its matches with search or aggregate and narrow it"
		}
	case http.StatusUnauthorized:
		return "the token is missing, wrong or expired; create a Personal Access Token under Settings > Personal Access Tokens"
	case http.StatusForbidden:
		if strings.Contains(strings.ToLower(Explain(err)), "historical") {
			return "your plan keeps less history than the window asked for (Starter 7 days, Search and Core at least 31); try a later --since or --at"
		}
		return "your plan or token role does not include this endpoint; Free covers host, web property and certificate lookups, " +
			"Starter adds most of the rest, and Search/Core add everything (Adversary Investigation needs Core plus the module)"
	case http.StatusUnprocessableEntity:
		if strings.Contains(strings.ToLower(Explain(err)), "organization") {
			return "this endpoint needs an organization ID: pass --org or set CENSYS_ORG (Free accounts have none, so it needs a paid plan)"
		}
	case http.StatusTooManyRequests:
		return "concurrency limit reached (1 on Free and Starter, 25 on Search and Core); run one command at a time"
	case http.StatusServiceUnavailable:
		return "request rate limit reached (25 requests per second per IP); the client retries, so slow the sweep down if it keeps happening"
	}
	return ""
}

// Describe is Explain plus the Hint, joined on one line, for the final message
// a user sees.
func Describe(err error) string {
	msg := Explain(err)
	if hint := Hint(err); hint != "" {
		return msg + "\n[Hint] " + hint
	}
	return msg
}

// errNoResult is shared by every call whose envelope came back empty.
var errNoResult = errors.New("response carried no result")
