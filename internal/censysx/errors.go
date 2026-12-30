package censysx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/censys/censys-sdk-go/models/sdkerrors"
)

// StatusOf returns the HTTP status carried by err, or 0 if it carries none.
func StatusOf(err error) int {
	var model *sdkerrors.ErrorModel
	if errors.As(err, &model) && model.Status != nil {
		return int(*model.Status)
	}
	var sdkErr *sdkerrors.SDKError
	if errors.As(err, &sdkErr) {
		return sdkErr.StatusCode
	}
	return 0
}

// IsAuth reports whether err is a credential problem rather than a transient one.
func IsAuth(err error) bool {
	var authErr *sdkerrors.AuthenticationError
	if errors.As(err, &authErr) {
		return true
	}
	switch StatusOf(err) {
	case http.StatusUnauthorized, http.StatusForbidden:
		return true
	}
	return false
}

// IsNotFound reports whether the requested asset is absent from Censys.
func IsNotFound(err error) bool {
	return StatusOf(err) == http.StatusNotFound
}

// problemDocument is the RFC 9457 shape the API returns on error.
type problemDocument struct {
	Title  string `json:"title"`
	Detail string `json:"detail"`
	Status int    `json:"status"`
	Errors []struct {
		Message  string `json:"message"`
		Location string `json:"location"`
	} `json:"errors"`
}

// reasons joins the individual problems the API listed. The title and detail of
// a rejected query only say "Query error"; which field was wrong, and what it
// was probably meant to be, is here.
func (p problemDocument) reasons() string {
	var out []string
	for _, e := range p.Errors {
		switch {
		case e.Message == "":
		case e.Location != "":
			out = append(out, e.Message+" ("+e.Location+")")
		default:
			out = append(out, e.Message)
		}
	}
	return strings.Join(out, "; ")
}

// withReasons appends the individual problems to a one-line summary.
func withReasons(line, reasons string) string {
	switch {
	case reasons == "" || strings.Contains(line, reasons):
		return line
	case line == "":
		return reasons
	default:
		return line + ": " + reasons
	}
}

// Explain renders err for a human, unwrapping the SDK's JSON-blob error strings
// into something that fits on one line.
func Explain(err error) string {
	if err == nil {
		return ""
	}

	if errors.Is(err, context.DeadlineExceeded) {
		return "timed out; some endpoints are slow, so try a longer --timeout or a narrower window"
	}

	var model *sdkerrors.ErrorModel
	if errors.As(err, &model) {
		var title, detail string
		if model.Title != nil {
			title = *model.Title
		}
		if model.Detail != nil {
			detail = *model.Detail
		}
		// The SDK's typed details vary by version, so read them back from JSON.
		var problem problemDocument
		if raw, err := json.Marshal(model); err == nil {
			_ = json.Unmarshal(raw, &problem)
		}
		if line := withReasons(joinProblem(title, detail), problem.reasons()); line != "" {
			return line
		}
	}

	var sdkErr *sdkerrors.SDKError
	if errors.As(err, &sdkErr) {
		// The SDK only decodes an ErrorModel for the status codes each operation
		// declares; anything else arrives as a generic SDKError with the problem
		// document left in Body. Without this the useful part is thrown away and
		// a 422 reads as a bare "API error occurred".
		var problem problemDocument
		if json.Unmarshal([]byte(sdkErr.Body), &problem) == nil {
			if line := withReasons(joinProblem(problem.Title, problem.Detail), problem.reasons()); line != "" {
				return fmt.Sprintf("%s (HTTP %d)", line, sdkErr.StatusCode)
			}
		}
		return fmt.Sprintf("%s (HTTP %d)", sdkErr.Message, sdkErr.StatusCode)
	}

	return err.Error()
}

// joinProblem joins whichever of title and detail are present.
func joinProblem(title, detail string) string {
	switch {
	case title != "" && detail != "":
		return title + ": " + detail
	case detail != "":
		return detail
	default:
		return title
	}
}
