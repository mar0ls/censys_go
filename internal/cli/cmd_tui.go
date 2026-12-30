package cli

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/mattn/go-isatty"

	"github.com/mar0ls/censys_go/internal/censysx"
	"github.com/mar0ls/censys_go/internal/tui"
)

// tuiCommand starts the full-screen explorer.
func tuiCommand() command {
	return command{
		name:    "tui",
		args:    "[QUERY]",
		summary: "explore full screen: search or import addresses, pick fields, read full records, export",
		run: func(ctx context.Context, s *session, args []string) error {
			return runTUI(ctx, s, s.client, args...)
		},
	}
}

// runTUI starts the explorer on the session's terminal. It draws on stderr, like
// every other message, and refuses to start when either end is redirected.
func runTUI(ctx context.Context, s *session, client *censysx.Client, query ...string) error {
	in, inOK := s.env.In.(*os.File)
	screen, outOK := s.env.Msg.(*os.File)
	if !inOK || !outOK || !isatty.IsTerminal(in.Fd()) || !isatty.IsTerminal(screen.Fd()) {
		return fmt.Errorf("%w: tui needs a terminal; use search, view or host in a script", ErrUsage)
	}
	return tui.Run(ctx, client, in, screen, strings.Join(query, " "))
}
