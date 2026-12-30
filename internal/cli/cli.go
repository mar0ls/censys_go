// Package cli implements the command-line surface: global flags, subcommand
// dispatch, and the wiring between them and the internal packages.
//
// Results go to Env.Out (stdout) and everything else to Env.Msg (stderr), so
// `censys_go search -q ... > hits.ndjson` yields a file containing only results.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/mattn/go-isatty"

	"github.com/mar0ls/censys_go/internal/censysx"
	"github.com/mar0ls/censys_go/internal/config"
	"github.com/mar0ls/censys_go/internal/render"
)

// progName is the binary's name as the user types it, for help and hints.
const progName = "censys_go"

// ErrUsage signals that the command line itself was wrong, so the caller can
// exit 2 rather than 1.
var ErrUsage = errors.New("usage")

// Interrupted reports whether err is the consequence of ctx being cancelled
// rather than a genuine failure.
//
// Testing the error is not enough. signal.NotifyContext attaches a cause, and
// net/http reports that cause instead of context.Canceled, so
// errors.Is(err, context.Canceled) is false for anything that failed in
// transit. The context itself is the reliable signal.
func Interrupted(ctx context.Context, err error) bool {
	return err != nil && ctx.Err() != nil
}

// Env carries the process environment a command runs against.
type Env struct {
	In      io.Reader
	Out     io.Writer
	Msg     io.Writer
	Version string
}

// globals holds the flags every subcommand shares.
type globals struct {
	orgID   string
	token   string
	format  string
	output  string
	timeout time.Duration
	noRetry bool
	quiet   bool
	apiURL  string
}

func (g *globals) register(fs *flag.FlagSet) {
	fs.StringVar(&g.orgID, "org", "", "Censys organization ID (env "+config.EnvOrgID+")")
	fs.StringVar(&g.token, "token", "", "Censys API token (env "+config.EnvToken+")")
	fs.StringVar(&g.format, "format", string(render.NDJSON), "output format: "+render.FormatNames())
	fs.StringVar(&g.output, "output", "-", "write results to a file, or - for stdout")
	fs.DurationVar(&g.timeout, "timeout", 60*time.Second, "budget for one API call, retries included")
	fs.BoolVar(&g.noRetry, "no-retry", false, "attempt each API call once")
	fs.BoolVar(&g.quiet, "quiet", false, "suppress progress and status messages")
	fs.StringVar(&g.apiURL, "api-url", "", "override the API endpoint, for a proxy or a capture")
}

// command is one subcommand.
type command struct {
	name    string
	args    string
	summary string
	// register adds the command's own flags; it may be nil.
	register func(*flag.FlagSet)
	run      func(context.Context, *session, []string) error

	// local, when set, replaces run for commands that must work before any
	// credentials exist, such as the one that stores them.
	local func(Env, *globals, []string) error
}

// Run parses args and dispatches to a subcommand. With no arguments it starts
// the interactive menu.
func Run(ctx context.Context, env Env, args []string) error {
	env = withDefaults(env)
	cmds := commands()

	// Locate the command with a throwaway flag set, so nothing is bound to the
	// globals that the real parse below will populate.
	probeFS := flag.NewFlagSet("censys", flag.ContinueOnError)
	probeFS.SetOutput(io.Discard)
	(&globals{}).register(probeFS)

	name, rest := splitCommand(probeFS, args)
	explicit := name != ""
	if !explicit {
		name = "ui"
	}

	var g globals
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(env.Msg)
	g.register(fs)

	switch name {
	case "help":
		fs.Usage = func() { printUsage(env, fs, cmds) }
		printUsage(env, fs, cmds)
		return nil
	case "version":
		_, _ = fmt.Fprintln(env.Out, env.Version)
		return nil
	}

	cmd := lookup(cmds, name)
	if cmd == nil {
		fs.Usage = func() { printUsage(env, fs, cmds) }
		printUsage(env, fs, cmds)
		return fmt.Errorf("%w: unknown command %q", ErrUsage, name)
	}

	fs.Usage = func() { printCommandUsage(env, fs, cmd) }
	if !explicit {
		// A bare `censys_go --help` asked about the tool, not about the menu it
		// would otherwise start, so answer with the command list.
		fs.Usage = func() { printUsage(env, fs, cmds) }
	}
	if cmd.register != nil {
		cmd.register(fs)
	}

	// Global and command flags are parsed together, on either side of the
	// command name, so `censys_go host 1.2.3.4 --format table` works.
	if err := fs.Parse(permute(fs, rest)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return fmt.Errorf("%w: %v", ErrUsage, err)
	}

	if cmd.local != nil {
		return cmd.local(env, &g, fs.Args())
	}

	sess, cleanup, err := newSession(env, &g)
	if err != nil {
		return err
	}
	err = cmd.run(ctx, sess, fs.Args())
	if err == nil && spends[name] && !g.quiet && isTerminal(env.Msg) {
		sess.reportBalance(ctx)
	}
	if closeErr := cleanup(err); err == nil {
		err = closeErr
	}
	return err
}

// spends names the commands that cost standard credits, after which the balance is
// worth showing.
var spends = map[string]bool{
	"search": true, "aggregate": true, "host": true, "view": true, "subdomains": true, "hnri": true,
	"cert": true, "webprop": true, "cert-hosts": true, "rescan": true,
}

// isTerminal reports whether a person is likely to be reading w. The balance
// takes an extra request, which a script should not be made to wait for.
var isTerminal = func(w io.Writer) bool {
	f, ok := w.(*os.File)
	return ok && isatty.IsTerminal(f.Fd())
}

// reportBalance shows the credits left. The command has already succeeded, so a
// balance that cannot be read is left out rather than reported.
func (s *session) reportBalance(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if b, err := s.client.Balance(ctx); err == nil {
		s.infof("%s credits left; what this run cost can take a few seconds to show", render.Thousands(b.Credits))
	}
}

func withDefaults(env Env) Env {
	if env.In == nil {
		env.In = os.Stdin
	}
	if env.Out == nil {
		env.Out = os.Stdout
	}
	if env.Msg == nil {
		env.Msg = os.Stderr
	}
	if env.Version == "" {
		env.Version = "dev"
	}
	return env
}

func lookup(cmds []command, name string) *command {
	for i := range cmds {
		if cmds[i].name == name {
			return &cmds[i]
		}
	}
	return nil
}

func printUsage(env Env, fs *flag.FlagSet, cmds []command) {
	w := env.Msg
	_, _ = fmt.Fprintf(w, "%s %s - search and pivot on Censys data\n\n", progName, env.Version)
	_, _ = fmt.Fprintf(w, "Usage:\n  %s [flags] <command> [flags] [arguments]\n\n", progName)
	_, _ = fmt.Fprintf(w, "Running %s with no command starts the interactive menu.\n\nCommands:\n", progName)

	sorted := append([]command(nil), cmds...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].name < sorted[j].name })

	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for _, c := range sorted {
		_, _ = fmt.Fprintf(tw, "  %s\t%s\n", c.name, c.summary)
	}
	_, _ = fmt.Fprintf(tw, "  %s\t%s\n", "version", "print the version and exit")
	_, _ = fmt.Fprintf(tw, "  %s\t%s\n", "help", "print this message")
	_ = tw.Flush()

	_, _ = fmt.Fprintf(w, "\nFlags:\n")
	fs.PrintDefaults()

	_, _ = fmt.Fprintf(w, "\nExamples:\n%s\n", strings.Join(examples, "\n"))
}

func printCommandUsage(env Env, fs *flag.FlagSet, cmd *command) {
	_, _ = fmt.Fprintf(env.Msg, "%s\n\nUsage:\n  %s %s %s\n\nFlags:\n", cmd.summary, progName, cmd.name, cmd.args)
	fs.PrintDefaults()
}

// CenQL requires the dataset prefix on every field, so each example carries it.
var examples = []string{
	`  censys_go search -q 'host.services.port=9001 and host.services.software.product:"Team Server"' --pages 0 > c2.ndjson`,
	`  censys_go host 198.51.100.7 --format table`,
	`  censys_go aggregate -q 'host.services.jarm.fingerprint="07d14d16d21d21d"' --field host.location.country`,
	`  censys_go enrich 198.51.100.7 --format table`,
	`  censys_go dns example.test --type A,MX --ranges`,
	`  cat suspects.txt | censys_go host --format ndjson | jq -r 'select(.asn == 64500) | .ip'`,
}

// session bundles everything a command needs at run time.
type session struct {
	env    Env
	client *censysx.Client
	format render.Format
	out    io.Writer
	msg    io.Writer
}

// newSession resolves credentials, builds the client, and opens the output
// sink. The returned cleanup finishes the sink; pass it the
// command's error, and check its own, since a full disk can show up only there.
func newSession(env Env, g *globals) (*session, func(error) error, error) {
	format, err := render.ParseFormat(g.format)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrUsage, err)
	}

	creds, source, err := config.Resolve(g.orgID, g.token)
	if err != nil {
		if errors.Is(err, config.ErrNotConfigured) {
			return nil, nil, fmt.Errorf("no API token: pass --token, set %s, or run %s with no arguments to configure interactively",
				config.EnvToken, progName)
		}
		return nil, nil, err
	}

	msg := env.Msg
	if g.quiet {
		msg = io.Discard
	}

	out := env.Out
	cleanup := func(error) error { return nil }
	if g.output != "" && g.output != "-" {
		f, err := openOutput(g.output) // #nosec G304 -- the path is supplied by the operator running the tool
		if err != nil {
			return nil, nil, fmt.Errorf("opening %s: %w", g.output, err)
		}
		out = f
		cleanup = f.finish
	}

	if warn := insecureEndpoint(g.apiURL); warn != "" {
		_, _ = fmt.Fprintf(msg, "[Warning] %s\n", warn)
	}

	org := creds.OrgID
	if org == "" {
		org = "none (asset lookups only; search needs an organization)"
	}
	_, _ = fmt.Fprintf(msg, "[**] org %s (credentials from %s)\n", org, source)

	return &session{
		env: env,
		client: censysx.New(censysx.Options{
			OrgID:        creds.OrgID,
			Token:        creds.Token,
			Timeout:      g.timeout,
			DisableRetry: g.noRetry,
			BaseURL:      g.apiURL,
		}),
		format: format,
		out:    out,
		msg:    msg,
	}, cleanup, nil
}

func (s *session) stream() *render.Stream { return render.NewStream(s.out, s.format) }

func (s *session) infof(format string, args ...any) {
	_, _ = fmt.Fprintf(s.msg, "[**] "+format+"\n", args...)
}

func (s *session) warnf(format string, args ...any) {
	_, _ = fmt.Fprintf(s.msg, "[Warning] "+format+"\n", args...)
}

func (s *session) okf(format string, args ...any) {
	_, _ = fmt.Fprintf(s.msg, "[OK] "+format+"\n", args...)
}

// insecureEndpoint returns a warning when the API URL would send the token
// over plain HTTP to a machine other than this one, and "" otherwise.
func insecureEndpoint(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" {
		return ""
	}
	host := u.Hostname()
	if host == "localhost" {
		return ""
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return ""
	}
	return fmt.Sprintf("--api-url %q is not HTTPS: the token would cross the network unencrypted", raw)
}
