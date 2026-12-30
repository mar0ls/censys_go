package cli

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/censys/censys-sdk-go/models/components"

	"github.com/mar0ls/censys_go/internal/censysx"
	"github.com/mar0ls/censys_go/internal/config"
	"github.com/mar0ls/censys_go/internal/render"
)

// accountCommands cover the account itself: who the credentials are, who else
// is in the organization, and where the credentials are kept.
func accountCommands() []command {
	var (
		tokenStdin bool
		yes        bool
	)

	return []command{
		{
			name:    "account",
			args:    "",
			summary: "show the organization behind the credentials and the credit balance",
			run: func(ctx context.Context, s *session, _ []string) error {
				balance, err := s.client.Balance(ctx)
				if err != nil {
					return err
				}

				var org *components.OrganizationDetails
				if s.client.OrgID() != "" {
					// Reading the organization can be refused for a token that may
					// still use the API, so a failure here is not fatal.
					if org, err = s.client.OrgDetails(ctx); err != nil {
						s.warnf("organization details unavailable: %s", censysx.Explain(err))
						org = nil
					}
				}

				stream := s.stream()
				if err := stream.Record(render.Account(org, balance)); err != nil {
					_ = stream.Close()
					return err
				}
				return stream.Close()
			},
		},
		{
			name:    "members",
			args:    "",
			summary: "list the members of the organization",
			run: func(ctx context.Context, s *session, _ []string) error {
				stream := s.stream()
				pages, err := s.client.Members(ctx, func(m components.OrganizationMember) error {
					return stream.Record(render.Member(m))
				})
				if closeErr := stream.Close(); err == nil {
					err = closeErr
				}
				if err != nil {
					return err
				}
				s.okf("%d members; %d page(s)", stream.Count(), pages)
				return nil
			},
		},
		{
			name:    "config",
			args:    "show | path | set [--org ID] [--token-stdin] | import FILE | clear --yes",
			summary: "see where credentials come from, store them, or remove them",
			register: func(fs *flag.FlagSet) {
				fs.BoolVar(&tokenStdin, "token-stdin", false, "set: read the token from the first line of stdin")
				fs.BoolVar(&yes, "yes", false, "clear: confirm removing the stored credentials")
			},
			local: func(env Env, g *globals, args []string) error {
				if len(args) == 2 && args[0] == "import" {
					return configImport(env, args[1])
				}
				if len(args) != 1 || args[0] == "import" {
					return fmt.Errorf("%w: config takes one of show, path, set, import FILE, clear", ErrUsage)
				}
				switch args[0] {
				case "show":
					return configShow(env, g)
				case "path":
					path, err := config.Path()
					if err != nil {
						return err
					}
					_, err = fmt.Fprintln(env.Out, path)
					return err
				case "set":
					return configSet(env, g, tokenStdin)
				case "clear":
					if !yes {
						return fmt.Errorf("%w: config clear removes the stored credentials; add --yes to confirm", ErrUsage)
					}
					if err := config.Delete(); err != nil {
						return err
					}
					_, _ = fmt.Fprintln(env.Msg, "[OK] stored credentials removed")
					return nil
				default:
					return fmt.Errorf("%w: unknown config action %q", ErrUsage, args[0])
				}
			},
		},
	}
}

// configImport stores the credentials found in a JSON file with token and org_id.
func configImport(env Env, path string) error {
	creds, err := config.LoadFile(path)
	if err != nil {
		return err
	}
	if err := creds.Validate(); err != nil {
		return fmt.Errorf("%s: %w; it needs the keys token and, optionally, org_id", path, err)
	}
	if err := config.Save(creds); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(env.Msg, "[OK] credentials imported (file mode 0600); %s still holds a copy of the token\n", path)
	return nil
}

// configShow reports where the credentials resolve from, never the token itself.
func configShow(env Env, g *globals) error {
	format, err := render.ParseFormat(g.format)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUsage, err)
	}

	creds, source, err := config.Resolve(g.orgID, g.token)
	if errors.Is(err, config.ErrNotConfigured) {
		_, _ = fmt.Fprintln(env.Msg, "[Warning] no credentials found in flags, environment or config file")
		return nil
	}
	if err != nil {
		return err
	}

	red := creds.Redacted()
	org := red.OrgID
	if org == "" {
		org = "(none)"
	}
	stream := render.NewStream(env.Out, format)
	rec := render.Record{
		Columns: []string{"org_id", "token", "source"},
		Values:  []string{org, red.Token, string(source)},
		Doc:     map[string]any{"org_id": red.OrgID, "token": red.Token, "source": string(source)},
	}
	if err := stream.Record(rec); err != nil {
		_ = stream.Close()
		return err
	}
	return stream.Close()
}

// configSet stores credentials. The token is read from stdin rather than a flag
// so it stays out of the shell history and the process list; the organization is
// not secret and comes from --org.
func configSet(env Env, g *globals, tokenStdin bool) error {
	current, err := config.Load()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}

	next := current
	if g.orgID != "" {
		next.OrgID = strings.TrimSpace(g.orgID)
	}
	switch {
	case tokenStdin:
		line, readErr := bufio.NewReader(env.In).ReadString('\n')
		if readErr != nil && line == "" {
			return fmt.Errorf("%w: --token-stdin needs the token on the first line of stdin", ErrUsage)
		}
		next.Token = strings.TrimSpace(line)
	case g.token != "":
		return fmt.Errorf("%w: pass the token with --token-stdin; a --token flag would land in your shell history", ErrUsage)
	}

	if next == current {
		return fmt.Errorf("%w: nothing to set; give --org and/or --token-stdin", ErrUsage)
	}
	if err := next.Validate(); err != nil {
		return fmt.Errorf("%w: %v", ErrUsage, err)
	}
	if err := config.Save(next); err != nil {
		return err
	}
	_, _ = fmt.Fprintln(env.Msg, "[OK] credentials saved (file mode 0600)")
	return nil
}
