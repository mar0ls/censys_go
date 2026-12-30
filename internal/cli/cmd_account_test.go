package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mar0ls/censys_go/internal/config"
)

// isolatedRun runs the CLI with an empty home and no credentials in the
// environment, so config commands can be checked from a clean state.
func isolatedRun(t *testing.T, stdin string, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv(config.EnvOrgID, "")
	t.Setenv(config.EnvToken, "")

	var out, msg bytes.Buffer
	err = Run(context.Background(), Env{In: strings.NewReader(stdin), Out: &out, Msg: &msg, Version: "test"}, args)
	return out.String(), msg.String(), err
}

func TestConfigSetShowPathClear(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv(config.EnvOrgID, "")
	t.Setenv(config.EnvToken, "")
	run := func(stdin string, args ...string) (string, string, error) {
		var out, msg bytes.Buffer
		err := Run(context.Background(), Env{In: strings.NewReader(stdin), Out: &out, Msg: &msg, Version: "test"}, args)
		return out.String(), msg.String(), err
	}

	if _, stderr, err := run("", "config", "show"); err != nil || !strings.Contains(stderr, "no credentials found") {
		t.Errorf("show with nothing stored: err=%v stderr=%s", err, stderr)
	}

	if _, stderr, err := run("secret-token\n", "--org", "org-1", "config", "set", "--token-stdin"); err != nil || !strings.Contains(stderr, "saved") {
		t.Fatalf("set: err=%v stderr=%s", err, stderr)
	}
	stored, err := config.Load()
	if err != nil || stored.Token != "secret-token" || stored.OrgID != "org-1" {
		t.Fatalf("stored = %+v, %v", stored, err)
	}
	info, err := os.Stat(filepath.Join(home, config.Dir, config.FileName))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("credential file mode = %v, %v; want 0600", info.Mode().Perm(), err)
	}

	stdout, _, err := run("", "--format", "csv", "config", "show")
	if err != nil || strings.Contains(stdout, "secret-token") || !strings.Contains(stdout, "org-1,***,config file") {
		t.Errorf("show must redact the token: err=%v\n%s", err, stdout)
	}

	// Updating only the organization keeps the stored token.
	if _, _, err := run("", "--org", "org-2", "config", "set"); err != nil {
		t.Fatalf("set org only: %v", err)
	}
	if got, _ := config.Load(); got.OrgID != "org-2" || got.Token != "secret-token" {
		t.Errorf("after org-only update: %+v", got)
	}

	if out, _, err := run("", "config", "path"); err != nil || strings.TrimSpace(out) != filepath.Join(home, config.Dir, config.FileName) {
		t.Errorf("path = %q, %v", out, err)
	}

	if _, _, err := run("", "config", "clear"); !errors.Is(err, ErrUsage) {
		t.Errorf("clear without --yes: err = %v, want a usage error", err)
	}
	if _, _, err := run("", "config", "clear", "--yes"); err != nil {
		t.Fatalf("clear: %v", err)
	}
	if _, err := config.Load(); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("credentials still present after clear: %v", err)
	}
	if _, _, err := run("", "config", "clear", "--yes"); err != nil {
		t.Errorf("clearing twice should be harmless: %v", err)
	}
}

func TestConfigUsageErrors(t *testing.T) {
	for name, tc := range map[string]struct {
		stdin string
		args  []string
	}{
		"no action":                 {"", []string{"config"}},
		"unknown action":            {"", []string{"config", "explode"}},
		"two actions":               {"", []string{"config", "show", "path"}},
		"token flag is refused":     {"", []string{"--token", "t", "config", "set"}},
		"nothing to set":            {"", []string{"config", "set"}},
		"empty stdin":               {"", []string{"config", "set", "--token-stdin"}},
		"blank token on stdin":      {"\n", []string{"config", "set", "--token-stdin"}},
		"org alone without a token": {"", []string{"--org", "o", "config", "set"}},
		"bad format":                {"", []string{"--format", "yaml", "config", "show"}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := isolatedRun(t, tc.stdin, tc.args...); !errors.Is(err, ErrUsage) {
				t.Errorf("err = %v, want a usage error", err)
			}
		})
	}
}

func TestConfigShowReportsTheSourceOfAFlagToken(t *testing.T) {
	stdout, _, err := isolatedRun(t, "", "--token", "flag-token", "--format", "csv", "config", "show")
	if err != nil || !strings.Contains(stdout, "(none),***,flags") || strings.Contains(stdout, "flag-token") {
		t.Errorf("err=%v\n%s", err, stdout)
	}
}

func TestConfigRefusesToOverwriteACorruptFile(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	if err := os.MkdirAll(filepath.Join(home, config.Dir), 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(home, config.Dir, config.FileName)
	if err := os.WriteFile(path, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, msg bytes.Buffer
	err := Run(context.Background(), Env{In: strings.NewReader("tok\n"), Out: &out, Msg: &msg}, []string{"--org", "o", "config", "set", "--token-stdin"})
	if err == nil {
		t.Fatal("a corrupt file must not be silently replaced")
	}
	if data, _ := os.ReadFile(path); string(data) != "{broken" {
		t.Errorf("the corrupt file was modified: %q", data)
	}
}

func TestAccountShowsOrganizationAndBalance(t *testing.T) {
	api, _ := stubAPI(t, map[string]any{
		"/v3/accounts/organizations/test-org": map[string]any{"result": map[string]any{
			"uid": "test-org", "name": "Acme", "member_counts": map[string]any{"total": 4, "by_role": map[string]any{}},
			"modules": []any{map[string]any{"module": "core", "display_name": "Core", "roles": []any{}}},
		}},
		"/v3/accounts/organizations/test-org/credits": map[string]any{"result": map[string]any{
			"balance": 500, "uid": "u", "auto_replenish_config": map[string]any{},
		}},
	})
	stdout, stderr, err := runCLI(t, api, "", "account", "--format", "csv")
	if err != nil {
		t.Fatalf("Run: %v\n%s", err, stderr)
	}
	if !strings.Contains(stdout, "test-org,Acme,organization,500") || !strings.Contains(stdout, ",4,core") {
		t.Errorf("stdout:\n%s", stdout)
	}
}

func TestAccountToleratesUnreadableOrganizationDetails(t *testing.T) {
	api, _ := stubAPI(t, map[string]any{
		"/v3/accounts/organizations/test-org/credits": map[string]any{"result": map[string]any{
			"balance": 7, "uid": "u", "auto_replenish_config": map[string]any{},
		}},
	})
	stdout, stderr, err := runCLI(t, api, "", "account")
	if err != nil || !strings.Contains(stderr, "organization details unavailable") || !strings.Contains(stdout, `"balance":7`) {
		t.Errorf("err=%v\nstdout=%s\nstderr=%s", err, stdout, stderr)
	}
	if _, _, err := runCLI(t, failingAPI(t, 403), "", "account"); err == nil {
		t.Error("an unreadable balance must be an error")
	}
}

func TestMembers(t *testing.T) {
	api, _ := stubAPI(t, map[string]any{
		"/v3/accounts/organizations/test-org/members": map[string]any{"result": map[string]any{
			"members": []any{map[string]any{
				"uid": "u1", "email": "a@example.test", "first_name": "Ann", "last_name": "Lee",
				"roles": []string{"admin"}, "latest_login_time": "2026-02-01T00:00:00Z",
				"module_roles": []any{map[string]any{"module": "core", "role": "analyst"}},
			}},
			"pagination": map[string]any{"page_size": 100},
		}},
	})
	stdout, stderr, err := runCLI(t, api, "", "members", "--format", "csv")
	if err != nil || !strings.Contains(stdout, "a@example.test,Ann Lee,admin,core:analyst,2026-02-01T00:00:00Z") ||
		!strings.Contains(stderr, "1 members; 1 page(s)") {
		t.Errorf("err=%v\n%s\n%s", err, stdout, stderr)
	}
	if _, _, err := runCLI(t, failingAPI(t, 403), "", "members"); err == nil {
		t.Error("a refused request must be an error")
	}
}

func TestMembersWithoutAnOrganizationExplainsWhat(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv(config.EnvToken, "tok")
	t.Setenv(config.EnvOrgID, "")
	var out, msg bytes.Buffer
	err := Run(context.Background(), Env{In: strings.NewReader(""), Out: &out, Msg: &msg}, []string{"--api-url", "http://127.0.0.1:1", "members"})
	if err == nil || !strings.Contains(err.Error(), "organization ID") {
		t.Errorf("err = %v, want it to ask for an organization", err)
	}
}

func TestCompletionScripts(t *testing.T) {
	for _, shell := range []string{"bash", "zsh", "fish"} {
		stdout, _, err := isolatedRun(t, "", "completion", shell)
		if err != nil {
			t.Fatalf("%s: %v", shell, err)
		}
		for _, cmd := range commands() {
			if !strings.Contains(stdout, cmd.name) {
				t.Errorf("%s: script omits the %q command", shell, cmd.name)
			}
		}
		want := "--format"
		if shell == "fish" {
			want = "-l format"
		}
		if !strings.Contains(stdout, want) {
			t.Errorf("%s: script omits the global flags (no %q)", shell, want)
		}
	}

	if _, _, err := isolatedRun(t, "", "completion"); !errors.Is(err, ErrUsage) {
		t.Errorf("no shell: err = %v", err)
	}
	if _, _, err := isolatedRun(t, "", "completion", "powershell"); !errors.Is(err, ErrUsage) {
		t.Errorf("unknown shell: err = %v", err)
	}
}

func TestBashCompletionIsValidShell(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not available")
	}
	stdout, _, err := isolatedRun(t, "", "completion", "bash")
	if err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(t.TempDir(), "completion.bash")
	if err := os.WriteFile(script, []byte(stdout), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(bash, "-n", script).CombinedOutput(); err != nil { // #nosec G204 -- fixed binary, test-owned path
		t.Errorf("generated script does not parse: %v\n%s", err, out)
	}
}

func TestFishCompletionEscapesQuotes(t *testing.T) {
	got := fishCompletion([]command{{name: "x", summary: "it's here"}})
	if !strings.Contains(got, `'it\'s here'`) {
		t.Errorf("summary quotes were not escaped:\n%s", got)
	}
}
