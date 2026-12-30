package config

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// isolateHome points the config package at a temporary home directory so tests
// never touch the developer's real ~/.censys.
func isolateHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	return home
}

func TestResolvePrefersFlagsOverEnvAndFile(t *testing.T) {
	isolateHome(t)
	t.Setenv(EnvOrgID, "env-org")
	t.Setenv(EnvToken, "env-token")
	if err := Save(Credentials{OrgID: "file-org", Token: "file-token"}); err != nil {
		t.Fatalf("Save: %v", err)
	}

	got, src, err := Resolve("flag-org", "flag-token")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if src != SourceFlags {
		t.Errorf("source = %q, want %q", src, SourceFlags)
	}
	if got.OrgID != "flag-org" || got.Token != "flag-token" {
		t.Errorf("credentials = %+v, want flag values", got.Redacted())
	}
}

func TestResolvePrefersEnvOverFile(t *testing.T) {
	isolateHome(t)
	t.Setenv(EnvOrgID, "env-org")
	t.Setenv(EnvToken, "env-token")
	if err := Save(Credentials{OrgID: "file-org", Token: "file-token"}); err != nil {
		t.Fatalf("Save: %v", err)
	}

	got, src, err := Resolve("", "")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if src != SourceEnv {
		t.Errorf("source = %q, want %q", src, SourceEnv)
	}
	if got.OrgID != "env-org" {
		t.Errorf("OrgID = %q, want env-org", got.OrgID)
	}
}

// --org has to win even when the token comes from elsewhere; resolving both
// fields from a single source would silently discard the flag.
func TestResolveLayersOrgOverTokenSource(t *testing.T) {
	isolateHome(t)
	t.Setenv(EnvOrgID, "")
	t.Setenv(EnvToken, "env-token")

	got, src, err := Resolve("flag-org", "")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if src != SourceEnv {
		t.Errorf("source = %q, want the token's source %q", src, SourceEnv)
	}
	if got.Token != "env-token" {
		t.Errorf("Token = %q, want env-token", got.Token)
	}
	if got.OrgID != "flag-org" {
		t.Errorf("OrgID = %q, want the flag to win", got.OrgID)
	}
}

// The organization is optional: asset lookups work without one.
func TestResolveAcceptsTokenWithoutOrg(t *testing.T) {
	isolateHome(t)
	t.Setenv(EnvOrgID, "")
	t.Setenv(EnvToken, "")

	got, src, err := Resolve("", "flag-token")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if src != SourceFlags {
		t.Errorf("source = %q, want %q", src, SourceFlags)
	}
	if got.OrgID != "" {
		t.Errorf("OrgID = %q, want empty", got.OrgID)
	}
}

// A stored organization still applies when the token arrives from the
// environment, which is the shape of a CI run against a saved config.
func TestResolveTakesOrgFromFileWhenTokenFromEnv(t *testing.T) {
	isolateHome(t)
	if err := Save(Credentials{OrgID: "file-org", Token: "file-token"}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	t.Setenv(EnvOrgID, "")
	t.Setenv(EnvToken, "env-token")

	got, src, err := Resolve("", "")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if src != SourceEnv || got.Token != "env-token" {
		t.Errorf("token = %q from %q, want env-token from environment", got.Token, src)
	}
	if got.OrgID != "file-org" {
		t.Errorf("OrgID = %q, want file-org", got.OrgID)
	}
}

// Credentials taken from the environment must stay in the process. Writing them
// out would drop the token onto the filesystem of every CI runner.
func TestResolveFromEnvDoesNotWriteToDisk(t *testing.T) {
	home := isolateHome(t)
	t.Setenv(EnvOrgID, "env-org")
	t.Setenv(EnvToken, "env-token")

	if _, _, err := Resolve("", ""); err != nil {
		t.Fatalf("Resolve: %v", err)
	}

	if _, err := os.Stat(filepath.Join(home, Dir, FileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("config file exists after env resolution (err = %v); token was persisted", err)
	}
}

func TestResolveWithoutAnySource(t *testing.T) {
	isolateHome(t)
	t.Setenv(EnvOrgID, "")
	t.Setenv(EnvToken, "")

	_, src, err := Resolve("", "")
	if !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("err = %v, want ErrNotConfigured", err)
	}
	if src != SourceNone {
		t.Errorf("source = %q, want %q", src, SourceNone)
	}
}

func TestSaveUsesOwnerOnlyPermissions(t *testing.T) {
	home := isolateHome(t)
	if err := Save(Credentials{OrgID: "org", Token: "secret"}); err != nil {
		t.Fatalf("Save: %v", err)
	}

	info, err := os.Stat(filepath.Join(home, Dir, FileName))
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0600 {
		t.Errorf("file mode = %04o, want 0600", perm)
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	isolateHome(t)
	want := Credentials{OrgID: "org-1", Token: "tok-1"}
	if err := Save(want); err != nil {
		t.Fatalf("Save: %v", err)
	}

	got, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got != want {
		t.Errorf("Load() = %+v, want %+v", got.Redacted(), want.Redacted())
	}
}

func TestLoadMissingFileReportsNotExist(t *testing.T) {
	isolateHome(t)
	if _, err := Load(); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("err = %v, want os.ErrNotExist", err)
	}
}

func TestValidate(t *testing.T) {
	tests := []struct {
		name    string
		creds   Credentials
		wantErr bool
	}{
		{"complete", Credentials{OrgID: "o", Token: "t"}, false},
		{"missing token", Credentials{OrgID: "o"}, true},
		// The API accepts asset lookups with no organization, so the token
		// alone is enough to start.
		{"token only", Credentials{Token: "t"}, false},
		{"empty", Credentials{}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.creds.Validate(); (err != nil) != tc.wantErr {
				t.Errorf("Validate() error = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

func TestRedactedHidesToken(t *testing.T) {
	got := Credentials{OrgID: "org", Token: "super-secret"}.Redacted()
	if got.Token == "super-secret" {
		t.Error("Redacted() returned the token verbatim")
	}
	if got.OrgID != "org" {
		t.Errorf("Redacted() changed OrgID to %q", got.OrgID)
	}
}

func TestLoadReportsACorruptFileAndResolveSurfacesIt(t *testing.T) {
	home := isolateHome(t)
	dir := filepath.Join(home, Dir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, FileName), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := Load(); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Errorf("Load = %v, want a parse error that is not 'not exist'", err)
	}
	// A broken file must not be mistaken for "not configured": the operator
	// needs to hear that the file is the problem.
	if _, _, err := Resolve("", ""); err == nil || errors.Is(err, ErrNotConfigured) {
		t.Errorf("Resolve = %v, want the parse error", err)
	}
}

func TestSaveFailsWhenTheConfigDirectoryCannotBeCreated(t *testing.T) {
	home := isolateHome(t)
	// A regular file where the directory should go.
	if err := os.WriteFile(filepath.Join(home, Dir), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Save(Credentials{OrgID: "o", Token: "t"}); err == nil {
		t.Error("Save must fail when the directory cannot be created")
	}
}

func TestSaveFailsWhenTheFileCannotBeWritten(t *testing.T) {
	home := isolateHome(t)
	// A directory where the credential file should go.
	if err := os.MkdirAll(filepath.Join(home, Dir, FileName), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := Save(Credentials{OrgID: "o", Token: "t"}); err == nil {
		t.Error("Save must fail when the target is a directory")
	}
}

func TestPathLivesUnderTheHomeDirectory(t *testing.T) {
	home := isolateHome(t)
	got, err := Path()
	if err != nil || got != filepath.Join(home, Dir, FileName) {
		t.Errorf("Path = %q, %v", got, err)
	}
}

func TestHomeDirFallsBackToTheEnvironment(t *testing.T) {
	t.Setenv("HOME", "")
	t.Setenv("USERPROFILE", "")
	// Whether os.UserHomeDir succeeds without HOME is platform-dependent, so
	// only the contract is checked: a usable path or a clear error, never "".
	if home, err := homeDir(); err == nil && home == "" {
		t.Error("homeDir returned an empty path without an error")
	}

	t.Setenv("USERPROFILE", `C:\Users\demo`)
	t.Setenv("HOME", "")
	if home, err := homeDir(); err == nil && home == "" {
		t.Error("homeDir returned an empty path without an error")
	}
}

func TestDelete(t *testing.T) {
	isolateHome(t)
	if err := Delete(); err != nil {
		t.Errorf("deleting nothing should be harmless: %v", err)
	}
	if err := Save(Credentials{OrgID: "o", Token: "t"}); err != nil {
		t.Fatal(err)
	}
	if err := Delete(); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := Load(); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("file still there: %v", err)
	}
}

func TestSaveTightensAnExistingFile(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	path := filepath.Join(home, Dir, FileName)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Save(Credentials{Token: "t"}); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o600) {
		t.Errorf("mode = %v, err = %v", info.Mode(), err)
	}
}

func TestSaveAndDeleteReportFailures(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	// A file where the directory belongs.
	if err := os.WriteFile(filepath.Join(home, Dir), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Save(Credentials{Token: "t"}); err == nil {
		t.Error("Save succeeded without a directory")
	}
	if err := Delete(); err == nil {
		t.Error("Delete succeeded on a path that cannot exist")
	}
}

func TestLoadFileRejectsBrokenJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.json")
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFile(path); err == nil || !strings.Contains(err.Error(), path) {
		t.Errorf("err = %v, want one naming the file", err)
	}
}
