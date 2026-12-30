package main

import (
	"os"
	"testing"
)

func TestExitCodes(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("USERPROFILE", os.Getenv("HOME"))
	t.Setenv("CENSYS_TOKEN", "")
	t.Setenv("CENSYS_ORG", "")
	old := os.Args
	t.Cleanup(func() { os.Args = old })

	for _, tc := range []struct {
		args []string
		want int
	}{
		{[]string{"version"}, exitOK},
		{[]string{"no-such-command"}, exitUsage},
		{[]string{"host", "--no-such-flag"}, exitUsage},
		{[]string{"host", "198.51.100.1"}, exitError}, // no credentials
	} {
		os.Args = append([]string{"censys_go"}, tc.args...)
		if got := run(); got != tc.want {
			t.Errorf("%v: exit status %d, want %d", tc.args, got, tc.want)
		}
	}
}
