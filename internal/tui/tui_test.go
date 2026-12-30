package tui

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/mattn/go-runewidth"

	"github.com/mar0ls/censys_go/internal/censysx"
)

func TestMain(m *testing.M) {
	balanceDelay = 0
	os.Exit(m.Run())
}

// queries holds the last query the stub received.
var queries atomic.Pointer[string]

// stub serves a two-page query and host lookups. failPage makes that page of
// the query fail; 0 means none.
func stub(t *testing.T, failPage int32) (*censysx.Client, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	host := func(ip string) map[string]any {
		return map[string]any{"resource": map[string]any{
			"ip": ip, "location": map[string]any{"country": "Poland"},
			"services": []any{map[string]any{"port": 22, "banner": "evil\x1b[2Jbanner\nline"}},
		}}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/credits") { // free, so not counted
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"result": map[string]any{"balance": 299401}})
			return
		}
		n := calls.Add(1)
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if strings.HasSuffix(r.URL.Path, "/asset/host") {
			w.Header().Set("Content-Type", "application/vnd.censys.api.v3.host.v1+json")
			_ = json.NewEncoder(w).Encode(map[string]any{"result": []any{host("198.51.100.1")}})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if n == failPage {
			w.WriteHeader(http.StatusUnprocessableEntity)
			_ = json.NewEncoder(w).Encode(map[string]any{"status": 422, "detail": "Query error"})
			return
		}
		if q, _ := body["query"].(string); q != "" {
			queries.Store(&q)
		}
		if strings.HasSuffix(r.URL.Path, "/aggregate") {
			_ = json.NewEncoder(w).Encode(map[string]any{"result": map[string]any{"total_count": 4, "buckets": []any{
				map[string]any{"key": "Poland", "count": 3}, map[string]any{"key": "Spain", "count": 1}}}})
			return
		}
		if _, sent := body["fields"]; sent {
			t.Error("the explorer must ask for complete records")
		}
		page := map[string]any{"total_hits": 3, "next_page_token": "two",
			"hits": []any{map[string]any{"host_v1": host("198.51.100.1")}, map[string]any{"host_v1": host("198.51.100.2")}}}
		if q, _ := body["query"].(string); strings.HasPrefix(q, "host.ip: {") { // an import
			page = map[string]any{"total_hits": 1, "hits": []any{map[string]any{"host_v1": host("198.51.100.1")}}}
		}
		if body["page_token"] == "two" {
			page["next_page_token"], page["hits"] = "", []any{map[string]any{"host_v1": host("198.51.100.3")}}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"result": page})
	}))
	t.Cleanup(srv.Close)
	return censysx.New(censysx.Options{OrgID: "o", Token: "t", BaseURL: srv.URL, DisableRetry: true, Timeout: 5 * time.Second}), &calls
}

// settle runs a command, and what it leads to, feeding results back.
func settle(m *model, cmd tea.Cmd) {
	if cmd == nil {
		return
	}
	switch msg := cmd().(type) {
	case tea.BatchMsg:
		for _, c := range msg {
			settle(m, c)
		}
	case pageMsg, exportMsg, reportMsg, balanceMsg:
		_, next := m.Update(msg)
		settle(m, next)
	}
}

var named = map[string]tea.KeyType{
	"enter": tea.KeyEnter, "esc": tea.KeyEsc, "tab": tea.KeyTab, "up": tea.KeyUp, "down": tea.KeyDown,
	"left": tea.KeyLeft, "right": tea.KeyRight, "ctrl+x": tea.KeyCtrlX, "ctrl+c": tea.KeyCtrlC, "space": tea.KeySpace,
}

func press(m *model, keys ...string) {
	for _, k := range keys {
		msg := tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(k)}
		if kind, ok := named[k]; ok {
			msg = tea.KeyMsg{Type: kind}
			if k == "space" {
				msg.Runes = []rune(" ")
			}
		}
		_, cmd := m.Update(msg)
		if m.busy != "" {
			settle(m, cmd)
		}
	}
}

func loaded(t *testing.T, client *censysx.Client) *model {
	t.Helper()
	m := newModel(context.Background(), client, "")
	press(m, "host.ip: *", "enter")
	if m.screen != screenResults || len(m.assets) != 2 {
		t.Fatalf("screen = %v, assets = %d, status = %q", m.screen, len(m.assets), m.status)
	}
	return m
}

func TestQueryThenNextPage(t *testing.T) {
	client, _ := stub(t, 0)
	m := loaded(t, client)
	if v := m.View(); !strings.Contains(v, "2 of 3") || !strings.Contains(v, "198.51.100.2") || !strings.Contains(v, "Poland") {
		t.Errorf("view:\n%s", v)
	}
	press(m, "n")
	if len(m.assets) != 3 || m.next != "" {
		t.Errorf("assets = %d, next = %q", len(m.assets), m.next)
	}
	press(m, "n")
	if m.status != "no more pages" {
		t.Errorf("status = %q", m.status)
	}
}

func TestQueryErrorStaysOnTheStartScreen(t *testing.T) {
	client, _ := stub(t, 1)
	m := newModel(context.Background(), client, "")
	press(m, "x", "enter")
	if m.screen != screenStart || !m.failed || !strings.Contains(m.status, "Query error") {
		t.Errorf("screen = %v, status = %q", m.screen, m.status)
	}
}

func TestImportAsksBeforeSpendingCredits(t *testing.T) {
	client, calls := stub(t, 0)
	list := filepath.Join(t.TempDir(), "hits.csv")
	if err := os.WriteFile(list, []byte("name,ip\na,198.51.100.1\nb,198.51.100.9\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := newModel(context.Background(), client, "")
	press(m, "tab", list, "enter")
	if !strings.Contains(m.confirm, "Fetch 2 hosts for 1 credit(s)?") || calls.Load() != 0 {
		t.Fatalf("confirm = %q after %d calls", m.confirm, calls.Load())
	}
	press(m, "n")
	if calls.Load() != 0 || m.screen != screenStart {
		t.Error("declining must not fetch")
	}
	press(m, "enter", "y")
	if len(m.assets) != 1 || !strings.Contains(m.status, "1 addresses have no scanned services and were left out") {
		t.Errorf("assets = %d, status = %q", len(m.assets), m.status)
	}
}

func TestPickingFieldsChangesColumnsWithoutARequest(t *testing.T) {
	client, calls := stub(t, 0)
	m := loaded(t, client)
	before := calls.Load()
	press(m, "f", "ctrl+x")
	for _, r := range "services banner" {
		if r == ' ' {
			press(m, "space")
			continue
		}
		press(m, string(r))
	}
	if len(m.fields) != 0 || m.filter.Value() != "services banner" {
		t.Fatalf("typing chose %v; filter = %q", m.fields, m.filter.Value())
	}
	if m.choices[0] != "host.services.banner" {
		t.Errorf("first choice = %s, want the field this record has", m.choices[0])
	}
	for m.choices[m.choice] != "host.services.banner" {
		press(m, "down")
	}
	press(m, "tab", "enter")
	if len(m.fields) != 1 || m.fields[0] != "host.services.banner" || calls.Load() != before {
		t.Fatalf("fields = %v, calls = %d", m.fields, calls.Load()-before)
	}
	v := m.View()
	if !strings.Contains(v, "banner line") || strings.Contains(v, "\x1b[2J") {
		t.Errorf("hostile text must be shown without its control characters: %q", v)
	}
	press(m, "n")
	if len(m.fields) != 1 {
		t.Error("new results must keep the chosen fields")
	}
}

func TestDetailFiltersAndAddsColumns(t *testing.T) {
	client, _ := stub(t, 0)
	m := loaded(t, client)
	press(m, "enter")
	if v := m.View(); !strings.Contains(v, "services [1/1] 22") || !strings.Contains(v, "198.51.100.1 · 1 of 2") {
		t.Errorf("view:\n%s", v)
	}
	press(m, "right", "/", "banner", "enter", "space")
	if m.row != 1 || m.fields[len(m.fields)-1] != "host.services.banner" {
		t.Errorf("row = %d, fields = %v, lines = %+v", m.row, m.fields, m.lines)
	}
	press(m, "esc")
	if m.screen != screenResults {
		t.Error("esc must go back")
	}
}

func exportTo(m *model, path string, keys ...string) {
	press(m, "e")
	m.path.SetValue(path)
	press(m, append(keys, "enter")...)
}

func TestExportChosenFieldsOfEverythingMatching(t *testing.T) {
	client, _ := stub(t, 0)
	m := loaded(t, client)
	m.fields = []string{"host.ip", "host.services.port"}
	path := filepath.Join(t.TempDir(), "out.ndjson")
	exportTo(m, path, "tab", "right", "right", "right", "tab", "tab", "space")
	if !strings.Contains(m.confirm, "about 1 more pages for about 1 credits") {
		t.Fatalf("confirm = %q", m.confirm)
	}
	press(m, "y")
	want := "host.ip,host.services.port\n198.51.100.1,22\n198.51.100.2,22\n198.51.100.3,22\n"
	got, err := os.ReadFile(strings.TrimSuffix(path, "ndjson") + "csv")
	if err != nil || string(got) != want {
		t.Errorf("err = %v, file = %q, status = %q", err, got, m.status)
	}
}

func TestFailedExportKeepsTheOldFileAndTheNewRecords(t *testing.T) {
	client, _ := stub(t, 2)
	m := loaded(t, client)
	path := filepath.Join(t.TempDir(), "out.ndjson")
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	exportTo(m, path, "tab", "tab", "tab", "space")
	if !strings.Contains(m.confirm, "Overwrite") {
		t.Fatalf("confirm = %q", m.confirm)
	}
	press(m, "y")
	old, _ := os.ReadFile(path)
	parts, _ := filepath.Glob(path + ".*.part")
	if len(parts) != 1 {
		t.Fatalf("partial files = %v", parts)
	}
	part, _ := os.ReadFile(parts[0])
	if string(old) != "old" || strings.Count(string(part), "\n") != 2 || !m.failed || !strings.Contains(m.status, ".part") {
		t.Errorf("old = %q, part = %q, status = %q", old, part, m.status)
	}
}

func TestCancelIgnoresTheLateAnswer(t *testing.T) {
	client, _ := stub(t, 0)
	m := newModel(context.Background(), client, "")
	cmd := m.fetch("x", "")
	press(m, "esc")
	settle(m, cmd)
	if m.busy != "" || len(m.assets) != 0 || m.status != "cancelled" {
		t.Errorf("busy = %q, assets = %d, status = %q", m.busy, len(m.assets), m.status)
	}
}

func TestEveryScreenFitsTheTerminal(t *testing.T) {
	client, _ := stub(t, 0)
	for _, size := range [][2]int{{40, 10}, {80, 24}, {200, 60}} {
		m := loaded(t, client)
		m.Update(tea.WindowSizeMsg{Width: size[0], Height: size[1]})
		for _, keys := range [][]string{{}, {"enter"}, {"esc", "f"}, {"esc", "e"}, {"esc", "/"}} {
			press(m, keys...)
			lines := strings.Split(m.View(), "\n")
			if len(lines) > size[1] {
				t.Errorf("%v screen %d: %d lines", size, m.screen, len(lines))
			}
			for _, l := range lines {
				if w := runewidth.StringWidth(l); w > size[0] {
					t.Errorf("%v screen %d: a line of %d cells: %q", size, m.screen, w, l)
				}
			}
		}
	}
}

func TestShortNamesStayDistinct(t *testing.T) {
	all := []string{"host.services.port", "web.port", "host.ip"}
	got := fmt.Sprint(shortName(all[0], all), " ", shortName(all[1], all), " ", shortName(all[2], all))
	if got != "services.port web.port ip" {
		t.Errorf("names = %s", got)
	}
}

func TestMoveStaysInBounds(t *testing.T) {
	for _, tc := range []struct {
		key             string
		at, count, want int
	}{
		{"up", 0, 5, 0}, {"down", 4, 5, 4}, {"down", 1, 5, 2}, {"k", 3, 5, 2}, {"pgdown", 1, 50, 11}, {"pgup", 5, 50, 0},
		{"end", 0, 5, 4}, {"home", 3, 5, 0}, {"x", 3, 5, 3}, {"down", 0, 0, 0},
	} {
		if got := move(tc.key, tc.at, tc.count, 10); got != tc.want {
			t.Errorf("move(%s, %d of %d) = %d, want %d", tc.key, tc.at, tc.count, got, tc.want)
		}
	}
}

func TestStartScreenRejectsWhatItCannotUse(t *testing.T) {
	client, calls := stub(t, 0)
	m := newModel(context.Background(), client, "")
	for _, step := range []struct {
		keys []string
		want string
	}{
		{[]string{"enter"}, "nothing entered"},
		{[]string{"tab", "/nonexistent/list", "enter"}, "opening"},
		{[]string{"tab", "not-an-address", "enter"}, "neither an IP address"},
	} {
		press(m, step.keys...)
		if !m.failed || !strings.Contains(m.status, step.want) {
			t.Errorf("%v: status = %q, want %q", step.keys, m.status, step.want)
		}
	}
	press(m, "up", "up")
	if m.source != sourceQuery || calls.Load() != 0 {
		t.Errorf("source = %d, calls = %d", m.source, calls.Load())
	}
}

func TestTypedAddressesReportSkippedEntries(t *testing.T) {
	client, _ := stub(t, 0)
	m := newModel(context.Background(), client, "")
	press(m, "tab", "tab", "198.51.100.1, bogus", "enter")
	if !strings.Contains(m.confirm, "Fetch 1 hosts for 1 credit(s)? (1 entries skipped") {
		t.Fatalf("confirm = %q", m.confirm)
	}
	press(m, "y")
	if v := m.View(); !strings.Contains(v, "1 imported hosts") {
		t.Errorf("view:\n%s", v)
	}
	press(m, "e")
	if strings.Contains(m.View(), "from a shell") {
		t.Error("an import has no equivalent query to show")
	}
}

func TestCancelledImportKeepsWhatWasPaidFor(t *testing.T) {
	client, _ := stub(t, 0)
	m := loaded(t, client)
	m.launch("Fetching", nil)
	press(m, "esc")
	if m.busy == "" {
		t.Fatal("an import must be allowed to report what it fetched")
	}
	m.Update(pageMsg{seq: m.seq, assets: m.assets[:1], err: context.Canceled})
	if len(m.assets) != 1 || !strings.Contains(m.status, "stopped early (cancelled)") {
		t.Errorf("assets = %d, status = %q", len(m.assets), m.status)
	}

	m.launch("Fetching", nil)
	m.Update(pageMsg{seq: m.seq, err: context.Canceled})
	if m.failed || m.status != "cancelled" {
		t.Errorf("status = %q", m.status)
	}
}

func TestResultsNavigation(t *testing.T) {
	client, _ := stub(t, 0)
	m := loaded(t, client)
	press(m, "down", "right", "right", "left")
	if m.row != 1 || m.shift != 1 {
		t.Errorf("row = %d, shift = %d", m.row, m.shift)
	}
	if strings.Contains(strings.SplitN(m.View(), "\n", 4)[2], "ip ") {
		t.Error("the first column should have scrolled away")
	}
	press(m, "/")
	if m.screen != screenStart || !strings.Contains(m.View(), "esc back to results") {
		t.Error("/ must open the start screen")
	}
	press(m, "esc")
	if m.screen != screenResults {
		t.Error("esc must return to the results")
	}
}

func TestClearingEveryField(t *testing.T) {
	client, _ := stub(t, 0)
	m := loaded(t, client)
	press(m, "f", "ctrl+x", "enter")
	if !strings.Contains(m.View(), "No fields chosen") {
		t.Errorf("view:\n%s", m.View())
	}
	exportTo(m, filepath.Join(t.TempDir(), "x"))
	if !m.failed || !strings.Contains(m.status, "no fields chosen") {
		t.Errorf("status = %q", m.status)
	}
	press(m, "esc", "f", "zzzz")
	if !strings.Contains(m.View(), "No field contains that") {
		t.Errorf("view:\n%s", m.View())
	}
}

func TestToggleRemovesAChosenField(t *testing.T) {
	m := &model{fields: []string{"a", "b"}}
	m.toggle("a")
	if len(m.fields) != 1 || m.fields[0] != "b" {
		t.Errorf("fields = %v", m.fields)
	}
}

func TestDetailWithNoMatchingLine(t *testing.T) {
	client, _ := stub(t, 0)
	m := loaded(t, client)
	press(m, "enter", "/", "zzzz", "enter", "space", "down")
	if !strings.Contains(m.View(), "Nothing in this record matches") {
		t.Errorf("view:\n%s", m.View())
	}
	press(m, "left")
	if m.row != 0 {
		t.Errorf("row = %d", m.row)
	}
}

func TestExportFormOptions(t *testing.T) {
	client, _ := stub(t, 0)
	m := loaded(t, client)
	press(m, "e", "tab", "left")
	if !strings.Contains(m.View(), "host.ip  host.autonomous_system.name") {
		t.Errorf("the form must name the fields it exports:\n%s", m.View())
	}
	if got := m.path.Value(); got != "censys-export.csv" {
		t.Errorf("path = %q; the extension follows the format", got)
	}
	press(m, "tab", "space")
	v := m.View()
	if !strings.Contains(v, "complete records (summary columns only: csv is flat)") || !strings.Contains(v, "--full --format csv") {
		t.Errorf("view:\n%s", v)
	}
	press(m, "tab", "space")
	if v := m.View(); !strings.Contains(v, "everything matching (3, about 1 more credits)") || !strings.Contains(v, "--pages 0") {
		t.Errorf("view:\n%s", v)
	}
	press(m, "up", "up", "up", "x")
	if !strings.HasSuffix(m.path.Value(), "x") {
		t.Error("the file name must accept typing")
	}
	press(m, "esc")
	if m.screen != screenResults {
		t.Error("esc must close the form")
	}
}

func TestExportRefusesABadDestination(t *testing.T) {
	client, _ := stub(t, 0)
	m := loaded(t, client)
	for path, want := range map[string]string{
		"": "enter a file", t.TempDir(): "not a regular file", "/nonexistent/dir/x": "export failed",
	} {
		m.screen = screenResults
		exportTo(m, path)
		if !m.failed || !strings.Contains(m.status, want) {
			t.Errorf("%q: status = %q, want %q", path, m.status, want)
		}
	}
}

func TestCompleteExport(t *testing.T) {
	client, _ := stub(t, 0)
	m := loaded(t, client)
	path := filepath.Join(t.TempDir(), "full.ndjson")
	exportTo(m, path, "tab", "tab", "space")
	data, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(data), `"banner"`) || strings.Count(string(data), "\n") != 2 {
		t.Errorf("err = %v, file = %s", err, data)
	}
	if left, _ := filepath.Glob(path + ".*"); len(left) != 0 {
		t.Errorf("temporary files left behind: %v", left)
	}
}

func TestCancelledExportIsReported(t *testing.T) {
	client, _ := stub(t, 0)
	m := loaded(t, client)
	press(m, "e")
	m.launch("Exporting", nil)
	press(m, "ctrl+c")
	if m.busy == "" {
		t.Fatal("the export has yet to report")
	}
	m.Update(exportMsg{seq: m.seq, err: partialError{err: context.Canceled, count: 7, path: "x.part"}})
	if m.status != "stopped (cancelled); 7 records are in x.part" {
		t.Errorf("status = %q", m.status)
	}
}

func TestPagesLeft(t *testing.T) {
	m := &model{results: results{total: 250, next: "t"}}
	if got := m.pagesLeft(); got != 3 {
		t.Errorf("pagesLeft = %d, want 3", got)
	}
	m.total = 0 // the count is an estimate; a token still means one more page
	if got := m.pagesLeft(); got != 1 {
		t.Errorf("pagesLeft = %d, want 1", got)
	}
	m.next = ""
	if got := m.pagesLeft(); got != 0 {
		t.Errorf("pagesLeft = %d, want 0", got)
	}
}

func TestExpandHome(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	for in, want := range map[string]string{
		"~/x.csv": filepath.Join(home, "x.csv"), "~": home, "a.csv\n": "a.csv", "~bob/x": "~bob/x",
	} {
		if got := expandHome(in); got != want {
			t.Errorf("expandHome(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestShellQuote(t *testing.T) {
	if got := shellQuote(`a'b $(x)`); got != `'a'\''b $(x)'` {
		t.Errorf("shellQuote = %s", got)
	}
}

func TestBusyStatusShowsProgress(t *testing.T) {
	m := newModel(context.Background(), nil, "")
	m.launch("Fetching", nil)
	m.done.Store(42)
	if v := m.View(); !strings.Contains(v, "Fetching… 42 records") {
		t.Errorf("view:\n%s", v)
	}
	if _, cmd := m.Update(tickMsg{m.seq}); cmd == nil {
		t.Error("a running job keeps the clock going")
	}
	if _, cmd := m.Update(tickMsg{m.seq - 1}); cmd != nil {
		t.Error("the clock of an earlier job must stop")
	}
}

// The whole program, driven through its input the way a terminal would.
func TestRunQueriesAndQuits(t *testing.T) {
	client, calls := stub(t, 0)
	in, keys := io.Pipe()
	var screen syncBuffer
	done := make(chan error, 1)
	go func() { done <- Run(context.Background(), client, in, &screen, "host.ip: *") }()

	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(screen.String(), "198.51.100.2") {
		if time.Now().After(deadline) {
			t.Fatalf("no results on screen: %q", screen.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	_, _ = keys.Write([]byte("q"))
	select {
	case err := <-done:
		if err != nil || calls.Load() != 1 {
			t.Errorf("Run = %v after %d calls", err, calls.Load())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("q did not quit")
	}
}

func TestRunStopsWithItsContext(t *testing.T) {
	client, _ := stub(t, 0)
	ctx, cancel := context.WithCancel(context.Background())
	in, _ := io.Pipe()
	done := make(chan error, 1)
	go func() { done <- Run(ctx, client, in, io.Discard, "") }()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("Run = %v, want cancellation", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run ignored its context")
	}
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestPivotAndBack(t *testing.T) {
	client, _ := stub(t, 0)
	m := loaded(t, client)
	press(m, "down", "enter", "/", "country", "enter", "p")
	if got := *queries.Load(); got != `host.location.country="Poland"` {
		t.Errorf("query = %s", got)
	}
	if m.screen != screenResults || m.query != *queries.Load() || m.row != 0 {
		t.Errorf("screen = %v, query = %q, row = %d", m.screen, m.query, m.row)
	}
	press(m, "/")
	if m.inputs[sourceQuery].Value() != m.query {
		t.Error("the pivot query must be there to refine")
	}
	press(m, "esc", "b")
	if m.query != "host.ip: *" || m.row != 1 {
		t.Errorf("back gave %q at row %d", m.query, m.row)
	}
	press(m, "b")
	if m.status != "nothing to go back to" {
		t.Errorf("status = %q", m.status)
	}
}

func TestPivotNeedsAValue(t *testing.T) {
	client, calls := stub(t, 0)
	m := loaded(t, client)
	press(m, "enter", "down", "p") // the heading of an object
	if calls.Load() != 1 || !strings.Contains(m.status, "a line with a value") {
		t.Errorf("calls = %d, status = %q, line = %+v", calls.Load(), m.status, m.lines[m.line])
	}
}

func TestReportThenNarrow(t *testing.T) {
	client, _ := stub(t, 0)
	m := loaded(t, client)
	press(m, "r", "country", "enter")
	v := m.View()
	if m.screen != screenReport || !strings.Contains(v, "75.0%") || !strings.Contains(v, "Spain") {
		t.Fatalf("screen = %v, status = %q, view:\n%s", m.screen, m.status, v)
	}
	for _, l := range strings.Split(v, "\n") {
		if runewidth.StringWidth(l) > m.width {
			t.Errorf("too wide: %q", l)
		}
	}
	press(m, "down", "enter")
	if got := *queries.Load(); got != `(host.ip: *) and host.location.country="Spain"` {
		t.Errorf("query = %s", got)
	}
	press(m, "r", "country", "enter", "p")
	if got := *queries.Load(); got != `host.location.country="Poland"` {
		t.Errorf("query = %s", got)
	}
	press(m, "r", "esc")
	if m.screen != screenResults {
		t.Error("esc must leave the picker")
	}
}

func TestReportNeedsAQuery(t *testing.T) {
	client, _ := stub(t, 0)
	m := loaded(t, client)
	m.query = ""
	press(m, "r")
	if m.screen != screenResults || !strings.Contains(m.status, "imported") {
		t.Errorf("screen = %v, status = %q", m.screen, m.status)
	}
}

func TestReportProblemsKeepTheResults(t *testing.T) {
	m := &model{screen: screenResults}
	m.reported(reportMsg{err: errors.New("refused")})
	if !m.failed || m.screen != screenResults {
		t.Errorf("status = %q", m.status)
	}
	m.reported(reportMsg{field: "host.ip"})
	if m.failed || !strings.Contains(m.status, "no values") {
		t.Errorf("status = %q", m.status)
	}
}

func TestNoResultsKeepsTheScreen(t *testing.T) {
	client, _ := stub(t, 0)
	m := loaded(t, client)
	m.launch(labelSearch, nil)
	m.Update(pageMsg{seq: m.seq, query: "nothing"})
	if len(m.assets) != 2 || m.query != "host.ip: *" || m.status != "no results" {
		t.Errorf("assets = %d, query = %q, status = %q", len(m.assets), m.query, m.status)
	}
}

func TestTrailIsBounded(t *testing.T) {
	client, _ := stub(t, 0)
	m := loaded(t, client)
	for range maxTrail + 5 {
		m.receive(pageMsg{query: "x", assets: m.assets})
	}
	if len(m.trail) != maxTrail {
		t.Errorf("trail = %d, want %d", len(m.trail), maxTrail)
	}
}
