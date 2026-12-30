// Package tui is the full-screen explorer: run a query or import a list of
// addresses, choose which fields to see, read complete records, and export.
//
// It always fetches complete records. A page of them costs the same as a page
// of summaries, and it makes changing the visible fields instant and free.
package tui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/censys/censys-sdk-go/models/components"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/mar0ls/censys_go/internal/censysx"
	"github.com/mar0ls/censys_go/internal/hunt"
	"github.com/mar0ls/censys_go/internal/render"
)

// screen identifies what is on display.
type screen int

const (
	screenStart screen = iota
	screenResults
	screenFields
	screenDetail
	screenExport
	screenReport
)

// reportBuckets is how many values a report lists, and maxTrail how many earlier
// results are kept to go back to.
const (
	reportBuckets = 100
	maxTrail      = 20
)

// results is one set of records, with what is needed to load more of it.
type results struct {
	query  string // "" when the records were imported
	assets []render.Asset
	next   string
	total  float64
	row    int
}

// Sources on the start screen.
const (
	sourceQuery = iota
	sourceFile
	sourceAddresses
	sourceCount
)

// Labels of the jobs that cancelling abandons outright.
const (
	labelSearch = "Searching"
	labelReport = "Counting"
)

// Rows of the export form.
const (
	exportPath = iota
	exportFormat
	exportContent
	exportScope
	exportRows
)

// defaultFields are the columns shown for each kind until the operator picks.
var defaultFields = map[string][]string{
	"host": {"host.ip", "host.autonomous_system.name", "host.location.country", "host.location.country_code", "host.services.port", "host.services.software.product"},
	"cert": {"cert.fingerprint_sha256", "cert.names", "cert.parsed.subject.country", "cert.parsed.issuer.common_name", "cert.parsed.validity_period.not_after"},
	"web":  {"web.hostname", "web.port", "web.software.product", "web.scan_time"},
}

// model is the state of the explorer, in Bubble Tea's sense. Every change happens
// in Update; background jobs only send messages.
type model struct {
	ctx    context.Context
	client *censysx.Client
	width  int
	height int
	screen screen

	source int
	inputs [sourceCount]textinput.Model

	results
	trail []results // earlier results, latest last

	reporting   bool // the field picker is choosing what to report on
	reportField string
	buckets     []components.SearchAggregateResponseBucket
	reportTotal int64
	bucket      int

	fields []string
	picked bool // the operator chose fields, so new results keep them
	shift  int  // first visible column

	filter   textinput.Model // of the field picker or the record view
	typing   bool            // the filter has the keyboard, in the record view
	choices  []string
	choice   int
	lines    []render.Line
	line     int
	exportAt int
	path     textinput.Model
	format   int
	full     bool
	all      bool

	busy       string
	seq        int // identifies the running job, so a cancelled one is ignored
	cancel     context.CancelFunc
	done       *atomic.Int64
	balance    *int64 // credits left, nil until known
	balanceSeq int

	confirm string
	accept  func(*model) tea.Cmd
	status  string
	failed  bool
}

// newModel prepares the start screen, with query filled in.
func newModel(ctx context.Context, client *censysx.Client, query string) *model {
	m := &model{ctx: ctx, client: client, width: 80, height: 24, done: &atomic.Int64{}}
	for i, hint := range []string{
		`host.services.port=22 and host.location.country="Poland"`,
		"targets.txt, hits.csv or export.ndjson",
		"198.51.100.7 203.0.113.0/28",
	} {
		m.inputs[i] = newInput(hint)
	}
	m.inputs[sourceQuery].SetValue(query)
	m.inputs[sourceQuery].Focus()
	m.filter = newInput("type to filter")
	m.path = newInput("file to write")
	m.path.SetValue("censys-export.ndjson")
	return m
}

// newInput builds a text field without a prompt.
func newInput(placeholder string) textinput.Model {
	in := textinput.New()
	in.Prompt, in.Placeholder = "", placeholder
	return in
}

// Run shows the explorer until the operator leaves. A non-empty query is run
// straight away.
func Run(ctx context.Context, client *censysx.Client, in io.Reader, out io.Writer, query string) error {
	m := newModel(ctx, client, query)
	_, err := tea.NewProgram(m, tea.WithContext(ctx), tea.WithInput(in), tea.WithOutput(out), tea.WithAltScreen()).Run()
	if m.cancel != nil {
		m.cancel()
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

// Messages sent by background jobs. Each carries the number of its job.
type (
	pageMsg struct {
		seq     int
		assets  []render.Asset
		next    string
		total   float64
		missing int
		// searched tells why an address is missing: a search leaves out those
		// without scanned services, a lookup those Censys does not know.
		searched bool
		more     bool // a further page of the same query
		query    string
		err      error
	}
	balanceMsg struct {
		seq     int
		credits int64
		err     error
	}
	exportMsg struct {
		seq  int
		path string
		err  error
	}
	reportMsg struct {
		seq     int
		field   string
		buckets []components.SearchAggregateResponseBucket
		total   int64
		err     error
	}
	tickMsg struct{ seq int }
)

// balanceDelay is how long after a job the balance is read again: charges take
// a few seconds to appear in it. Tests set it to zero.
var balanceDelay = 8 * time.Second

// readBalance fetches the credits left, which is free, once delay has passed.
func (m *model) readBalance(delay time.Duration) tea.Cmd {
	ctx, client := m.ctx, m.client
	m.balanceSeq++
	seq := m.balanceSeq
	return tea.Tick(delay, func(time.Time) tea.Msg {
		b, err := client.Balance(ctx)
		if err != nil {
			return balanceMsg{seq: seq, err: err}
		}
		return balanceMsg{seq: seq, credits: b.Credits}
	})
}

// Init runs the query given on the command line, if any.
func (m *model) Init() tea.Cmd {
	cmds := []tea.Cmd{textinput.Blink, m.readBalance(0)}
	if m.inputs[sourceQuery].Value() != "" {
		cmds = append(cmds, m.start())
	}
	return tea.Batch(cmds...)
}

// say shows a message on the status line.
func (m *model) say(format string, args ...any) {
	m.status, m.failed = fmt.Sprintf(format, args...), false
}

// fail shows an error on the status line.
func (m *model) fail(format string, args ...any) {
	m.status, m.failed = fmt.Sprintf(format, args...), true
}

// launch runs job in the background under a context that Esc can cancel.
func (m *model) launch(label string, job func(ctx context.Context, seq int) tea.Msg) tea.Cmd {
	ctx, cancel := context.WithCancel(m.ctx)
	m.seq++
	m.busy, m.cancel, m.status = label, cancel, ""
	m.done.Store(0)
	seq := m.seq
	return tea.Batch(func() tea.Msg { return job(ctx, seq) }, tick(seq))
}

// tick schedules a redraw, so the progress count moves while a job runs.
func tick(seq int) tea.Cmd {
	return tea.Tick(200*time.Millisecond, func(time.Time) tea.Msg { return tickMsg{seq} })
}

// idle ends the running job and releases its context.
func (m *model) idle() {
	if m.cancel != nil {
		m.cancel()
	}
	m.busy, m.cancel = "", nil
}

// Update handles one event.
func (m *model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		return m, nil
	case tickMsg:
		if m.busy != "" && msg.seq == m.seq {
			return m, tick(msg.seq)
		}
		return m, nil
	case pageMsg:
		if msg.seq == m.seq && m.busy != "" {
			m.idle()
			m.receive(msg)
			return m, m.readBalance(balanceDelay)
		}
		return m, nil
	case reportMsg:
		if msg.seq == m.seq && m.busy != "" {
			m.idle()
			m.reported(msg)
			return m, m.readBalance(balanceDelay)
		}
		return m, nil
	case balanceMsg:
		// Without a balance the title simply does not show one. A newer reading
		// on its way makes this one out of date.
		if msg.seq == m.balanceSeq && msg.err == nil {
			m.balance = &msg.credits
		}
		return m, nil
	case exportMsg:
		if msg.seq == m.seq && m.busy != "" {
			m.idle()
			m.exported(msg)
			return m, m.readBalance(balanceDelay)
		}
		return m, nil
	case tea.KeyMsg:
		return m, m.key(msg)
	}
	return m, m.forward(msg)
}

// forward hands a message to whichever text field has the keyboard.
func (m *model) forward(msg tea.Msg) tea.Cmd {
	var cmd tea.Cmd
	switch {
	case m.screen == screenStart:
		m.inputs[m.source], cmd = m.inputs[m.source].Update(msg)
	case m.screen == screenFields, m.screen == screenDetail && m.typing:
		m.filter, cmd = m.filter.Update(msg)
	case m.screen == screenExport && m.exportAt == exportPath:
		m.path, cmd = m.path.Update(msg)
	}
	return cmd
}

// key handles a key press: a running job and an open question take precedence
// over the screen.
func (m *model) key(msg tea.KeyMsg) tea.Cmd {
	key := msg.String()
	if m.busy != "" {
		if key == "esc" || key == "ctrl+c" {
			// An export or an import stops through its context and then reports
			// what it has, which was paid for. One page of a query is all or
			// nothing, so there is no answer to wait for.
			if m.busy != labelSearch && m.busy != labelReport {
				m.cancel()
				return nil
			}
			m.idle()
			m.say("cancelled")
			return m.readBalance(balanceDelay)
		}
		return nil
	}
	if key == "ctrl+c" {
		return tea.Quit
	}
	if m.confirm != "" {
		accept := m.accept
		m.confirm, m.accept = "", nil
		if key == "y" || key == "Y" {
			return accept(m)
		}
		m.say("cancelled")
		return nil
	}

	switch m.screen {
	case screenStart:
		return m.startKey(key, msg)
	case screenResults:
		return m.resultsKey(key)
	case screenFields:
		return m.fieldsKey(key, msg)
	case screenDetail:
		return m.detailKey(key, msg)
	case screenReport:
		return m.reportKey(key)
	default:
		return m.exportKey(key, msg)
	}
}

// ask puts a yes/no question on the status line; accept runs on yes.
func (m *model) ask(question string, accept func(*model) tea.Cmd) {
	m.confirm, m.accept = question, accept
}

// ── start screen ─────────────────────────────────────────────────────────────

// startKey handles the start screen.
func (m *model) startKey(key string, msg tea.KeyMsg) tea.Cmd {
	switch key {
	case "esc":
		if len(m.assets) > 0 {
			m.screen = screenResults
			return nil
		}
		return tea.Quit
	case "tab", "down", "shift+tab", "up":
		step := 1
		if key == "shift+tab" || key == "up" {
			step = sourceCount - 1
		}
		m.inputs[m.source].Blur()
		m.source = (m.source + step) % sourceCount
		return m.inputs[m.source].Focus()
	case "enter":
		return m.start()
	}
	return m.forward(msg)
}

// start acts on what was entered: it runs a query, or reads addresses and asks
// before spending credits on them.
func (m *model) start() tea.Cmd {
	value := strings.TrimSpace(m.inputs[m.source].Value())
	if value == "" {
		m.fail("nothing entered")
		return nil
	}
	if m.source == sourceQuery {
		return m.fetch(value, "")
	}

	var (
		targets []string
		errs    []error
	)
	if m.source == sourceFile {
		targets, errs = hunt.ReadTargetsFile(expandHome(value))
	} else {
		targets, errs = hunt.ParseTargets(strings.FieldsFunc(value, func(r rune) bool { return r == ' ' || r == ',' || r == ';' }))
	}
	if len(targets) == 0 {
		reason := "no addresses found"
		if len(errs) > 0 {
			reason = errs[0].Error()
		}
		m.fail("%s", reason)
		return nil
	}
	skipped := ""
	if len(errs) > 0 {
		skipped = fmt.Sprintf(" (%d entries skipped, first: %v)", len(errs), errs[0])
	}
	m.ask(fmt.Sprintf("Fetch %d hosts for %d credit(s)?%s", len(targets), m.client.HostsCost(len(targets), censysx.HostLookup{}), skipped),
		func(m *model) tea.Cmd { return m.lookUp(targets) })
	return nil
}

// fetch reads one page of a query; token is "" for the first.
func (m *model) fetch(query, token string) tea.Cmd {
	client := m.client
	return m.launch(labelSearch, func(ctx context.Context, seq int) tea.Msg {
		out := pageMsg{seq: seq, query: query, more: token != ""}
		page, err := client.Search(ctx, censysx.SearchParams{Query: query, AllFields: true}, token)
		if err != nil {
			out.err = err
			return out
		}
		out.next, out.total = page.NextPageToken, page.TotalHits
		out.assets, out.err = toAssets(page.Hits)
		return out
	})
}

// lookUp fetches imported addresses.
func (m *model) lookUp(targets []string) tea.Cmd {
	client, done := m.client, m.done
	return m.launch("Fetching", func(ctx context.Context, seq int) tea.Msg {
		out := pageMsg{seq: seq, searched: client.SearchesHosts(len(targets), nil)}
		var hits []components.SearchQueryHit
		_, missing, err := client.FindHosts(ctx, targets, censysx.HostLookup{}, func(h components.Host) error {
			hits = append(hits, render.HostHit(h))
			done.Add(1)
			return nil
		})
		assets, convErr := toAssets(hits)
		out.assets, out.missing, out.total = assets, missing, float64(len(assets))
		out.err = errors.Join(err, convErr)
		return out
	})
}

// toAssets converts hits, leaving out kinds this version does not know.
func toAssets(hits []components.SearchQueryHit) ([]render.Asset, error) {
	out := make([]render.Asset, 0, len(hits))
	for _, hit := range hits {
		a, known, err := render.NewAsset(hit)
		if err != nil {
			return out, err
		}
		if known {
			out = append(out, a)
		}
	}
	return out, nil
}

// receive takes over the records a job fetched. New results put the previous ones
// on the trail.
func (m *model) receive(msg pageMsg) {
	if msg.err != nil && len(msg.assets) == 0 {
		if errors.Is(msg.err, context.Canceled) {
			m.say("cancelled")
			return
		}
		m.fail("%s", strings.ReplaceAll(censysx.Describe(msg.err), "\n", " "))
		return
	}
	if len(msg.assets) == 0 && !msg.more {
		m.say("no results") // and whatever was on screen stays
		return
	}
	if msg.more {
		m.assets = append(m.assets, msg.assets...)
		m.next, m.total = msg.next, msg.total
	} else {
		if len(m.assets) > 0 {
			m.trail = append(m.trail, m.results)
			if len(m.trail) > maxTrail {
				m.trail = slices.Delete(m.trail, 0, 1)
			}
		}
		m.results, m.shift = results{query: msg.query, assets: msg.assets, next: msg.next, total: msg.total}, 0
	}
	m.show()
	switch {
	case msg.err != nil:
		m.fail("stopped early (%s); showing what was fetched", reason(msg.err))
	case msg.missing > 0 && msg.searched:
		m.say("%d addresses have no scanned services and were left out", msg.missing)
	case msg.missing > 0:
		m.say("%d addresses are not present in Censys", msg.missing)
	}
}

// show puts the current results on screen. The query goes back into its input,
// ready to be refined.
func (m *model) show() {
	m.screen = screenResults
	if m.query != "" {
		m.inputs[sourceQuery].SetValue(m.query)
	}
	if !m.picked {
		m.fields = m.fields[:0:0]
		for _, kind := range []string{"host", "cert", "web"} {
			if slices.ContainsFunc(m.assets, func(a render.Asset) bool { return a.Kind == kind }) {
				m.fields = append(m.fields, defaultFields[kind]...)
			}
		}
	}
}

// back returns to the results before the current ones.
func (m *model) back() {
	if len(m.trail) == 0 {
		m.say("nothing to go back to")
		return
	}
	last := len(m.trail) - 1
	m.results = m.trail[last]
	m.trail = slices.Delete(m.trail, last, last+1) // clears the element, so read it first
	m.show()
}

// ── results ──────────────────────────────────────────────────────────────────

// resultsKey handles the table of results.
func (m *model) resultsKey(key string) tea.Cmd {
	page := m.bodyHeight() - 1
	switch key {
	case "q":
		return tea.Quit
	case "esc", "/", "s":
		m.screen = screenStart
	case "left", "h":
		m.shift = max(m.shift-1, 0)
	case "right", "l":
		m.shift = max(min(m.shift+1, len(m.fields)-1), 0)
	case "enter", "v":
		m.openDetail()
	case "b", "backspace":
		m.back()
	case "f", "r":
		if len(m.assets) == 0 {
			return nil
		}
		if key == "r" && m.query == "" {
			m.say("a report counts over a query; these records were imported")
			return nil
		}
		m.reporting = key == "r"
		m.screen, m.choice = screenFields, 0
		m.filter.SetValue("")
		m.refilter()
		return m.filter.Focus()
	case "e":
		m.screen, m.exportAt = screenExport, exportPath
		return m.path.Focus()
	case "n":
		if m.next == "" {
			m.say("no more pages")
			return nil
		}
		return m.fetch(m.query, m.next)
	default:
		m.row = move(key, m.row, len(m.assets), page)
	}
	return nil
}

// move applies a navigation key to a cursor over count items.
func move(key string, at, count, page int) int {
	switch key {
	case "up", "k":
		at--
	case "down", "j":
		at++
	case "pgup", "ctrl+b":
		at -= page
	case "pgdown", "ctrl+f", " ":
		at += page
	case "home", "g":
		at = 0
	case "end", "G":
		at = count - 1
	}
	return max(min(at, count-1), 0)
}

// ── field picker ─────────────────────────────────────────────────────────────

// refilter lists the fields matching every word typed. With nothing typed the
// chosen fields come first, so the current selection is what one sees. Then
// come the fields the current record has a value for, which are the ones worth
// looking at. Only the kinds of asset in the results are listed.
func (m *model) refilter() {
	words := strings.Fields(strings.ToLower(m.filter.Value()))
	m.choices = m.choices[:0:0]
	if len(words) == 0 {
		m.choices = append(m.choices, m.fields...)
	}
	kinds := map[string]bool{}
	for _, a := range m.assets {
		kinds[a.Kind] = true
	}
	var empty []string
	for _, field := range censysx.Fields() {
		if kind, _, _ := strings.Cut(field, "."); !kinds[kind] {
			continue
		}
		if len(words) == 0 && slices.Contains(m.fields, field) {
			continue
		}
		if !slices.ContainsFunc(words, func(w string) bool { return !strings.Contains(field, w) }) {
			if len(m.assets[m.row].Values(field)) > 0 {
				m.choices = append(m.choices, field)
			} else {
				empty = append(empty, field)
			}
		}
	}
	m.choices = append(m.choices, empty...)
	m.choice = max(min(m.choice, len(m.choices)-1), 0)
}

// toggle adds field to the columns or removes it.
func (m *model) toggle(field string) {
	m.picked = true
	if i := slices.Index(m.fields, field); i >= 0 {
		m.fields = slices.Delete(slices.Clone(m.fields), i, i+1)
	} else {
		m.fields = append(slices.Clone(m.fields), field)
	}
	m.shift = max(min(m.shift, len(m.fields)-1), 0)
}

// fieldsKey handles the field picker.
func (m *model) fieldsKey(key string, msg tea.KeyMsg) tea.Cmd {
	if m.reporting && (key == "tab" || key == "ctrl+x") {
		return nil
	}
	switch key {
	case "enter", "esc":
		m.filter.Blur()
		m.screen = screenResults
		if m.reporting {
			if key == "enter" && len(m.choices) > 0 {
				return m.report(m.choices[m.choice])
			}
			return nil
		}
		if len(m.fields) == 0 {
			m.say("no fields chosen: press f to pick some")
		}
		return nil
	case "tab": // not space, which separates the words of the filter
		if len(m.choices) > 0 {
			m.toggle(m.choices[m.choice])
			m.choice = min(m.choice+1, len(m.choices)-1)
		}
		return nil
	case "ctrl+x":
		m.fields, m.picked = nil, true
		m.refilter()
		return nil
	case "up", "down", "pgup", "pgdown":
		m.choice = move(key, m.choice, len(m.choices), m.bodyHeight()-2)
		return nil
	}
	before := m.filter.Value()
	cmd := m.forward(msg)
	if m.filter.Value() != before {
		m.choice = 0
		m.refilter()
	}
	return cmd
}

// ── complete record ──────────────────────────────────────────────────────────

// openDetail shows the complete record under the cursor.
func (m *model) openDetail() {
	if len(m.assets) == 0 {
		return
	}
	m.screen, m.typing = screenDetail, false
	m.filter.SetValue("")
	m.filter.Blur()
	m.line = 0
	m.relayout()
}

// relayout rebuilds the lines of the open record, applying the filter.
func (m *model) relayout() {
	all := m.assets[m.row].Lines()
	word := strings.ToLower(strings.TrimSpace(m.filter.Value()))
	m.lines = m.lines[:0:0]
	for _, l := range all {
		if word == "" || strings.Contains(l.Field, word) || strings.Contains(strings.ToLower(l.Label+" "+l.Value), word) {
			m.lines = append(m.lines, l)
		}
	}
	m.line = max(min(m.line, len(m.lines)-1), 0)
}

// detailKey handles the view of a complete record.
func (m *model) detailKey(key string, msg tea.KeyMsg) tea.Cmd {
	if m.typing {
		if key == "enter" || key == "esc" {
			m.typing = false
			m.filter.Blur()
			return nil
		}
		cmd := m.forward(msg)
		m.relayout()
		return cmd
	}
	switch key {
	case "q":
		return tea.Quit
	case "esc", "backspace":
		m.screen = screenResults
	case "/":
		m.typing = true
		return m.filter.Focus()
	case "p":
		return m.pivot()
	case "right", "n", "l", "left", "h":
		step := 1
		if key == "left" || key == "h" {
			step = -1
		}
		m.row = max(min(m.row+step, len(m.assets)-1), 0)
		m.relayout()
	case " ":
		if len(m.lines) > 0 {
			field := m.lines[m.line].Field
			m.toggle(field)
			if slices.Contains(m.fields, field) {
				m.say("%s added to the columns", field)
			} else {
				m.say("%s removed from the columns", field)
			}
		}
	default:
		m.line = move(key, m.line, len(m.lines), m.bodyHeight()-1)
	}
	return nil
}

// pivot searches for every asset sharing the value under the cursor.
func (m *model) pivot() tea.Cmd {
	if len(m.lines) == 0 || m.lines[m.line].Value == "" {
		m.say("move to a line with a value to pivot on it")
		return nil
	}
	l := m.lines[m.line]
	return m.fetch(match(l.Field, l.Value), "")
}

// match is the query for one exact value.
func match(field, value string) string { return fmt.Sprintf("%s=%q", field, value) }

// ── report ───────────────────────────────────────────────────────────────────

// report counts the values of field over everything the query matches.
func (m *model) report(field string) tea.Cmd {
	client, query := m.client, m.query
	return m.launch(labelReport, func(ctx context.Context, seq int) tea.Msg {
		out := reportMsg{seq: seq, field: field}
		res, err := client.Aggregate(ctx, query, field, reportBuckets)
		if err != nil {
			out.err = err
			return out
		}
		out.buckets, out.total = res.GetBuckets(), res.GetTotalCount()
		return out
	})
}

// reported shows a finished report.
func (m *model) reported(msg reportMsg) {
	switch {
	case msg.err != nil:
		m.fail("%s", reason(msg.err))
	case len(msg.buckets) == 0:
		m.say("no values of %s", msg.field)
	default:
		m.screen, m.bucket = screenReport, 0
		m.reportField, m.buckets, m.reportTotal = msg.field, msg.buckets, msg.total
	}
}

// reportKey handles a report.
func (m *model) reportKey(key string) tea.Cmd {
	switch key {
	case "q":
		return tea.Quit
	case "esc", "backspace":
		m.screen = screenResults
	case "enter":
		// Narrow the query to the value under the cursor.
		return m.fetch("("+m.query+") and "+match(m.reportField, m.buckets[m.bucket].Key), "")
	case "p":
		return m.fetch(match(m.reportField, m.buckets[m.bucket].Key), "")
	default:
		m.bucket = move(key, m.bucket, len(m.buckets), m.bodyHeight()-1)
	}
	return nil
}

// ── export ───────────────────────────────────────────────────────────────────

// exportKey handles the export form.
func (m *model) exportKey(key string, msg tea.KeyMsg) tea.Cmd {
	switch key {
	case "esc":
		m.path.Blur()
		m.screen = screenResults
		return nil
	case "tab", "down", "shift+tab", "up":
		step := 1
		if key == "shift+tab" || key == "up" {
			step = exportRows - 1
		}
		m.exportAt = (m.exportAt + step) % exportRows
		if m.exportAt == exportPath {
			return m.path.Focus()
		}
		m.path.Blur()
		return nil
	case "enter":
		return m.export()
	}
	if m.exportAt == exportPath {
		return m.forward(msg)
	}
	if key != "left" && key != "right" && key != " " {
		return nil
	}
	switch m.exportAt {
	case exportFormat:
		step := 1
		if key == "left" {
			step = len(render.Formats) - 1
		}
		old := "." + string(render.Formats[m.format])
		m.format = (m.format + step) % len(render.Formats)
		if path, ok := strings.CutSuffix(m.path.Value(), old); ok {
			m.path.SetValue(path + "." + string(render.Formats[m.format]))
		}
	case exportContent:
		m.full = !m.full
	case exportScope:
		m.all = !m.all && m.next != ""
	}
	return nil
}

// job describes the export the form currently asks for.
func (m *model) job() exportJob {
	j := exportJob{
		path: expandHome(m.path.Value()), format: render.Formats[m.format],
		assets: m.assets, client: m.client, query: m.query,
	}
	if !m.full {
		j.fields = m.fields
	}
	if m.exportAll() {
		j.token = m.next
	}
	return j
}

// exportAll reports whether pages not loaded yet are to be exported too.
func (m *model) exportAll() bool { return m.all && m.next != "" }

// pagesLeft estimates the pages, and so the credits, needed to finish a query.
func (m *model) pagesLeft() int {
	if m.next == "" {
		return 0
	}
	left := int(m.total) - len(m.assets)
	return max((left+censysx.MaxSearchPageSize-1)/censysx.MaxSearchPageSize, 1)
}

// export starts the export, asking first if it overwrites or costs anything.
func (m *model) export() tea.Cmd {
	j := m.job()
	if j.path == "" {
		m.fail("enter a file to write")
		return nil
	}
	if !m.full && len(m.fields) == 0 {
		m.fail("no fields chosen: pick some with f, or export complete records")
		return nil
	}

	var doubts []string
	if info, err := os.Stat(j.path); err == nil {
		if !info.Mode().IsRegular() {
			m.fail("%s is not a regular file", j.path)
			return nil
		}
		doubts = append(doubts, "Overwrite "+j.path+"?")
	}
	if j.token != "" {
		doubts = append(doubts, fmt.Sprintf("Fetch about %d more pages for about %d credits?", m.pagesLeft(), m.pagesLeft()))
	}
	run := func(m *model) tea.Cmd {
		done := m.done
		return m.launch("Exporting", func(ctx context.Context, seq int) tea.Msg {
			return exportMsg{seq: seq, path: j.path, err: j.run(ctx, done)}
		})
	}
	if len(doubts) > 0 {
		m.ask(strings.Join(doubts, " "), run)
		return nil
	}
	return run(m)
}

// exported reports how an export ended.
func (m *model) exported(msg exportMsg) {
	var partial partialError
	switch {
	case msg.err == nil:
		m.say("%d records written to %s", m.done.Load(), msg.path)
		m.path.Blur()
		m.screen = screenResults
	case errors.As(msg.err, &partial):
		m.fail("stopped (%s); %d records are in %s", reason(partial.err), partial.count, partial.path)
	default:
		m.fail("export failed: %s", reason(msg.err))
	}
}

// reason words an error for the status line.
func reason(err error) string {
	if errors.Is(err, context.Canceled) {
		return "cancelled"
	}
	return censysx.Explain(err)
}
