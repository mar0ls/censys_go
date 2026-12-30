package tui

import (
	"fmt"
	"slices"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/mattn/go-runewidth"

	"github.com/mar0ls/censys_go/internal/render"
)

var (
	titleStyle  = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.AdaptiveColor{Light: "25", Dark: "81"})
	headStyle   = lipgloss.NewStyle().Bold(true)
	cursorStyle = lipgloss.NewStyle().Reverse(true)
	faintStyle  = lipgloss.NewStyle().Faint(true)
	errorStyle  = lipgloss.NewStyle().Foreground(lipgloss.AdaptiveColor{Light: "160", Dark: "203"})
	askStyle    = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.AdaptiveColor{Light: "130", Dark: "214"})
)

const (
	maxColumn = 40 // width cap of one column, unless it is the only one
	chrome    = 5  // title, blank line, blank line, status, keys
)

// bodyHeight is the number of lines left for the screen's own content.
func (m *model) bodyHeight() int { return max(m.height-chrome, 3) }

// fit cuts or pads text to exactly width cells, dropping control characters.
func fit(s string, width int) string {
	if width <= 0 {
		return ""
	}
	return runewidth.FillRight(runewidth.Truncate(render.Printable(s), width, "…"), width)
}

// clip is fit without the padding.
func clip(s string, width int) string { return strings.TrimRight(fit(s, width), " ") }

// window returns the slice bounds that keep the cursor visible.
func window(at, count, height int) (from, to int) {
	from = max(min(at-height/2, count-height), 0)
	return from, min(from+height, count)
}

// View draws the current screen, always exactly as tall as the terminal.
func (m *model) View() string {
	var title, keys string
	var body []string
	switch m.screen {
	case screenStart:
		title, body, keys = "censys_go", m.startView(), "tab source · enter run · esc quit"
		if len(m.assets) > 0 {
			keys = "tab source · enter run · esc back to results"
		}
	case screenResults:
		title, body = m.resultsTitle(), m.resultsView()
		keys = "enter record · r report · f fields · e export · n next page · b back · / search · ←→ columns · q quit"
	case screenFields:
		title = fmt.Sprintf("Fields · %d chosen · %d listed", len(m.fields), len(m.choices))
		body, keys = m.fieldsView(), "type to filter · tab choose · ctrl+x clear all · enter done"
		if m.reporting {
			title, keys = "Report: count the values of which field?", "type to filter · ↑↓ move · enter count · esc back"
		}
	case screenDetail:
		title = fmt.Sprintf("%s · %d of %d", m.assets[m.row].ID, m.row+1, len(m.assets))
		body, keys = m.detailView(), "p pivot on value · space add as column · / filter · ←→ other records · esc back · q quit"
	case screenReport:
		title = fmt.Sprintf("%s · %d values · %s", m.reportField, len(m.buckets), m.query)
		body, keys = m.reportView(), "enter narrow the query to this value · p search for this value alone · esc back · q quit"
	case screenExport:
		title, body, keys = "Export", m.exportView(), "tab move · ←→ change · enter export · esc back"
	}

	status := clip(m.status, m.width)
	switch {
	case m.confirm != "":
		status = askStyle.Render(clip(m.confirm+" y/N", m.width))
	case m.busy != "":
		status = m.busy + "…"
		if n := m.done.Load(); n > 0 {
			status += fmt.Sprintf(" %d records", n)
		}
		status = askStyle.Render(clip(status+"  (esc cancels)", m.width))
	case m.failed:
		status = errorStyle.Render(status)
	}

	height := m.bodyHeight()
	if len(body) > height {
		body = body[:height]
	}
	for len(body) < height {
		body = append(body, "")
	}
	return strings.Join([]string{
		m.titleLine(title), "",
		strings.Join(body, "\n"), "",
		status, faintStyle.Render(clip(keys, m.width)),
	}, "\n")
}

// titleLine puts the credits left at the right end of the title.
func (m *model) titleLine(title string) string {
	if m.balance == nil {
		return titleStyle.Render(clip(title, m.width))
	}
	credits := render.Thousands(*m.balance) + " credits left"
	room := m.width - len(credits) - 2
	if room < 20 { // too narrow for both
		return titleStyle.Render(clip(title, m.width))
	}
	return titleStyle.Render(fit(title, room)) + "  " + faintStyle.Render(credits)
}

// startView draws the choice of sources.
func (m *model) startView() []string {
	labels := []string{"Query", "Import file", "Addresses"}
	var out []string
	for i, label := range labels {
		mark, style := "  ", faintStyle
		if i == m.source {
			mark, style = "> ", headStyle
		}
		in := m.inputs[i]
		in.Width = max(m.width-18, 10)
		out = append(out, style.Render(mark+fit(label, 13))+" "+in.View())
	}
	help := []string{
		"A query costs 1 credit per page of 100, complete records included.",
		"A file can be a plain list of addresses and prefixes, a CSV with an ip",
		"column, or JSON from an earlier export. 100 addresses cost 1 credit; those",
		"without scanned services are left out.",
	}
	out = append(out, "")
	for _, line := range help {
		out = append(out, faintStyle.Render(clip("  "+line, m.width)))
	}
	return out
}

// resultsTitle says how much of the result is loaded.
func (m *model) resultsTitle() string {
	if m.query == "" {
		return fmt.Sprintf("%d imported hosts", len(m.assets))
	}
	return fmt.Sprintf("%d of %.0f · %s", len(m.assets), m.total, m.query)
}

// resultsView draws the table, sizing columns to the rows on display.
func (m *model) resultsView() []string {
	if len(m.fields) == 0 {
		return []string{"No fields chosen. Press f to pick some."}
	}
	fields := m.fields[min(m.shift, len(m.fields)-1):]
	from, to := window(m.row, len(m.assets), m.bodyHeight()-1)

	cells := make([][]string, to-from)
	widths := make([]int, len(fields))
	for c, field := range fields {
		widths[c] = runewidth.StringWidth(shortName(field, fields))
	}
	for r := range cells {
		cells[r] = make([]string, len(fields))
		for c, field := range fields {
			text := render.Printable(strings.Join(m.assets[from+r].Values(field), ", "))
			cells[r][c] = text
			widths[c] = max(widths[c], runewidth.StringWidth(text))
		}
	}
	for c := range widths {
		if len(widths) > 1 {
			widths[c] = min(widths[c], maxColumn)
		}
	}

	row := func(text func(c int) string) string {
		var b strings.Builder
		for c := range fields {
			b.WriteString(fit(text(c), widths[c]))
			b.WriteString("  ")
		}
		return fit(b.String(), m.width)
	}
	out := []string{headStyle.Render(row(func(c int) string { return shortName(fields[c], fields) }))}
	for r := range cells {
		line := row(func(c int) string { return cells[r][c] })
		if from+r == m.row {
			line = cursorStyle.Render(line)
		}
		out = append(out, line)
	}
	return out
}

// shortName is the shortest ending of a path that no other column shares.
func shortName(field string, others []string) string {
	parts := strings.Split(field, ".")
	for i := len(parts) - 1; i > 0; i-- {
		name := strings.Join(parts[i:], ".")
		if !slices.ContainsFunc(others, func(o string) bool { return o != field && strings.HasSuffix(o, "."+name) }) {
			return name
		}
	}
	return field
}

// fieldsView draws the field picker, with each field's value in the record under
// the cursor.
func (m *model) fieldsView() []string {
	in := m.filter
	in.Width = max(m.width-10, 10)
	out := []string{"Filter: " + in.View(), ""}
	from, to := window(m.choice, len(m.choices), m.bodyHeight()-2)
	for i := from; i < to; i++ {
		field, mark := m.choices[i], "[ ] "
		if slices.Contains(m.fields, field) {
			mark = "[x] "
		}
		if m.reporting {
			mark = ""
		}
		text := mark + field
		if m.row < len(m.assets) {
			if values := m.assets[m.row].Values(field); len(values) > 0 {
				text += "  = " + strings.Join(values, ", ")
			}
		}
		line := fit(text, m.width)
		if i == m.choice {
			line = cursorStyle.Render(line)
		}
		out = append(out, line)
	}
	if len(m.choices) == 0 {
		out = append(out, "No field contains that.")
	}
	return out
}

// reportView draws the counts with a bar each, scaled to the largest.
func (m *model) reportView() []string {
	largest := int64(1)
	for _, b := range m.buckets {
		largest = max(largest, b.Count)
	}
	width := max(min(m.width/2, 50), 10)
	bar := max(m.width-width-24, 0)
	out := []string{headStyle.Render(fit(fit("value", width)+fmt.Sprintf("  %12s  %5s", "count", "share"), m.width))}
	from, to := window(m.bucket, len(m.buckets), m.bodyHeight()-1)
	for i := from; i < to; i++ {
		b := m.buckets[i]
		share := ""
		if m.reportTotal > 0 {
			share = fmt.Sprintf("%.1f%%", 100*float64(b.Count)/float64(m.reportTotal))
		}
		line := fit(fmt.Sprintf("%s  %12d  %5s  %s", fit(b.Key, width), b.Count, share,
			strings.Repeat("█", int(int64(bar)*b.Count/largest))), m.width)
		if i == m.bucket {
			line = cursorStyle.Render(line)
		}
		out = append(out, line)
	}
	return out
}

// detailView draws a complete record as a tree; a star marks chosen columns.
func (m *model) detailView() []string {
	in := m.filter
	in.Width = max(m.width-10, 10)
	var out []string
	if m.typing || in.Value() != "" {
		out = append(out, "Filter: "+in.View())
	}
	from, to := window(m.line, len(m.lines), m.bodyHeight()-len(out))
	for i := from; i < to; i++ {
		l := m.lines[i]
		text := strings.Repeat("  ", l.Depth) + l.Label
		if l.Value != "" {
			text += ": " + l.Value
		}
		mark := "  "
		if slices.Contains(m.fields, l.Field) {
			mark = "* "
		}
		line := fit(mark+text, m.width)
		switch {
		case i == m.line:
			line = cursorStyle.Render(line)
		case l.Value == "":
			line = headStyle.Render(line)
		}
		out = append(out, line)
	}
	if len(m.lines) == 0 {
		out = append(out, "Nothing in this record matches.")
	}
	return out
}

// exportView draws the export form and the equivalent shell command.
func (m *model) exportView() []string {
	path := m.path
	path.Width = max(m.width-16, 10)

	content := fmt.Sprintf("chosen fields (%d)", len(m.fields))
	if m.full {
		content = "complete records"
		if f := render.Formats[m.format]; f == render.CSV || f == render.Table {
			content += " (summary columns only: " + string(f) + " is flat)"
		}
	}
	scope := fmt.Sprintf("loaded records (%d)", len(m.assets))
	if m.exportAll() {
		scope = fmt.Sprintf("everything matching (%.0f, about %d more credits)", m.total, m.pagesLeft())
	}

	rows := []string{path.View(), string(render.Formats[m.format]), content, scope}
	var out []string
	for i, label := range []string{"File", "Format", "Content", "Records"} {
		mark, style := "  ", faintStyle
		if i == m.exportAt {
			mark, style = "> ", headStyle
		}
		value := rows[i]
		if i != exportPath {
			value = clip("‹ "+value+" ›", m.width-13)
		}
		out = append(out, style.Render(mark+fit(label, 9))+"  "+value)
	}
	if !m.full && len(m.fields) > 0 {
		out = append(out, "", faintStyle.Render(clip("Fields, in this order (change them with f in the results):", m.width)))
		for _, line := range strings.Split(runewidth.Wrap(strings.Join(m.fields, "  "), max(m.width-2, 20)), "\n") {
			out = append(out, "  "+line)
		}
	}
	if m.query != "" && m.path.Value() != "" {
		out = append(out, "", faintStyle.Render("The same from a shell:"))
		command := render.Printable(m.job().commandLine(m.exportAll()))
		for _, line := range strings.Split(runewidth.Wrap(command, max(m.width-2, 20)), "\n") {
			out = append(out, "  "+line)
		}
	}
	return out
}
