package tui

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestBalanceIsShownAndRefreshed(t *testing.T) {
	client, _ := stub(t, 0)
	m := newModel(context.Background(), client, "")
	if v := m.View(); strings.Contains(v, "credits left") {
		t.Errorf("a balance is shown before it is known:\n%s", v)
	}
	settle(m, m.readBalance(0))
	title, _, _ := strings.Cut(m.View(), "\n")
	if !strings.Contains(title, "299,401 credits left") {
		t.Errorf("title = %q", title)
	}

	m.balance = nil
	press(m, "host.ip: *", "enter")
	if m.balance == nil || *m.balance != 299401 {
		t.Error("the balance must be read again after a search")
	}
}

func TestBalanceIgnoresFailuresAndStaleReadings(t *testing.T) {
	client, _ := stub(t, 0)
	m := newModel(context.Background(), client, "")
	settle(m, m.readBalance(0))
	m.readBalance(0) // a newer reading is on its way
	m.Update(balanceMsg{seq: m.balanceSeq - 1, credits: 5})
	m.Update(balanceMsg{seq: m.balanceSeq, err: errors.New("down")})
	if *m.balance != 299401 {
		t.Errorf("balance = %d, want the last good one", *m.balance)
	}
}

func TestBalanceGivesWayOnANarrowTerminal(t *testing.T) {
	client, _ := stub(t, 0)
	m := newModel(context.Background(), client, "")
	settle(m, m.readBalance(0))
	m.width = 30
	if got := m.titleLine("Export"); strings.Contains(got, "credits") || !strings.Contains(got, "Export") {
		t.Errorf("title = %q", got)
	}
}
