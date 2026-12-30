package censysx

import (
	"slices"
	"strings"
)

// Risk levels assigned by AssessExposure.
const (
	RiskHigh   = "high"
	RiskMedium = "medium"
)

// Exposure is one service reachable from the internet, with a rough risk level.
type Exposure struct {
	Risk      string `json:"risk"`
	Port      int    `json:"port"`
	Transport string `json:"transport,omitempty"`
	Protocol  string `json:"protocol,omitempty"`
	Software  string `json:"software,omitempty"`
	Reason    string `json:"reason"`
}

// highRiskProtocols are services that should not face the internet from a home
// or office network. TELNET, REDIS, POSTGRES and VNC come from the hnri command
// of the legacy Python CLI; the rest are the same kinds of service.
var highRiskProtocols = map[string]string{
	"TELNET":        "remote shell without encryption",
	"VNC":           "remote desktop",
	"RDP":           "remote desktop",
	"X11":           "remote display",
	"SMB":           "file sharing",
	"REDIS":         "database",
	"POSTGRES":      "database",
	"MYSQL":         "database",
	"MSSQL":         "database",
	"MONGODB":       "database",
	"ELASTICSEARCH": "database",
	"MEMCACHED":     "cache without authentication",
}

// AssessExposure grades every service on a host by its protocol, highest risk
// first. It says what is reachable, not that any of it is vulnerable.
func AssessExposure(h HostRecord) []Exposure {
	out := make([]Exposure, 0, len(h.Services))
	for _, s := range h.Services {
		e := Exposure{
			Risk: RiskMedium, Port: s.Port, Transport: s.Transport, Protocol: s.Protocol,
			Software: s.Software, Reason: "reachable from the internet",
		}
		if reason, high := highRiskProtocols[strings.ToUpper(s.Protocol)]; high {
			e.Risk, e.Reason = RiskHigh, reason
		}
		out = append(out, e)
	}
	slices.SortStableFunc(out, func(a, b Exposure) int {
		if a.Risk != b.Risk {
			return strings.Compare(a.Risk, b.Risk) // "high" sorts before "medium"
		}
		return a.Port - b.Port
	})
	return out
}
