// Command mockapi is a local stand-in for the Censys Platform API, used to
// record the demo GIFs in the README without a real token or real targets.
//
// Every address is from the RFC 5737 documentation ranges and every name ends
// in .test, so nothing here describes a real host. It serves only what the
// demo tapes call and is not a faithful model of the API.
//
//	go run ./scripts/demo/mockapi -addr 127.0.0.1:8099
//	censys_go --api-url http://127.0.0.1:8099 search -q 'host.services.port=9001'
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"sort"
	"strings"
	"sync/atomic"
)

const (
	certFingerprint = "3fa1b2c4d5e60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"

	hostMedia     = "application/vnd.censys.api.v3.host.v1+json"
	enrichMedia   = "application/vnd.censys.api.v3.host-enrichment.v1+json"
	scanMedia     = "application/vnd.censys.api.v3.trackedscan.v1+json"
	plainMedia    = "application/json"
	webPropMedia  = "application/vnd.censys.api.v3.webproperty.v1+json"
	timelineMedia = "application/vnd.censys.api.v3.host_timeline_event.v1+json"
)

type fleetHost struct {
	ip, asName, country, city, name string
	asn                             int
}

var fleet = []fleetHost{
	{"198.51.100.7", "EXAMPLE-NET-1", "Netherlands", "Amsterdam", "panel-a.example.test", 64500},
	{"198.51.100.23", "EXAMPLE-NET-1", "Netherlands", "Amsterdam", "panel-b.example.test", 64500},
	{"203.0.113.40", "DEMO-HOSTING", "Germany", "Frankfurt", "relay.example.test", 64511},
	{"203.0.113.88", "DEMO-HOSTING", "Germany", "Frankfurt", "relay2.example.test", 64511},
}

func (h fleetHost) resource() map[string]any {
	return map[string]any{
		"ip":                h.ip,
		"autonomous_system": map[string]any{"asn": h.asn, "name": h.asName},
		"location":          map[string]any{"country": h.country, "country_code": countryCodes[h.country], "city": h.city},
		"dns":               map[string]any{"names": []string{h.name}},
		"services": []any{map[string]any{
			"port": 9001, "protocol": "UNKNOWN", "transport_protocol": "tcp",
			"software": []any{map[string]any{"vendor": "Demo", "product": "Team Server"}},
			"cert":     map[string]any{"fingerprint_sha256": certFingerprint},
			"jarm":     map[string]any{"fingerprint": "07d14d16d21d21d00042d43d000000aa99ce74e2c6d013c745aa52b5cc042d"},
		}},
	}
}

// countryCodes are the ISO codes of the countries used below.
var countryCodes = map[string]string{
	"Netherlands": "NL", "Germany": "DE", "Poland": "PL", "France": "FR", "Sweden": "SE", "Spain": "ES",
}

// subdomains are the names the aggregations behind the subdomains command find.
var subdomains = map[string][]string{
	"host.dns.names": {"mail.example.test", "vpn.example.test", "www.example.test"},
	"web.hostname":   {"www.example.test", "shop.example.test", "admin.example.test"},
}

// exposedIP is the address the hnri demo looks up.
const exposedIP = "203.0.113.77"

var exposedHost = map[string]any{
	"ip": exposedIP,
	"services": []any{
		map[string]any{"port": 443, "protocol": "HTTP", "transport_protocol": "tcp", "software": []any{map[string]any{"vendor": "f5", "product": "nginx", "version": "1.24.0"}}},
		map[string]any{"port": 3389, "protocol": "RDP", "transport_protocol": "tcp"},
		map[string]any{"port": 6379, "protocol": "REDIS", "transport_protocol": "tcp", "software": []any{map[string]any{"vendor": "redis", "product": "redis", "version": "6.0.16"}}},
	},
}

// estate is the variety behind the explorer demo: network, place, web server
// and OpenSSH version. estateHost turns an index into a complete host.
var estate = []struct {
	asn                        int
	asName, country, city      string
	web, webVersion, sshNumber string
}{
	{64500, "EXAMPLE-NET-1", "Netherlands", "Amsterdam", "nginx", "1.24.0", "9.6"},
	{64500, "EXAMPLE-NET-1", "Netherlands", "Rotterdam", "nginx", "1.18.0", "8.9"},
	{64511, "DEMO-HOSTING", "Germany", "Frankfurt", "http_server", "2.4.58", "9.6"},
	{64511, "DEMO-HOSTING", "Germany", "Berlin", "caddy", "", "9.2"},
	{64502, "SAMPLE-CLOUD", "Poland", "Warsaw", "nginx", "1.26.1", "9.9"},
	{64502, "SAMPLE-CLOUD", "Poland", "Gdansk", "http_server", "2.4.41", "8.2"},
	{64502, "SAMPLE-CLOUD", "Poland", "Krakow", "", "", "7.4"},
	{64505, "TEST-TELECOM", "France", "Paris", "nginx", "1.22.1", "9.2"},
	{64505, "TEST-TELECOM", "France", "Lyon", "lighttpd", "1.4.69", "8.4"},
	{64509, "DOCS-UNIVERSITY", "Sweden", "Uppsala", "http_server", "2.4.62", "9.6"},
	{64509, "DOCS-UNIVERSITY", "Sweden", "Lund", "", "", "8.0"},
	{64510, "RFC-NETWORKS", "Spain", "Madrid", "nginx", "1.24.0", "9.3"},
}

func estateHost(i int) map[string]any {
	e := estate[i%len(estate)]
	services := []any{map[string]any{
		"port": 22, "protocol": "SSH", "transport_protocol": "tcp", "scan_time": "2026-05-19T06:12:00Z",
		"banner":   "SSH-2.0-OpenSSH_" + e.sshNumber,
		"software": []any{map[string]any{"vendor": "openbsd", "product": "openssh", "version": e.sshNumber}},
	}}
	if e.web != "" {
		services = append(services, map[string]any{
			"port": 443, "protocol": "HTTP", "transport_protocol": "tcp", "scan_time": "2026-05-19T07:40:00Z",
			"software": []any{map[string]any{"product": e.web, "version": e.webVersion}},
			"cert":     map[string]any{"fingerprint_sha256": certFingerprint, "names": []string{fmt.Sprintf("srv-%02d.example.test", i+1)}},
		})
	}
	return map[string]any{
		"ip":                fmt.Sprintf("192.0.2.%d", 10+7*i),
		"service_count":     len(services),
		"autonomous_system": map[string]any{"asn": e.asn, "name": e.asName, "bgp_prefix": "192.0.2.0/24"},
		"location":          map[string]any{"country": e.country, "country_code": countryCodes[e.country], "city": e.city},
		"dns":               map[string]any{"names": []string{fmt.Sprintf("srv-%02d.example.test", i+1)}},
		"services":          services,
	}
}

func main() {
	addr := flag.String("addr", "127.0.0.1:8099", "listen address")
	flag.Parse()

	var scanPolls atomic.Int32
	mux := http.NewServeMux()

	reply := func(w http.ResponseWriter, media string, result any) {
		w.Header().Set("Content-Type", media)
		_ = json.NewEncoder(w).Encode(map[string]any{"result": result})
	}

	mux.HandleFunc("/v3/global/search/query", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Query string `json:"query"`
			Token string `json:"page_token"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		var hits []any
		switch {
		case strings.HasPrefix(body.Query, "cert."):
			hits = append(hits, map[string]any{"certificate_v1": map[string]any{"resource": map[string]any{
				"fingerprint_sha256": certFingerprint,
				"names":              []string{"*.example.test", "vpn.example.test", "staging.example.test"},
			}}})
			reply(w, plainMedia, map[string]any{"hits": hits, "total_hits": 1})
			return
		case strings.Contains(body.Query, "banner="):
			// The pivot in the explorer demo: the hosts sharing one banner.
			for i := range 2 * len(estate) {
				h := estateHost(i)
				banner := h["services"].([]any)[0].(map[string]any)["banner"].(string)
				if strings.Contains(body.Query, banner) {
					hits = append(hits, map[string]any{"host_v1": map[string]any{"resource": h}})
				}
			}
			reply(w, plainMedia, map[string]any{"hits": hits, "total_hits": len(hits)})
			return
		case strings.Contains(body.Query, "openssh"):
			// Two pages, so that the explorer has something left to load.
			next, offset := "page-2", 0
			if body.Token != "" {
				next, offset = "", len(estate)
			}
			for i := range estate {
				hits = append(hits, map[string]any{"host_v1": map[string]any{"resource": estateHost(offset + i)}})
			}
			reply(w, plainMedia, map[string]any{"hits": hits, "total_hits": 2 * len(estate), "next_page_token": next})
			return
		}
		for _, h := range fleet {
			hits = append(hits, map[string]any{"host_v1": map[string]any{"resource": h.resource()}})
		}
		reply(w, plainMedia, map[string]any{"hits": hits, "total_hits": len(fleet)})
	})

	mux.HandleFunc("/v3/global/search/aggregate", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Query string `json:"query"`
			Field string `json:"field"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if names := subdomains[body.Field]; names != nil {
			buckets := make([]any, 0, len(names))
			for _, name := range names {
				buckets = append(buckets, map[string]any{"key": name, "count": 1})
			}
			reply(w, plainMedia, map[string]any{"total_count": len(names), "buckets": buckets})
			return
		}
		if strings.Contains(body.Query, "openssh") {
			counts := map[string]int{}
			var order []string
			for _, e := range estate {
				if counts[e.country] == 0 {
					order = append(order, e.country)
				}
				counts[e.country] += 2 // both pages
			}
			sort.SliceStable(order, func(i, j int) bool { return counts[order[i]] > counts[order[j]] })
			buckets := make([]any, 0, len(order))
			for _, country := range order {
				buckets = append(buckets, map[string]any{"key": country, "count": counts[country]})
			}
			reply(w, plainMedia, map[string]any{"total_count": 2 * len(estate), "buckets": buckets})
			return
		}
		reply(w, plainMedia, map[string]any{
			"total_count": len(fleet),
			"buckets": []any{
				map[string]any{"key": "Netherlands", "count": 2},
				map[string]any{"key": "Germany", "count": 2},
			},
		})
	})

	mux.HandleFunc("/v3/accounts/organizations/", func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/credits") {
			http.NotFound(w, r)
			return
		}
		reply(w, plainMedia, map[string]any{"balance": 48250})
	})

	mux.HandleFunc("/v3/global/asset/host", func(w http.ResponseWriter, _ *http.Request) {
		assets := make([]any, 0, len(fleet))
		for _, h := range fleet {
			assets = append(assets, map[string]any{"resource": h.resource()})
		}
		reply(w, hostMedia, assets)
	})

	mux.HandleFunc("/v3/threat-hunting/certificate/"+certFingerprint+"/observations/hosts", func(w http.ResponseWriter, _ *http.Request) {
		ranges := make([]any, 0, len(fleet))
		for _, h := range fleet {
			ranges = append(ranges, map[string]any{
				"ip": h.ip, "port": 9001, "protocols": []string{"UNKNOWN"}, "transport_protocol": "tcp",
				"start_time": "2026-03-02T00:00:00Z", "end_time": "2026-05-19T00:00:00Z",
			})
		}
		reply(w, plainMedia, map[string]any{"ranges": ranges, "total_results": len(ranges)})
	})

	mux.HandleFunc("/v3/global/asset/enrichment/host/", func(w http.ResponseWriter, r *http.Request) {
		ip := strings.TrimPrefix(r.URL.Path, "/v3/global/asset/enrichment/host/")
		h := fleet[0]
		for _, candidate := range fleet {
			if candidate.ip == ip {
				h = candidate
			}
		}
		reply(w, enrichMedia, map[string]any{"resource": map[string]any{
			"ip":                h.ip,
			"autonomous_system": map[string]any{"asn": h.asn, "name": h.asName},
			"location":          map[string]any{"country": h.country, "country_code": countryCodes[h.country], "city": h.city},
			"labels":            []any{map[string]any{"value": "c2"}, map[string]any{"value": "cobalt-strike"}},
			"services":          []any{map[string]any{"port": 9001, "protocol": "UNKNOWN"}},
			"reputation":        map[string]any{"label": "malicious", "score_level": "high"},
		}})
	})

	mux.HandleFunc("/v3/global/asset/host/", func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/observations/services"):
			ip := strings.Split(strings.TrimPrefix(r.URL.Path, "/v3/global/asset/host/"), "/")[0]
			ranges := []map[string]any{
				{"ip": ip, "port": "9001", "protocol": "UNKNOWN", "transport_protocol": "tcp",
					"start_time": "2026-03-02T00:00:00Z", "end_time": "2026-04-11T00:00:00Z"},
				{"ip": ip, "port": "9001", "protocol": "UNKNOWN", "transport_protocol": "tcp",
					"start_time": "2026-04-30T00:00:00Z", "end_time": "2026-05-19T00:00:00Z"},
				{"ip": ip, "port": "443", "protocol": "HTTP", "transport_protocol": "tcp",
					"start_time": "2026-03-02T00:00:00Z", "end_time": "2026-05-19T00:00:00Z"},
			}
			// Honour the port filter, so a demo of --port shows it doing something.
			out := make([]any, 0, len(ranges))
			for _, rng := range ranges {
				if want := r.URL.Query().Get("port"); want == "" || want == rng["port"] {
					out = append(out, rng)
				}
			}
			reply(w, plainMedia, map[string]any{"ranges": out})
		case strings.HasSuffix(r.URL.Path, "/timeline"):
			reply(w, timelineMedia, map[string]any{
				"scanned_to": "2026-06-01T00:00:00Z",
				"events": []any{map[string]any{"resource": map[string]any{
					"event_time":      "2026-03-02T11:04:00Z",
					"service_scanned": map[string]any{"scan": map[string]any{"port": 9001, "protocol": "UNKNOWN"}},
				}}},
			})
		default:
			// A single host. A snapshot older than the fleet's last change has
			// no 9001 service yet, which is what host-diff demonstrates.
			ip := strings.TrimPrefix(r.URL.Path, "/v3/global/asset/host/")
			if ip == exposedIP {
				reply(w, hostMedia, map[string]any{"resource": exposedHost})
				return
			}
			for _, h := range fleet {
				if h.ip != ip {
					continue
				}
				res := h.resource()
				if at := r.URL.Query().Get("at_time"); at != "" && at < "2026-04-01" {
					res["services"] = []any{map[string]any{
						"port": 443, "protocol": "HTTP", "transport_protocol": "tcp",
						"software": []any{map[string]any{"vendor": "Demo", "product": "nginx"}},
					}}
				}
				reply(w, hostMedia, map[string]any{"resource": res})
				return
			}
			http.NotFound(w, r)
		}
	})

	mux.HandleFunc("/v3/global/asset/webproperty", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, webPropMedia, []any{map[string]any{"resource": map[string]any{
			"hostname": "panel-a.example.test", "port": 443, "scan_time": "2026-05-19T00:00:00Z",
			"software": []any{map[string]any{"vendor": "Demo", "product": "Team Server"}},
			"labels":   []any{map[string]any{"value": "c2"}, map[string]any{"value": "login-page"}},
			"cert":     map[string]any{"fingerprint_sha256": certFingerprint},
			"vulns":    []any{},
		}}})
	})

	mux.HandleFunc("/v3/global/search/convert", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, plainMedia, []any{
			map[string]any{"original_query": "services.port: 9001",
				"converted_query": "host.services.port=9001"},
			map[string]any{"original_query": "ipv4_host_count > 10",
				"errors": []any{map[string]any{"message": "no CenQL equivalent"}}},
		})
	})

	mux.HandleFunc("/v3/collections", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, plainMedia, map[string]any{"collections": []any{
			map[string]any{"id": "col-7a1", "name": "team-server-fleet", "query": "host.services.port=9001",
				"description": "", "privacy": "private", "status": "active", "total_assets": 4,
				"added_assets_24_hours": 1, "removed_assets_24_hours": 0, "create_time": "2026-03-02T00:00:00Z"},
		}})
	})

	mux.HandleFunc("/v3/collections/", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, plainMedia, map[string]any{"events": []any{
			map[string]any{"asset_change": map[string]any{"change_type": "added", "event_time": "2026-05-18T09:00:00Z", "reason": "matched query"}},
			map[string]any{"asset_change": map[string]any{"change_type": "removed", "event_time": "2026-05-19T09:00:00Z", "reason": "no longer matches"}},
		}})
	})

	mux.HandleFunc("/v3/tags", func(w http.ResponseWriter, r *http.Request) {
		tag := map[string]any{"id": "tag-3f2", "name": "ir-42", "privacy": "private", "created_by": "demo",
			"created_at": "2026-05-01T00:00:00Z", "updated_at": "2026-05-01T00:00:00Z"}
		if r.Method == http.MethodPost {
			w.Header().Set("Content-Type", plainMedia)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"result": tag})
			return
		}
		reply(w, plainMedia, map[string]any{"tags": []any{tag}, "total_size": 1})
	})

	mux.HandleFunc("/v3/tags/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", plainMedia)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"result": map[string]any{
			"id": "asg-91c", "tag_id": "tag-3f2", "asset_id": "198.51.100.7", "asset_type": "host",
			"created_at": "2026-05-19T00:00:00Z", "created_by": "demo", "platform_ref": "r"}})
	})

	mux.HandleFunc("/v3/comments", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", plainMedia)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"result": map[string]any{
			"id": "cmt-5d0", "asset_id": "198.51.100.7", "asset_type": "host", "body": "C2 panel, matches IR-42",
			"created_at": "2026-05-19T00:00:00Z", "updated_at": "2026-05-19T00:00:00Z", "created_by": "demo", "platform_ref": "r"}})
	})

	var jobPolls atomic.Int32
	mux.HandleFunc("/v3/threat-hunting/censeye/jobs", func(w http.ResponseWriter, _ *http.Request) {
		jobPolls.Store(0)
		reply(w, plainMedia, map[string]any{"job_id": "ce-19b", "state": "started", "target": map[string]any{"host_id": "198.51.100.7"}})
	})
	mux.HandleFunc("/v3/threat-hunting/censeye/jobs/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/results") {
			reply(w, plainMedia, map[string]any{"results": []any{
				map[string]any{"count": 4, "field_value_pairs": []any{map[string]any{"field": "host.services.jarm.fingerprint", "value": "07d14d16d21d21d0..."}}},
				map[string]any{"count": 11, "field_value_pairs": []any{map[string]any{"field": "host.services.cert.fingerprint_sha256", "value": "3fa1b2c4..."}}},
			}})
			return
		}
		state := "started"
		if jobPolls.Add(1) > 1 {
			state = "completed"
		}
		reply(w, plainMedia, map[string]any{"job_id": "ce-19b", "state": state, "result_count": 2, "target": map[string]any{"host_id": "198.51.100.7"}})
	})

	mux.HandleFunc("/v3/global/dns/resolutions/ip/", func(w http.ResponseWriter, r *http.Request) {
		ip := strings.Split(strings.TrimPrefix(r.URL.Path, "/v3/global/dns/resolutions/ip/"), "/")[0]
		reply(w, plainMedia, map[string]any{"ip": ip, "total_records": 2, "records": []any{
			map[string]any{"domain": "panel-a.example.test", "record_type": "A",
				"first_seen": "2026-03-01T00:00:00Z", "last_seen": "2026-05-19T00:00:00Z"},
			map[string]any{"domain": "update.example.test", "record_type": "A",
				"first_seen": "2026-04-02T00:00:00Z", "last_seen": "2026-05-10T00:00:00Z"},
		}})
	})

	mux.HandleFunc("/v3/global/dns/resolutions/", func(w http.ResponseWriter, r *http.Request) {
		name := strings.Split(strings.TrimPrefix(r.URL.Path, "/v3/global/dns/resolutions/"), "/")[0]
		reply(w, plainMedia, map[string]any{"name": name, "total_records": 3, "records": []any{
			map[string]any{"record_type": "A", "ip": "198.51.100.7",
				"first_seen": "2026-03-01T00:00:00Z", "last_seen": "2026-04-20T00:00:00Z"},
			map[string]any{"record_type": "A", "ip": "203.0.113.40",
				"first_seen": "2026-04-21T00:00:00Z", "last_seen": "2026-05-19T00:00:00Z"},
			map[string]any{"record_type": "MX", "mail_server": "mx.example.test", "priority": 10,
				"first_seen": "2026-03-01T00:00:00Z", "last_seen": "2026-05-19T00:00:00Z"},
		}})
	})

	mux.HandleFunc("/v3/global/scans/rescan", func(w http.ResponseWriter, _ *http.Request) {
		scanPolls.Store(0)
		reply(w, plainMedia, map[string]any{
			"tracked_scan_id": "scan-8f3a21", "completed": false, "create_time": "2026-06-01T09:00:00Z",
			"tasks": []any{map[string]any{"description": "queued", "status": "pending"}},
		})
	})

	mux.HandleFunc("/v3/global/scans/", func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/v3/global/scans/")
		done := scanPolls.Add(1) > 1
		status, desc := "running", "probing 198.51.100.7:9001"
		if done {
			status, desc = "success", "service responded"
		}
		reply(w, scanMedia, map[string]any{
			"tracked_scan_id": id, "completed": done, "create_time": "2026-06-01T09:00:00Z",
			"tasks": []any{map[string]any{"description": desc, "status": status}},
		})
	})

	log.Printf("mock Censys API on http://%s (synthetic data, RFC 5737 addresses)", *addr)
	log.Fatal(http.ListenAndServe(*addr, mux)) // #nosec G114 -- local demo server, never exposed
}
