package render

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/censys/censys-sdk-go/models/components"

	"github.com/mar0ls/censys_go/internal/censysx"
)

// Observation renders one certificate observation range. Both the CLI and the
// interactive menu emit these, so the column order lives here rather than at
// either call site.
func Observation(r components.HostObservationRange) Record {
	first := r.StartTime.Format(time.RFC3339)
	last := r.EndTime.Format(time.RFC3339)

	return Record{
		Columns: []string{"ip", "port", "transport_protocol", "protocols", "first_seen", "last_seen"},
		Values: []string{
			r.IP,
			strconv.Itoa(r.Port),
			r.TransportProtocol,
			strings.Join(r.Protocols, ","),
			first,
			last,
		},
		Doc: map[string]any{
			"ip":                 r.IP,
			"port":               r.Port,
			"transport_protocol": r.TransportProtocol,
			"protocols":          r.Protocols,
			"first_seen":         first,
			"last_seen":          last,
		},
	}
}

// certColumns is the column order for certificate rows.
var certColumns = []string{
	"fingerprint_sha256", "subject_cn", "subject_org", "subject_country", "issuer_cn",
	"not_before", "not_after", "self_signed", "seen_in_scan", "ja4x", "names",
}

// Certificate renders one certificate. The raw record runs to several kilobytes
// of CT log entries and lint results, which is not what a tabular format is
// for; this keeps the fields that identify the certificate and the two that can
// be pivoted on, self_signed and ja4x.
func Certificate(c *components.Certificate) Record {
	if c == nil {
		return Record{}
	}

	var (
		subjectCN, subjectOrg, country, issuerCN string
		notBefore, notAfter, ja4x                string
		selfSigned                               string
	)

	if parsed := c.GetParsed(); parsed != nil {
		if subject := parsed.GetSubject(); subject != nil {
			subjectCN = strings.Join(subject.GetCommonName(), ",")
			subjectOrg = strings.Join(subject.GetOrganization(), ",")
			country = strings.Join(subject.GetCountry(), ",")
		}
		if issuer := parsed.GetIssuer(); issuer != nil {
			issuerCN = strings.Join(issuer.GetCommonName(), ",")
		}
		if validity := parsed.GetValidityPeriod(); validity != nil {
			notBefore = derefString(validity.GetNotBefore())
			notAfter = derefString(validity.GetNotAfter())
		}
		if sig := parsed.GetSignature(); sig != nil && sig.GetSelfSigned() != nil {
			selfSigned = strconv.FormatBool(*sig.GetSelfSigned())
		}
		ja4x = derefString(parsed.GetJa4x())
	}

	seen := ""
	if c.GetEverSeenInScan() != nil {
		seen = strconv.FormatBool(*c.GetEverSeenInScan())
	}

	return Record{
		Columns: certColumns,
		Values: []string{
			derefString(c.GetFingerprintSha256()),
			subjectCN,
			subjectOrg,
			country,
			issuerCN,
			notBefore,
			notAfter,
			selfSigned,
			seen,
			ja4x,
			truncateList(c.GetNames(), maxTabularDNSNames),
		},
		Doc: c,
	}
}

func derefString(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// Bucket renders one aggregation bucket, carrying the aggregated field name so
// a saved file still says what it counted.
func Bucket(field string, b components.SearchAggregateResponseBucket) Record {
	return Record{
		Columns: []string{"field", "key", "count"},
		Values:  []string{field, b.Key, strconv.FormatInt(b.Count, 10)},
		Doc:     map[string]any{"field": field, "key": b.Key, "count": b.Count},
	}
}

// Thousands writes n with separators, as in 299,401.
func Thousands(n int64) string {
	s := strconv.FormatInt(n, 10)
	first := len(s) - len(strings.TrimPrefix(s, "-")) // past the sign
	for at := len(s) - 3; at > first; at -= 3 {
		s = s[:at] + "," + s[at:]
	}
	return s
}

// balanceColumns is the column order for a credit balance row.
var balanceColumns = []string{"scope", "balance", "renews_at", "expires_at", "window_days", "consumed", "transactions"}

// BalanceRow renders a credit balance, optionally with the usage figures that
// only an organization wallet reports. Columns make the balance trackable from
// a scheduled job appending to a CSV.
func BalanceRow(b *censysx.Balance, usage *components.CreditUsageReport, windowDays int) Record {
	if b == nil {
		return Record{}
	}

	values := []string{b.Scope, strconv.FormatInt(b.Credits, 10), formatTime(b.Renews), formatTime(b.Expires), "", "", ""}
	doc := map[string]any{"scope": b.Scope, "balance": b.Credits}
	if b.Renews != nil {
		doc["renews_at"] = b.Renews.Format(time.RFC3339)
	}
	if b.Expires != nil {
		doc["expires_at"] = b.Expires.Format(time.RFC3339)
	}

	if usage != nil {
		values[4] = strconv.Itoa(windowDays)
		values[5] = strconv.FormatInt(usage.TotalConsumed, 10)
		values[6] = strconv.FormatInt(usage.TransactionCount, 10)
		doc["window_days"] = windowDays
		doc["consumed"] = usage.TotalConsumed
		doc["transactions"] = usage.TransactionCount
		doc["consumed_api"] = usage.CreditsConsumedBySource.API
		doc["consumed_ui"] = usage.CreditsConsumedBySource.UI
	}

	return Record{Columns: balanceColumns, Values: values, Doc: doc}
}

func formatTime(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.Format(time.RFC3339)
}

// enrichColumns is the column order for host enrichment rows.
var enrichColumns = []string{"ip", "asn", "as_name", "country", "city", "services", "labels", "reputation", "greynoise"}

// Enrichment renders one host enrichment. The table carries what a SOC analyst
// wants next to an address; the JSON formats keep the whole record.
func Enrichment(ip string, e *components.HostEnrichment) Record {
	if e == nil {
		return Record{}
	}
	if e.IP != nil {
		ip = *e.IP
	}

	var asn, asName, country, city, reputation, greynoise string
	if as := e.AutonomousSystem; as != nil {
		if as.Asn != nil {
			asn = strconv.Itoa(*as.Asn)
		}
		asName = derefString(as.Name)
	}
	if loc := e.Location; loc != nil {
		country = derefString(loc.Country)
		city = derefString(loc.City)
	}
	if rep := e.Reputation; rep != nil {
		reputation = derefString(rep.Label)
		if rep.ScoreLevel != nil {
			if reputation != "" {
				reputation += "/"
			}
			reputation += string(*rep.ScoreLevel)
		}
	}
	if gn := e.Greynoise; gn != nil {
		greynoise = derefString(gn.Classification)
	}

	ports := make([]string, 0, len(e.Services))
	for _, svc := range e.Services {
		if svc.Port == nil {
			continue
		}
		name := strconv.Itoa(*svc.Port)
		if svc.Protocol != nil {
			name += "/" + *svc.Protocol
		}
		ports = append(ports, name)
	}

	labels := make([]string, 0, len(e.Labels))
	for _, l := range e.Labels {
		if l.Value != nil {
			labels = append(labels, *l.Value)
		}
	}

	return Record{
		Columns: enrichColumns,
		Values: []string{
			ip, asn, asName, country, city,
			truncateList(ports, maxTabularEnrichItems),
			truncateList(labels, maxTabularEnrichItems),
			reputation, greynoise,
		},
		Doc: e,
	}
}

// maxTabularEnrichItems caps the services and labels columns for the same
// reason maxTabularDNSNames caps the dns column.
const maxTabularEnrichItems = 5

// dnsColumns is the column order for DNS resolution rows.
var dnsColumns = []string{"target", "record_type", "value", "priority", "first_seen", "last_seen"}

// DNS renders one DNS resolution record.
func DNS(r censysx.DNSRecord) Record {
	priority := ""
	if r.Priority != nil {
		priority = strconv.FormatInt(*r.Priority, 10)
	}
	first, last := r.FirstSeen.Format(time.RFC3339), r.LastSeen.Format(time.RFC3339)

	doc := map[string]any{
		"target": r.Target, "record_type": r.RecordType, "value": r.Value,
		"first_seen": first, "last_seen": last,
	}
	if r.Priority != nil {
		doc["priority"] = *r.Priority
	}
	return Record{
		Columns: dnsColumns,
		Values:  []string{r.Target, r.RecordType, r.Value, priority, first, last},
		Doc:     doc,
	}
}

// ServiceRange renders one service-history range.
func ServiceRange(r components.ServiceOnHostRange) Record {
	first, last := r.StartTime.Format(time.RFC3339), r.EndTime.Format(time.RFC3339)
	return Record{
		Columns: []string{"ip", "port", "protocol", "transport_protocol", "first_seen", "last_seen"},
		Values:  []string{r.IP, r.Port, r.Protocol, r.TransportProtocol, first, last},
		Doc: map[string]any{
			"ip": r.IP, "port": r.Port, "protocol": r.Protocol,
			"transport_protocol": r.TransportProtocol, "first_seen": first, "last_seen": last,
		},
	}
}

// Scan renders a tracked scan: its ID, whether it finished, and the latest task.
func Scan(s *components.TrackedScan) Record {
	if s == nil {
		return Record{}
	}

	var task string
	if n := len(s.Tasks); n > 0 {
		last := s.Tasks[n-1]
		task = derefString(last.Description)
		if last.Status != nil {
			task = strings.TrimSpace(string(*last.Status) + " " + task)
		}
	}
	done := ""
	if s.Completed != nil {
		done = strconv.FormatBool(*s.Completed)
	}

	return Record{
		Columns: []string{"scan_id", "completed", "created", "latest_task"},
		Values:  []string{derefString(s.TrackedScanID), done, derefString(s.CreateTime), task},
		Doc:     s,
	}
}

// Hit renders one search hit, whichever kind of asset it is, and reports false
// for a kind this version does not know. With full set, the JSON document of a
// host is the complete record instead of the flattened one.
func Hit(hit components.SearchQueryHit, full bool) (Record, bool) {
	switch {
	case hit.HostV1 != nil:
		return HostRecord(censysx.NewHostRecord(&hit.HostV1.Resource), full), true
	case hit.CertificateV1 != nil:
		return Certificate(&hit.CertificateV1.Resource), true
	case hit.WebpropertyV1 != nil:
		return WebProperty(&hit.WebpropertyV1.Resource), true
	}
	return Record{}, false
}

// HostRecord renders one host. With full set, the JSON document is the record
// as the API sent it rather than the flattened summary.
func HostRecord(rec censysx.HostRecord, full bool) Record {
	r := Record{Columns: hostColumns, Values: hostRow(rec), Doc: rec}
	if full && rec.Raw != nil {
		r.Doc = rec.Raw
	}
	return r
}

// Subdomain renders one discovered name with the datasets it was seen in.
func Subdomain(d censysx.Subdomain) Record {
	return Record{
		Columns: []string{"name", "sources"},
		Values:  []string{d.Name, strings.Join(d.Sources, ",")},
		Doc:     d,
	}
}

// Exposure renders one service judged by the hnri command.
func Exposure(e censysx.Exposure) Record {
	return Record{
		Columns: []string{"risk", "port", "transport", "protocol", "software", "reason"},
		Values:  []string{e.Risk, strconv.Itoa(e.Port), e.Transport, e.Protocol, e.Software, e.Reason},
		Doc:     e,
	}
}

// webPropertyColumns is the column order for web property rows.
var webPropertyColumns = []string{"hostname", "port", "software", "labels", "cert_sha256", "jarm", "vulns", "scan_time"}

// WebProperty renders one web property.
func WebProperty(w *components.Webproperty) Record {
	if w == nil {
		return Record{}
	}

	port := ""
	if w.Port != nil {
		port = strconv.Itoa(*w.Port)
	}
	var software, labels []string
	for _, a := range w.Software {
		if label := censysx.SoftwareLabel(a); label != "" {
			software = append(software, label)
		}
	}
	for _, l := range w.Labels {
		if l.Value != nil {
			labels = append(labels, *l.Value)
		}
	}
	var cert, jarm string
	if w.Cert != nil {
		cert = derefString(w.Cert.FingerprintSha256)
	}
	if w.Jarm != nil {
		jarm = derefString(w.Jarm.Fingerprint)
	}

	return Record{
		Columns: webPropertyColumns,
		Values: []string{
			derefString(w.Hostname), port,
			truncateList(software, maxTabularEnrichItems), truncateList(labels, maxTabularEnrichItems),
			cert, jarm, strconv.Itoa(len(w.Vulns)), derefString(w.ScanTime),
		},
		Doc: w,
	}
}

// Conversion renders the result of translating one legacy query.
func Conversion(c components.SearchConvertQueryResponse) Record {
	problems := make([]string, 0, len(c.Errors))
	for _, e := range c.Errors {
		problems = append(problems, e.Message)
	}
	return Record{
		Columns: []string{"original", "converted", "errors", "notes"},
		Values:  []string{c.OriginalQuery, derefString(c.ConvertedQuery), strings.Join(problems, "; "), strings.Join(c.Comments, "; ")},
		Doc:     c,
	}
}

// HostChange renders one difference between two host snapshots.
func HostChange(c censysx.HostChange) Record {
	return Record{
		Columns: []string{"change", "port", "transport", "protocol", "field", "before", "after"},
		Values:  []string{c.Kind, strconv.Itoa(c.Port), c.Transport, c.Protocol, c.Field, c.Before, c.After},
		Doc:     c,
	}
}

// Member renders one organization member.
func Member(m components.OrganizationMember) Record {
	name := strings.TrimSpace(m.FirstName + " " + m.LastName)
	modules := make([]string, 0, len(m.ModuleRoles))
	for _, mr := range m.ModuleRoles {
		modules = append(modules, mr.Module+":"+mr.Role)
	}
	return Record{
		Columns: []string{"email", "name", "roles", "modules", "last_login"},
		Values:  []string{m.Email, name, strings.Join(m.Roles, ","), strings.Join(modules, ","), formatTime(m.LatestLoginTime)},
		Doc:     m,
	}
}

// Account renders who the credentials belong to: the organization, if any, and
// the credit balance. Either part may be missing, since a Free token has no
// organization and a restricted token may not be allowed to read it.
func Account(org *components.OrganizationDetails, b *censysx.Balance) Record {
	var id, name, members, modules string
	doc := map[string]any{}
	if org != nil {
		id, name = org.UID, org.Name
		doc["org_id"], doc["org_name"] = org.UID, org.Name
		if org.MemberCounts != nil {
			members = strconv.FormatInt(org.MemberCounts.Total, 10)
			doc["members"] = org.MemberCounts.Total
		}
		names := make([]string, 0, len(org.Modules))
		for _, m := range org.Modules {
			names = append(names, m.Module)
		}
		modules = strings.Join(names, ",")
		doc["modules"] = names
	}

	var scope, balance, renews string
	if b != nil {
		scope, balance, renews = b.Scope, strconv.FormatInt(b.Credits, 10), formatTime(b.Renews)
		doc["scope"], doc["balance"] = b.Scope, b.Credits
		if b.Renews != nil {
			doc["renews_at"] = renews
		}
	}
	return Record{
		Columns: []string{"org_id", "org_name", "scope", "balance", "renews_at", "members", "modules"},
		Values:  []string{id, name, scope, balance, renews, members, modules},
		Doc:     doc,
	}
}

// Collection renders one collection.
func Collection(c components.Collection) Record {
	return Record{
		Columns: []string{"id", "name", "status", "privacy", "assets", "added_24h", "removed_24h", "query"},
		Values: []string{
			c.ID, c.Name, string(c.Status), string(c.Privacy),
			strconv.FormatInt(c.TotalAssets, 10), strconv.FormatInt(c.AddedAssets24Hours, 10),
			strconv.FormatInt(c.RemovedAssets24Hours, 10), c.Query,
		},
		Doc: c,
	}
}

// CollectionEvent renders one collection event, either an asset added or
// removed or a change of status.
func CollectionEvent(e components.CollectionEvent) Record {
	cols := []string{"time", "kind", "change", "detail"}
	switch {
	case e.AssetChange != nil:
		a := e.AssetChange
		return Record{Columns: cols, Values: []string{a.EventTime.Format(time.RFC3339), "asset", string(a.ChangeType), a.Reason}, Doc: e}
	case e.StatusChange != nil:
		s := e.StatusChange
		change := string(s.NewStatus)
		if s.OldStatus != nil {
			change = string(*s.OldStatus) + " -> " + change
		}
		return Record{Columns: cols, Values: []string{s.EventTime.Format(time.RFC3339), "status", change, derefString(s.Reason)}, Doc: e}
	default:
		return Record{Columns: cols, Values: []string{"", "", "", ""}, Doc: e}
	}
}

// Tag renders one tag.
func Tag(t components.Tag) Record {
	return Record{
		Columns: []string{"id", "name", "privacy", "description", "created_by", "created_at"},
		Values:  []string{t.ID, t.Name, string(t.Privacy), derefString(t.Description), t.CreatedBy, t.CreatedAt.Format(time.RFC3339)},
		Doc:     t,
	}
}

// TagAssignment renders one tag attached to one asset.
func TagAssignment(a components.TagAssignment) Record {
	return Record{
		Columns: []string{"id", "tag_id", "asset_id", "asset_type", "created_at"},
		Values:  []string{a.ID, a.TagID, a.AssetID, string(a.AssetType), a.CreatedAt.Format(time.RFC3339)},
		Doc:     a,
	}
}

// TagOperation renders a background bulk-tagging operation and how far along it is.
func TagOperation(o components.TagOperation) Record {
	progress := fmt.Sprintf("%d/%d", o.ProcessedCount, o.TotalCount)
	return Record{
		Columns: []string{"id", "tag", "type", "status", "progress", "succeeded", "message"},
		Values: []string{
			o.ID, o.TagName, string(o.Type), string(o.Status), progress,
			strconv.FormatInt(o.SuccessfulCount, 10), strings.TrimSpace(derefString(o.StatusMessage) + " " + derefString(o.ErrorMessage)),
		},
		Doc: o,
	}
}

// Comment renders one comment.
func Comment(c components.Comment) Record {
	return Record{
		Columns: []string{"id", "asset_id", "asset_type", "body", "created_by", "created_at"},
		Values:  []string{c.ID, c.AssetID, string(c.AssetType), c.Body, c.CreatedBy, c.CreatedAt.Format(time.RFC3339)},
		Doc:     c,
	}
}

// Threat renders one active threat.
func Threat(t components.ThreatListItem) Record {
	return Record{
		Columns: []string{"id", "name", "hosts", "web_properties", "total", "added_at", "description"},
		Values: []string{
			t.ID, derefString(t.Name), strconv.FormatInt(t.HostCount, 10), strconv.FormatInt(t.WebCount, 10),
			strconv.FormatInt(t.Count, 10), formatTime(t.AddedAt), derefString(t.Description),
		},
		Doc: t,
	}
}

// CenseyeJob renders the state of a CensEye pivot analysis.
func CenseyeJob(j components.CenseyeJob) Record {
	target := derefString(j.Target.HostID)
	if target == "" {
		target = derefString(j.Target.WebpropertyID)
	}
	if target == "" {
		target = derefString(j.Target.CertificateID)
	}
	results := ""
	if j.ResultCount != nil {
		results = strconv.Itoa(*j.ResultCount)
	}
	return Record{
		Columns: []string{"job_id", "target", "state", "results", "created", "error"},
		Values:  []string{j.JobID, target, string(j.State), results, formatTime(j.CreateTime), derefString(j.Error)},
		Doc:     j,
	}
}

// pairsText renders field-value pairs as "field=value; field=value".
func pairsText(pairs []components.FieldValuePair) string {
	parts := make([]string, len(pairs))
	for i, p := range pairs {
		parts[i] = p.Field + "=" + p.Value
	}
	return strings.Join(parts, "; ")
}

// CenseyeResult renders one pivot: the shared field-value pairs and how many
// assets carry them. The smaller the count, the better the pivot.
func CenseyeResult(r components.CenseyeResult) Record {
	return Record{
		Columns: []string{"count", "pivot"},
		Values:  []string{strconv.FormatFloat(r.Count, 'f', -1, 64), pairsText(r.FieldValuePairs)},
		Doc:     r,
	}
}

// ValueCount renders the count for one condition of a value-counts request.
func ValueCount(pairs []components.FieldValuePair, count float64) Record {
	n := strconv.FormatFloat(count, 'f', -1, 64)
	return Record{
		Columns: []string{"count", "condition"},
		Values:  []string{n, pairsText(pairs)},
		Doc:     map[string]any{"count": count, "condition": pairsText(pairs)},
	}
}
