package censysx

import (
	"fmt"
	"net/url"
	"strings"
)

// SearchURL is the Censys Platform page that runs a query.
func SearchURL(query string) string {
	return "https://platform.censys.io/search?" + url.Values{"q": {query}}.Encode()
}

// The assets are linked through a search that matches exactly one of them. The
// search address is the form the Censys documentation links to; the address of
// an individual asset page is not documented.

// HostURL is the page that shows a host.
func HostURL(ip string) string { return SearchURL(fmt.Sprintf("host.ip=%q", ip)) }

// CertificateURL is the page that shows a certificate.
func CertificateURL(fingerprint string) string {
	return SearchURL(fmt.Sprintf("cert.fingerprint_sha256=%q", fingerprint))
}

// WebPropertyURL is the page that shows a web property, named as hostname:port.
func WebPropertyURL(id string) string {
	host, port := id, ""
	if i := strings.LastIndex(id, ":"); i >= 0 {
		host, port = id[:i], id[i+1:]
	}
	return SearchURL(fmt.Sprintf("web.hostname=%q and web.port=%q", host, port))
}
