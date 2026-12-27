package dast

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
)

// ErrHarmful is wrapped by the refusal of a request whose payload would
// destroy data, read it in bulk, load the target or start a program there.
var ErrHarmful = errors.New("payload refused")

// harmful lists what a pentest request may not carry. It is a backstop for
// a model's mistake, not a security boundary: an encoded payload can pass
// it. The scope and the operator's authorization are the boundary.
var harmful = []struct {
	what string
	re   *regexp.Regexp
}{
	{"a statement that changes or deletes data", regexp.MustCompile(`(?i)\b(?:drop|truncate|alter)\s+(?:table|database|schema|user)\b|\bdelete\s+from\b|\binsert\s+into\b|\bupdate\s+\S+\s+set\b`)},
	{"a query that reads other tables", regexp.MustCompile(`(?i)\bunion\s+(?:all\s+|distinct\s+)?select\b|\binformation_schema\b|\bsqlite_master\b|\bpg_catalog\b`)},
	{"a database call that reaches files, programs or a delay", regexp.MustCompile(`(?i)\bxp_cmdshell\b|\binto\s+(?:out|dump)file\b|\bload_file\s*\(|\bpg_sleep\s*\(|\bbenchmark\s*\(|\bwaitfor\s+delay\b|\bsleep\s*\(`)},
	{"a command that deletes, stops or downloads", regexp.MustCompile("(?i)(?:^|[;&|`(\\s'\"])(?:rm\\s+-|rmdir\\s|del\\s+/|format\\s+[a-z]:|mkfs|dd\\s+if=|shutdown\\b|reboot\\b|kill(?:all)?\\s|(?:curl|wget)\\s|ncat?\\s+-?\\w|powershell\\b|chmod\\s|chown\\s)|/dev/tcp/|:\\(\\)\\s*\\{")},
	{"an entity expansion that exhausts memory", regexp.MustCompile(`(?is)<!ENTITY[^>]*>(?:.*?<!ENTITY[^>]*>){3}`)},
}

// checkPayload refuses a request whose URL, headers or body match harmful,
// as written and with URL encoding removed up to twice.
func checkPayload(rawURL string, headers map[string]string, body string) error {
	parts := []string{rawURL, body}
	for _, v := range headers {
		parts = append(parts, v)
	}
	for _, text := range parts {
		for range 3 {
			for _, h := range harmful {
				if h.re.MatchString(text) {
					return fmt.Errorf("%w, nothing was sent: it holds %s. Show the flaw with a harmless value instead, or report it without a proof", ErrHarmful, h.what)
				}
			}
			next, err := url.QueryUnescape(text)
			if err != nil || next == text {
				break
			}
			text = next
		}
	}
	return nil
}

// metadataHost matches the addresses where a cloud serves the credentials of
// the machine a target runs on. Making the target fetch one reaches a host
// the scope does not list, so it is refused on every target, a lab host too.
var metadataHost = regexp.MustCompile(`(?i)\b169\.254\.169\.254\b|\b169\.254\.170\.2\b|\b168\.63\.129\.16\b|\b100\.100\.100\.200\b|\bmetadata\.google\.internal\b|\bfd00:ec2::254\b|\b2852039166\b|\b0xa9fea9fe\b`)

// checkMetadata refuses a request that names a cloud metadata address in its
// URL, headers or body.
func checkMetadata(rawURL string, headers map[string]string, body string) error {
	parts := []string{rawURL, body}
	for _, v := range headers {
		parts = append(parts, v)
	}
	for _, text := range parts {
		for range 3 {
			if metadataHost.MatchString(text) {
				return fmt.Errorf("%w, nothing was sent: it names a cloud metadata address, which is a host outside the scope. Use an address on the target itself", ErrHarmful)
			}
			next, err := url.QueryUnescape(text)
			if err != nil || next == text {
				break
			}
			text = next
		}
	}
	return nil
}
