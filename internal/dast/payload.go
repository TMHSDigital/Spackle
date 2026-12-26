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
