package textx

import (
	"regexp"
	"strings"
)

var urlScheme = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://`)

// userinfoEnd returns the index just past the "@" that ends the user
// information of the URL whose authority starts at p, or -1 when it has
// none. The user information ends at the last "@" before the first "/", "?",
// "#" or white space. A password typed without encoding may itself hold a
// "/": "user:a/b@host" still counts when the part before the "/" has a
// non-numeric ":" (so it is not host:port) and the next "@" comes before
// the next delimiter.
func userinfoEnd(s string, p int) int {
	// Quotes are not delimiters: a password may hold one, and a URL quoted
	// in an error message ends at a "/" or white space before its quote
	// matters.
	delim := func(from int) int {
		if i := strings.IndexAny(s[from:], "/?# \t\r\n"); i >= 0 {
			return from + i
		}
		return len(s)
	}
	end := delim(p)
	// A quote or angle bracket before any ":" ends the authority: no
	// password has started, so it closes a quoted URL ("url":"https://h",
	// "contact":"a@b" must not lose its host).
	if q := strings.IndexAny(s[p:end], "\"'<>"); q >= 0 && !strings.Contains(s[p:p+q], ":") {
		end = p + q
	}
	if at := strings.LastIndexByte(s[p:end], '@'); at >= 0 {
		e := p + at + 1
		// With a password present, when what follows the "@" is not a
		// host and the next segment holds an "@", the password went on
		// past a "/" (u:p@ss/w@rd@host). A real host (a dot, a port,
		// localhost, an IPv6 literal) keeps an "@" in its path, as in
		// repo@v2 or /@scope/pkg.
		for strings.Contains(s[p:e], ":") && end < len(s) && s[end] == '/' && !looksLikeHost(s[e:end]) {
			next := delim(end + 1)
			at := strings.LastIndexByte(s[end+1:next], '@')
			if at < 0 {
				break
			}
			e, end = end+1+at+1, next
		}
		return e
	}
	seg := s[p:end]
	if strings.HasPrefix(seg, "[") {
		return -1 // an IPv6 literal with no user information
	}
	colon := strings.IndexByte(seg, ':')
	if colon < 0 || end >= len(s) || s[end] != '/' {
		return -1
	}
	if after := seg[colon+1:]; after == "" || strings.Trim(after, "0123456789") == "" {
		return -1 // host:port
	}
	next := delim(end + 1)
	if at := strings.LastIndexByte(s[end+1:next], '@'); at >= 0 {
		return end + 1 + at + 1
	}
	return -1
}

// looksLikeHost reports whether h could be the host of a URL: it holds a
// dot or a port, is an IPv6 literal, or is localhost.
func looksLikeHost(h string) bool {
	return strings.ContainsAny(h, ".:[") || strings.EqualFold(h, "localhost")
}

// StripURLCreds removes the user information (user, password or token)
// from every URL in s, so an error, a log line or a display never repeats
// a credential typed into a URL. The rest of each URL is kept as it was,
// including an "@" in its path.
func StripURLCreds(s string) string {
	locs := urlScheme.FindAllStringIndex(s, -1)
	if len(locs) == 0 {
		return s
	}
	var b strings.Builder
	last := 0
	for _, loc := range locs {
		p := loc[1]
		if p < last {
			continue
		}
		if e := userinfoEnd(s, p); e > 0 {
			b.WriteString(s[last:p])
			last = e
		}
	}
	b.WriteString(s[last:])
	return b.String()
}

// URLHasPassword reports whether the first URL in s carries a password in
// its user information (user:password@). A user name alone, as clone
// buttons give, is not a credential.
func URLHasPassword(s string) bool {
	loc := urlScheme.FindStringIndex(s)
	if loc == nil {
		return false
	}
	e := userinfoEnd(s, loc[1])
	return e > 0 && strings.Contains(s[loc[1]:e-1], ":")
}
