// Package docmeta reads the metadata of public documents (PDF and Office
// Open XML: DOCX, XLSX, PPTX) without external tools: who wrote and last
// saved them, the software that made them, and the internal paths, host
// names and email addresses left in them. Everything here comes from an
// untrusted file and is treated as data.
package docmeta

import (
	"archive/zip"
	"bytes"
	hexpkg "encoding/hex"
	"encoding/xml"
	"errors"
	"github.com/TMHSDigital/spackle/internal/textx"
	"io"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode/utf16"
)

// Limits on what one document may cost.
const (
	maxDocSize  = 16 << 20 // the whole file
	maxPartSize = 4 << 20  // one part of an Office file, after decompression
	maxParts    = 200
	maxItems    = 20 // of each kind of item kept
)

// Meta is what a document reveals.
type Meta struct {
	Kind           string   `json:"kind"` // pdf, docx, xlsx or pptx
	Title          string   `json:"title,omitempty"`
	Author         string   `json:"author,omitempty"`
	LastModifiedBy string   `json:"last_modified_by,omitempty"`
	Creator        string   `json:"creator,omitempty"` // the software
	Producer       string   `json:"producer,omitempty"`
	Company        string   `json:"company,omitempty"`
	Paths          []string `json:"paths"`
	Hosts          []string `json:"hosts"`
	Emails         []string `json:"emails"`
}

// Empty reports whether the document revealed nothing worth reporting.
func (m Meta) Empty() bool {
	return m.Author == "" && m.LastModifiedBy == "" && m.Creator == "" && m.Producer == "" && m.Company == "" &&
		len(m.Paths) == 0 && len(m.Hosts) == 0 && len(m.Emails) == 0
}

// ErrUnsupported is returned for a file that is not a PDF or an Office Open
// XML document.
var ErrUnsupported = errors.New("not a PDF or Office Open XML document")

// Extract reads the metadata of one document.
func Extract(data []byte) (Meta, error) {
	if len(data) > maxDocSize {
		return Meta{}, errors.New("the document is larger than 16 MiB")
	}
	switch {
	case bytes.HasPrefix(data, []byte("%PDF-")):
		return pdf(data), nil
	case bytes.HasPrefix(data, []byte("PK\x03\x04")):
		return ooxml(data)
	}
	return Meta{}, ErrUnsupported
}

var (
	// A PDF literal string may contain balanced parentheses and escaped ones.
	pdfField = regexp.MustCompile(`/(Author|Creator|Producer|Title)\s*(\((?:\\.|[^\\)])*\)|<[0-9A-Fa-f\s]*>)`)
	xmpField = regexp.MustCompile(`(?s)<(xmp:CreatorTool|pdf:Producer|dc:creator|dc:title)[^>]*>(.*?)</(?:xmp:CreatorTool|pdf:Producer|dc:creator|dc:title)>`)
	rdfLi    = regexp.MustCompile(`(?s)<rdf:li[^>]*>(.*?)</rdf:li>`)
	tagRe    = regexp.MustCompile(`<[^>]+>`)

	winPath  = regexp.MustCompile(`(?i)\b[a-z]:\\(?:[^\\/:*?"<>|\s;()\x00]{1,80}\\){1,12}[^\\/:*?"<>|\s;()\x00]{0,80}`)
	uncPath  = regexp.MustCompile(`\\\\[A-Za-z0-9][A-Za-z0-9.\-]{0,62}\\[^\\/:*?"<>|\s;()\x00]{1,80}(?:\\[^\\/:*?"<>|\s;()\x00]{1,80}){0,10}`)
	unixHome = regexp.MustCompile(`/(?:home|Users)/[A-Za-z0-9._\-]{1,40}(?:/[A-Za-z0-9._\- ]{1,80}){0,10}`)
	emailRe  = regexp.MustCompile(`[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,200}\.[A-Za-z]{2,24}`)
	fileURL  = regexp.MustCompile(`(?i)file:/{2,3}([A-Za-z0-9][A-Za-z0-9.\-]{0,62})/`)
)

func pdf(data []byte) Meta {
	m := Meta{Kind: "pdf"}
	set := func(field, v string) {
		v = clean(v)
		if v == "" {
			return
		}
		switch field {
		case "Author", "dc:creator":
			if m.Author == "" {
				m.Author = v
			}
		case "Creator", "xmp:CreatorTool":
			if m.Creator == "" {
				m.Creator = v
			}
		case "Producer", "pdf:Producer":
			if m.Producer == "" {
				m.Producer = v
			}
		case "Title", "dc:title":
			if m.Title == "" {
				m.Title = v
			}
		}
	}
	for _, f := range pdfField.FindAllSubmatch(data, 50) {
		set(string(f[1]), pdfString(f[2]))
	}
	for _, f := range xmpField.FindAllSubmatch(data, 50) {
		v := string(f[2])
		if li := rdfLi.FindStringSubmatch(v); li != nil {
			v = li[1]
		}
		set(string(f[1]), tagRe.ReplaceAllString(v, ""))
	}
	scanText(&m, data)
	return m.finish()
}

// pdfString decodes a PDF literal (parenthesized) or hex string.
func pdfString(raw []byte) string {
	if len(raw) < 2 {
		return ""
	}
	if raw[0] == '<' {
		hex := strings.Map(func(r rune) rune {
			if strings.ContainsRune("0123456789abcdefABCDEF", r) {
				return r
			}
			return -1
		}, string(raw[1:len(raw)-1]))
		b, err := hexpkg.DecodeString(hex[:len(hex)&^1])
		if err != nil {
			return ""
		}
		return decodeText(b)
	}
	s := raw[1 : len(raw)-1]
	var b []byte
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
			switch s[i] {
			case 'n':
				b = append(b, '\n')
			case 'r', 't', 'b', 'f':
				b = append(b, ' ')
			default:
				b = append(b, s[i])
			}
			continue
		}
		b = append(b, s[i])
	}
	return decodeText(b)
}

// decodeText decodes UTF-16 with a byte order mark, and anything else as
// it is.
func decodeText(b []byte) string {
	if len(b) >= 2 && b[0] == 0xFE && b[1] == 0xFF {
		u := make([]uint16, 0, len(b)/2)
		for i := 2; i+1 < len(b); i += 2 {
			u = append(u, uint16(b[i])<<8|uint16(b[i+1]))
		}
		return string(utf16.Decode(u))
	}
	return string(b)
}

// coreProps and appProps are the parts of docProps/core.xml and app.xml
// that are read.
type coreProps struct {
	Title          string `xml:"title"`
	Creator        string `xml:"creator"`
	LastModifiedBy string `xml:"lastModifiedBy"`
}

type appProps struct {
	Application string `xml:"Application"`
	AppVersion  string `xml:"AppVersion"`
	Company     string `xml:"Company"`
}

func ooxml(data []byte) (Meta, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return Meta{}, ErrUnsupported
	}
	m := Meta{}
	parts := 0
	for _, f := range zr.File {
		name := f.Name
		switch {
		case strings.HasPrefix(name, "word/"):
			m.Kind = "docx"
		case strings.HasPrefix(name, "xl/"):
			m.Kind = "xlsx"
		case strings.HasPrefix(name, "ppt/"):
			m.Kind = "pptx"
		}
		if !strings.HasSuffix(name, ".xml") && !strings.HasSuffix(name, ".rels") {
			continue
		}
		if parts++; parts > maxParts {
			break
		}
		rc, err := f.Open()
		if err != nil {
			continue
		}
		body, err := io.ReadAll(io.LimitReader(rc, maxPartSize))
		_ = rc.Close()
		if err != nil {
			continue
		}
		switch name {
		case "docProps/core.xml":
			var c coreProps
			if xml.Unmarshal(body, &c) == nil {
				m.Title, m.Author, m.LastModifiedBy = clean(c.Title), clean(c.Creator), clean(c.LastModifiedBy)
			}
		case "docProps/app.xml":
			var a appProps
			if xml.Unmarshal(body, &a) == nil {
				m.Creator = clean(strings.TrimSpace(a.Application + " " + a.AppVersion))
				m.Company = clean(a.Company)
			}
		}
		scanText(&m, body)
	}
	if m.Kind == "" {
		return Meta{}, ErrUnsupported
	}
	return m.finish(), nil
}

// scanText collects paths, host names and email addresses in the raw text
// of a document part.
func scanText(m *Meta, b []byte) {
	s := string(b)
	for _, re := range []*regexp.Regexp{winPath, uncPath, unixHome} {
		for _, p := range re.FindAllString(s, maxItems) {
			add(&m.Paths, strings.TrimSpace(p))
			if strings.HasPrefix(p, `\\`) {
				host, _, _ := strings.Cut(p[2:], `\`)
				add(&m.Hosts, strings.ToLower(host))
			}
		}
	}
	for _, f := range fileURL.FindAllStringSubmatch(s, maxItems) {
		if h := strings.ToLower(f[1]); h != "localhost" {
			add(&m.Hosts, h)
		}
	}
	for _, e := range emailRe.FindAllString(s, maxItems) {
		if !strings.HasSuffix(strings.ToLower(e), ".xml") && !strings.HasSuffix(strings.ToLower(e), ".png") {
			add(&m.Emails, strings.ToLower(e))
		}
	}
}

func add(list *[]string, v string) {
	if v != "" && len(*list) < maxItems && !slices.Contains(*list, v) {
		*list = append(*list, v)
	}
}

// clean makes a value from the document printable and short.
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0xfeff {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	return textx.Cut(s, 200)
}

func (m Meta) finish() Meta {
	for _, l := range []*[]string{&m.Paths, &m.Hosts, &m.Emails} {
		if *l == nil {
			*l = []string{}
		}
		sort.Strings(*l)
	}
	return m
}

// MaskName keeps the first character of a person's name: "Jane Doe"
// becomes "J***". Names and email addresses from documents are masked in
// every finding, because a list of staff names and usernames is what a
// password-spraying attacker wants.
func MaskName(s string) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) == 0 {
		return ""
	}
	return string(r[:1]) + "***"
}

// MaskEmail keeps the first character of the local part and the domain.
func MaskEmail(email string) string {
	local, domain, ok := strings.Cut(email, "@")
	if !ok || local == "" {
		return "***"
	}
	return string([]rune(local)[:1]) + "***@" + domain
}

// MaskPath hides the user name in a path under a home directory
// (C:\Users\jdoe\..., /home/jdoe/...), and keeps the rest.
func MaskPath(p string) string {
	for _, prefix := range []string{`\Users\`, `\users\`, `/Users/`, `/home/`, `\Documents and Settings\`} {
		i := strings.Index(p, prefix)
		if i < 0 {
			continue
		}
		start := i + len(prefix)
		end := strings.IndexAny(p[start:], `\/`)
		if end < 0 {
			end = len(p) - start
		}
		return p[:start] + MaskName(p[start:start+end]) + p[start+end:]
	}
	return p
}
