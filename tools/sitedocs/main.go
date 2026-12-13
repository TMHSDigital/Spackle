// Command sitedocs renders the published documentation, the Markdown files at
// the top level of docs/, as pages of the project site, and writes the site's
// sitemap.xml. The pages workflow runs it when it assembles the site:
//
//	go run ./tools/sitedocs -out _site
//
// Each page shares the header, footer and stylesheet of docs/index.html and
// loads no scripts. Links between published documents stay on the site; links
// to other repository files go to GitHub. Raw HTML in the Markdown is not
// rendered. docs/superpowers/ is not published.
package main

import (
	"bytes"
	"embed"
	"encoding/xml"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/extension"
	east "github.com/yuin/goldmark/extension/ast"
	"github.com/yuin/goldmark/text"
)

// repoURL is where links to unpublished repository files point, on main.
const repoURL = "https://github.com/TMHSDigital/Spackle"

// docLabels orders the documentation navigation and gives each page a short
// label. A published document missing here is listed after these, under its
// title.
var docLabels = []struct{ file, label string }{
	{"config.md", "Configuration"},
	{"findings.md", "Findings"},
	{"ci.md", "CI"},
	{"mcp.md", "MCP"},
	{"active-directory.md", "Active Directory"},
	{"mailtest.md", "Mail filter test"},
	{"m365.md", "Microsoft 365"},
	{"recon.md", "Recon"},
	{"network.md", "Network"},
	{"images.md", "Container images"},
	{"posture.md", "Posture"},
	{"exposure.md", "Exposure"},
	{"engagements.md", "Engagements"},
	{"scorecard.md", "Scorecard"},
	{"benchmark.md", "Benchmark"},
	{"comparison.md", "Comparison"},
	{"ARCHITECTURE.md", "Architecture"},
	{"THREAT_MODEL.md", "Threat model"},
	{"PRIVACY.md", "Privacy"},
}

//go:embed page.html.tmpl
var templates embed.FS

var pageTemplate = template.Must(template.ParseFS(templates, "page.html.tmpl"))

func main() {
	out := flag.String("out", "_site", "directory to write the pages and sitemap.xml to")
	root := flag.String("root", ".", "repository root")
	flag.Parse()
	if _, err := build(*root, *out); err != nil {
		fmt.Fprintln(os.Stderr, "sitedocs:", err)
		os.Exit(1)
	}
}

// site is what every page shares.
type site struct {
	base   string // the site's base URL, ending in a slash
	header string // the landing page's header, links made to work from a page
	footer string // the landing page's footer
	pages  []page // the published documents, in navigation order
}

type page struct {
	file  string // the Markdown file name in docs/, such as config.md
	out   string // the page's file name and relative URL, such as config.html
	label string // the page's name in the navigation
}

// build renders every published document under root/docs into out and writes
// out/sitemap.xml.
func build(root, out string) (*site, error) {
	docs := filepath.Join(root, "docs")
	s, err := loadSite(docs)
	if err != nil {
		return nil, err
	}
	isDir := func(repoPath string) bool {
		fi, err := os.Stat(filepath.Join(root, filepath.FromSlash(repoPath)))
		return err == nil && fi.IsDir()
	}
	if err := os.MkdirAll(out, 0o755); err != nil { //nolint:gosec // the site is published, so its files are world-readable
		return nil, err
	}
	for _, p := range s.pages {
		src, err := os.ReadFile(filepath.Join(docs, p.file)) //nolint:gosec // a document listed from docs/
		if err != nil {
			return nil, err
		}
		html, err := s.renderPage(p, src, isDir)
		if err != nil {
			return nil, fmt.Errorf("docs/%s: %w", p.file, err)
		}
		if err := os.WriteFile(filepath.Join(out, p.out), html, 0o644); err != nil { //nolint:gosec // a page of the published site
			return nil, err
		}
	}
	if err := os.WriteFile(filepath.Join(out, "sitemap.xml"), s.sitemap(), 0o644); err != nil { //nolint:gosec // as above
		return nil, err
	}
	return s, nil
}

var (
	canonicalLink = regexp.MustCompile(`<link rel="canonical" href="([^"]+/)">`)
	headerBlock   = regexp.MustCompile(`(?s)<header class="top">.*?</header>`)
	footerBlock   = regexp.MustCompile(`(?s)<footer>.*?</footer>`)
)

// loadSite reads the base URL, header and footer from docs/index.html, so the
// pages cannot drift from the landing page, and lists the published documents.
func loadSite(docs string) (*site, error) {
	index, err := os.ReadFile(filepath.Join(docs, "index.html")) //nolint:gosec // docs/index.html under the root given on the command line
	if err != nil {
		return nil, err
	}
	index = bytes.ReplaceAll(index, []byte("\r\n"), []byte("\n"))
	s := &site{}
	m := canonicalLink.FindSubmatch(index)
	if m == nil {
		return nil, errors.New(`docs/index.html has no <link rel="canonical" href=".../"> to take the site's base URL from`)
	}
	s.base = string(m[1])
	header := headerBlock.Find(index)
	footer := footerBlock.Find(index)
	if header == nil || footer == nil {
		return nil, errors.New(`docs/index.html has no <header class="top"> or no <footer>`)
	}
	// The landing page's section links are anchors on that page.
	s.header = strings.ReplaceAll(string(header), `href="#`, `href="./#`)
	s.footer = strings.ReplaceAll(string(footer), `href="#`, `href="./#`)

	files, err := filepath.Glob(filepath.Join(docs, "*.md"))
	if err != nil {
		return nil, err
	}
	known := map[string]bool{}
	for _, f := range files {
		known[filepath.Base(f)] = true
	}
	for _, d := range docLabels {
		if known[d.file] {
			s.pages = append(s.pages, page{file: d.file, out: pageName(d.file), label: d.label})
			delete(known, d.file)
		}
	}
	var rest []string
	for f := range known {
		rest = append(rest, f)
	}
	sort.Strings(rest)
	for _, f := range rest {
		src, err := os.ReadFile(filepath.Join(docs, f)) //nolint:gosec // a document listed from docs/
		if err != nil {
			return nil, err
		}
		title, _, err := renderMarkdown(src, "docs", nil, func(string) bool { return false })
		if err != nil {
			return nil, err
		}
		s.pages = append(s.pages, page{file: f, out: pageName(f), label: title})
	}
	return s, nil
}

func pageName(file string) string { return strings.TrimSuffix(file, ".md") + ".html" }

// published maps the repository path of each published document to its page.
func (s *site) published() map[string]string {
	m := map[string]string{}
	for _, p := range s.pages {
		m["docs/"+p.file] = p.out
	}
	return m
}

type navLink struct {
	Href, Label string
	Current     bool
}

// renderPage renders one document as a complete page of the site.
func (s *site) renderPage(p page, src []byte, isDir func(string) bool) ([]byte, error) {
	title, body, err := renderMarkdown(src, "docs", s.published(), isDir)
	if err != nil {
		return nil, err
	}
	if title == "" {
		return nil, errors.New("the document has no heading to take the page title from")
	}
	var nav []navLink
	for _, q := range s.pages {
		nav = append(nav, navLink{Href: q.out, Label: q.label, Current: q.out == p.out})
	}
	var buf bytes.Buffer
	err = pageTemplate.Execute(&buf, struct {
		Title, Canonical, Source, SourceURL string
		Header, Footer, Body                template.HTML
		Nav                                 []navLink
	}{
		Title:     title,
		Canonical: s.base + p.out,
		Source:    "docs/" + p.file,
		SourceURL: repoURL + "/blob/main/docs/" + p.file,
		Header:    template.HTML(s.header), //nolint:gosec // taken from docs/index.html, which is ours
		Footer:    template.HTML(s.footer), //nolint:gosec // as above
		Body:      template.HTML(body),     //nolint:gosec // goldmark output with raw HTML and unsafe URLs left out
		Nav:       nav,
	})
	return buf.Bytes(), err
}

// sitemap lists the home page and every document page.
func (s *site) sitemap() []byte {
	var b bytes.Buffer
	b.WriteString(xml.Header)
	b.WriteString(`<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">` + "\n")
	urls := []string{s.base}
	for _, p := range s.pages {
		urls = append(urls, s.base+p.out)
	}
	for _, u := range urls {
		b.WriteString("  <url>\n    <loc>")
		_ = xml.EscapeText(&b, []byte(u))
		b.WriteString("</loc>\n  </url>\n")
	}
	b.WriteString("</urlset>\n")
	return b.Bytes()
}

// markdown is GitHub-flavored Markdown without raw HTML: goldmark leaves raw
// HTML and dangerous link destinations out unless told otherwise, and this
// never tells it. Table alignment is set as a class by renderMarkdown, since
// the style attribute goldmark would write is blocked by the pages' CSP.
var markdown = goldmark.New(goldmark.WithExtensions(
	extension.NewTable(extension.WithTableCellAlignMethod(extension.TableCellAlignNone)),
	extension.Strikethrough,
	extension.Linkify,
	extension.TaskList,
))

// renderMarkdown renders one document found in the repository directory
// fromDir. It returns the text of its first heading and the HTML. Links to a
// published document become its page; published maps repository paths to
// pages. Headings get the ids GitHub would give them, so anchors written for
// GitHub work on the site.
func renderMarkdown(src []byte, fromDir string, published map[string]string, isDir func(string) bool) (string, []byte, error) {
	src = bytes.ReplaceAll(src, []byte("\r\n"), []byte("\n"))
	doc := markdown.Parser().Parse(text.NewReader(src))
	ids := newHeadingIDs()
	title := ""
	err := ast.Walk(doc, func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering {
			return ast.WalkContinue, nil
		}
		switch n := n.(type) {
		case *ast.Heading:
			var b strings.Builder
			plainText(n, src, &b)
			if title == "" {
				title = strings.TrimSpace(b.String())
			}
			n.SetAttributeString("id", []byte(ids.next(b.String())))
		case *ast.Link:
			n.Destination = []byte(rewriteLink(string(n.Destination), fromDir, published, isDir))
		case *east.TableCell:
			switch n.Alignment {
			case east.AlignLeft:
				n.SetAttributeString("class", []byte("al"))
			case east.AlignRight:
				n.SetAttributeString("class", []byte("ar"))
			case east.AlignCenter:
				n.SetAttributeString("class", []byte("ac"))
			}
		}
		return ast.WalkContinue, nil
	})
	if err != nil {
		return "", nil, err
	}
	var buf bytes.Buffer
	if err := markdown.Renderer().Render(&buf, src, doc); err != nil {
		return "", nil, err
	}
	return title, buf.Bytes(), nil
}

// plainText appends the text of n's inline content, as a reader sees it.
func plainText(n ast.Node, src []byte, b *strings.Builder) {
	for c := n.FirstChild(); c != nil; c = c.NextSibling() {
		switch c := c.(type) {
		case *ast.Text:
			b.Write(c.Segment.Value(src))
			if c.SoftLineBreak() || c.HardLineBreak() {
				b.WriteByte(' ')
			}
		case *ast.String:
			b.Write(c.Value)
		case *ast.AutoLink:
			b.Write(c.Label(src))
		case *ast.RawHTML:
		default:
			plainText(c, src, b)
		}
	}
}

// rewriteLink returns where a link written in a document in the repository
// directory fromDir should point on the site. A link to a published document
// becomes its page; a link to another repository path becomes that path on
// GitHub, on main. External URLs, anchors on the same page and paths outside
// the repository are left as they are.
func rewriteLink(dest, fromDir string, published map[string]string, isDir func(string) bool) string {
	p, frag, hasFrag := strings.Cut(dest, "#")
	if p == "" || strings.HasPrefix(p, "//") || strings.Contains(p, ":") {
		return dest
	}
	p, _, _ = strings.Cut(p, "?")
	var repoPath string
	if strings.HasPrefix(p, "/") {
		repoPath = path.Clean(strings.TrimPrefix(p, "/"))
	} else {
		repoPath = path.Clean(path.Join(fromDir, p))
	}
	if repoPath == ".." || strings.HasPrefix(repoPath, "../") {
		return dest
	}
	suffix := ""
	if hasFrag {
		suffix = "#" + frag
	}
	if page, ok := published[repoPath]; ok {
		return page + suffix
	}
	if repoPath == "." {
		return repoURL + suffix
	}
	kind := "blob"
	if isDir(repoPath) {
		kind = "tree"
	}
	return repoURL + "/" + kind + "/main/" + repoPath + suffix
}

// headingIDs gives headings the ids GitHub gives them: the text lowercased,
// with spaces turned into hyphens and punctuation other than hyphens and
// underscores dropped, and -1, -2 and so on appended to repeats.
type headingIDs struct {
	used  map[string]bool
	count map[string]int
}

func newHeadingIDs() *headingIDs {
	// The page wrapper uses these.
	return &headingIDs{used: map[string]bool{"top": true, "main": true}, count: map[string]int{}}
}

func (h *headingIDs) next(heading string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(heading)) {
		switch {
		case unicode.IsLetter(r), unicode.IsDigit(r), unicode.IsMark(r), r == '-', unicode.Is(unicode.Pc, r):
			b.WriteRune(r)
		case r == ' ':
			b.WriteByte('-')
		}
	}
	base := b.String()
	if base == "" {
		base = "section"
	}
	for i := h.count[base]; ; i++ {
		id := base
		if i > 0 {
			id = fmt.Sprintf("%s-%d", base, i)
		}
		if !h.used[id] {
			h.used[id] = true
			h.count[base] = i + 1
			return id
		}
	}
}
