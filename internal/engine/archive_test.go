package engine

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/TMHSDigital/spackle/internal/finding"
)

const docPDF = "%PDF-1.7\n1 0 obj\n<< /Author (Jane Doe) /Creator (Microsoft Word 2016) >>\nendobj\n" +
	"2 0 obj\n<< /Length 80 >>\nstream\n(Saved from C:\\Users\\jdoe\\Documents\\minutes.docx and \\\\fileserver01\\clerk\\x.docx)\nendstream\nendobj\n%%EOF\n"

// With a recorded archive answer, the archived in-scope paths become crawl
// seeds and are counted in the report; the documents the crawl finds are
// read for their metadata, with names masked.
func TestArchiveSeedsAndDocumentMetadata(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body><a href="/minutes.pdf">minutes</a></body></html>`)
	})
	mux.HandleFunc("/old-admin/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<html><body>old admin tool</body></html>")
	})
	mux.HandleFunc("/minutes.pdf", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/pdf")
		_, _ = w.Write([]byte(docPDF))
	})
	app := httptest.NewServer(mux)
	t.Cleanup(app.Close)

	var asked []string
	archive := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.Query().Get("url"))
		host := strings.TrimSuffix(r.URL.Query().Get("url"), "/*")
		fmt.Fprintf(w, `[["original"],["http://%[1]s/old-admin/"],["http://%[1]s/style.css"],["http://%[1]s/gone-page"],["http://elsewhere.test/x"]]`, host)
	}))
	t.Cleanup(archive.Close)

	o := liveOpts(t, app.URL)
	o.ScopeFile, o.Yes = scopeFile(t, app.URL), true
	o.Archive, o.Documents = true, true
	o.archiveBase = archive.URL + "/"
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if len(asked) != 1 {
		t.Fatalf("archive asked %v", asked)
	}
	want := "4 URL(s) under 127.0.0.1; 2 in-scope path(s) were added to the crawl"
	if !slices.ContainsFunc(res.Run.Notes, func(n string) bool { return strings.Contains(n, want) }) {
		t.Errorf("notes lack %q: %v", want, res.Run.Notes)
	}
	if !slices.ContainsFunc(res.Run.Notes, func(n string) bool { return strings.Contains(n, "1 of the archived paths still respond") }) {
		t.Errorf("notes lack the count of live archived paths: %v", res.Run.Notes)
	}
	i := slices.IndexFunc(res.Run.Findings, func(f finding.Finding) bool { return slices.Contains(f.Origin, "documents:document-metadata") })
	if i < 0 {
		t.Fatalf("no document finding: %+v", res.Run.Findings)
	}
	f := res.Run.Findings[i]
	text := f.Title + " " + f.Flaw.Description + " " + f.Proof.Result
	for _, want := range []string{"J***", `C:\Users\j***\Documents`, "fileserver01", "Microsoft Word 2016"} {
		if !strings.Contains(text, want) {
			t.Errorf("finding lacks %q: %s", want, text)
		}
	}
	if strings.Contains(text, "Jane") || strings.Contains(text, "jdoe") {
		t.Errorf("a name is not masked: %s", text)
	}
}
