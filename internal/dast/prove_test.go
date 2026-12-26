package dast

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// proveApp is a fixture with one flaw per proof kind. The lab flaws
// (sql and command) only "work" when labMode is on, standing in for a
// target the operator marks non-production.
func proveApp(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	// Reflected XSS: the value is written into HTML unescaped.
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, "<html><body>%s</body></html>", r.URL.Query().Get("x"))
	})
	// Template injection: "NxM" is evaluated.
	mul := regexp.MustCompile(`(\d+)\s*\*\s*(\d+)`)
	mux.HandleFunc("/calc", func(w http.ResponseWriter, r *http.Request) {
		expr := r.URL.Query().Get("expr")
		out := expr
		if m := mul.FindStringSubmatch(expr); m != nil {
			a, _ := strconv.Atoi(m[1])
			b, _ := strconv.Atoi(m[2])
			out = strconv.Itoa(a * b)
		}
		fmt.Fprintf(w, "result: %s", out)
	})
	// Open redirect.
	mux.HandleFunc("/go", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, r.URL.Query().Get("to"), http.StatusFound)
	})
	// Path traversal: any "passwd" path returns a passwd-shaped file.
	mux.HandleFunc("/download", func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Query().Get("file"), "passwd") {
			fmt.Fprint(w, "root:x:0:0:root:/root:/bin/bash\n")
			return
		}
		fmt.Fprint(w, "not found")
	})
	// SQL injection (lab): a "UNION SELECT a*b" style query returns the product.
	mux.HandleFunc("/q", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("id")
		out := "row"
		if m := mul.FindStringSubmatch(q); m != nil && strings.Contains(strings.ToUpper(q), "UNION SELECT") {
			a, _ := strconv.Atoi(m[1])
			b, _ := strconv.Atoi(m[2])
			out = strconv.Itoa(a * b)
		}
		fmt.Fprintf(w, "<rows>%s</rows>", out)
	})
	// Command injection (lab): ";echo MARKER" runs and prints the marker.
	mux.HandleFunc("/ping", func(w http.ResponseWriter, r *http.Request) {
		host := r.URL.Query().Get("host")
		out := "pinged " + host
		if i := strings.Index(host, "echo "); i >= 0 {
			out = strings.TrimSpace(host[i+len("echo "):])
		}
		fmt.Fprint(w, out)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func proverFor(t *testing.T, srv *httptest.Server, lab bool) (*Prover, *Client) {
	t.Helper()
	extra := "requests_per_second = 50\nallow_unsafe_methods = true\n"
	if lab {
		extra += fmt.Sprintf("lab_hosts = [%q]\n", hostOf(t, srv.URL))
	}
	c := clientFor(t, srv.URL, extra, ClientOptions{Sleep: func(time.Duration) {}})
	base, _ := url.Parse(srv.URL)
	return NewProver(c, base), c
}

func run(t *testing.T, p *Prover, a proveArgs) (LiveProof, string) {
	t.Helper()
	proof, why, err := p.run(context.Background(), a)
	if err != nil {
		t.Fatalf("prove %s: %v", a.Kind, err)
	}
	return proof, why
}

func TestProveHarmlessKinds(t *testing.T) {
	srv := proveApp(t)
	p, _ := proverFor(t, srv, false)
	cases := []proveArgs{
		{Kind: ProofHTMLMarker, URL: "/echo?x={{marker}}"},
		{Kind: ProofComputed, URL: "/calc?expr={{a}}*{{b}}"},
		{Kind: ProofRedirectHost, URL: "/go?to=https://{{host}}/"},
		{Kind: ProofSystemFile, URL: "/download?file=../../../../etc/passwd"},
	}
	for _, a := range cases {
		proof, why := run(t, p, a)
		if why != "" {
			t.Errorf("%s did not hold on the flawed fixture: %s", a.Kind, why)
			continue
		}
		if proof.ID == "" || len(proof.Exchanges) == 0 {
			t.Errorf("%s held but has no id or exchanges: %+v", a.Kind, proof)
		}
		if !proof.Demonstrates(proofClasses[a.Kind][0], proof.Method, proof.Path) {
			t.Errorf("%s does not demonstrate its own class at %s %s", a.Kind, proof.Method, proof.Path)
		}
	}
}

func TestProveHTMLMarkerDoesNotHoldWhenEscaped(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		// Escaped: the marker's angle brackets do not survive.
		fmt.Fprintf(w, "<html>%s</html>", strings.ReplaceAll(r.URL.Query().Get("x"), "<", "&lt;"))
	}))
	t.Cleanup(srv.Close)
	p, _ := proverFor(t, srv, false)
	if _, why := run(t, p, proveArgs{Kind: ProofHTMLMarker, URL: "/?x={{marker}}"}); why == "" {
		t.Error("html_marker held against an escaping server")
	}
}

func TestLabProofsRefusedOffLab(t *testing.T) {
	srv := proveApp(t)
	p, _ := proverFor(t, srv, false) // no lab_hosts
	for _, a := range []proveArgs{
		{Kind: ProofSQLRead, URL: "/q?id=1 UNION SELECT {{a}}*{{b}}"},
		{Kind: ProofCommandRun, URL: "/ping?host=x;echo {{marker}}"},
	} {
		_, _, err := p.run(context.Background(), a)
		if err == nil || !strings.Contains(err.Error(), "non-production") {
			t.Errorf("%s off a lab host: err = %v, want a refusal naming non-production", a.Kind, err)
		}
	}
}

func TestLabProofsHoldOnLab(t *testing.T) {
	srv := proveApp(t)
	p, _ := proverFor(t, srv, true)
	for _, a := range []proveArgs{
		{Kind: ProofSQLRead, URL: "/q?id=1+UNION+SELECT+{{a}}*{{b}}"},
		{Kind: ProofCommandRun, URL: "/ping?host=x|echo+{{marker}}"},
	} {
		proof, why := run(t, p, a)
		if why != "" {
			t.Errorf("%s did not hold on the lab fixture: %s", a.Kind, why)
			continue
		}
		if !proof.Demonstrates(proofClasses[a.Kind][0], proof.Method, proof.Path) {
			t.Errorf("%s does not demonstrate its class", a.Kind)
		}
	}
}

func TestProveToolFiltersDestructivePayloadOffLab(t *testing.T) {
	srv := proveApp(t)
	p, _ := proverFor(t, srv, false)
	_, _, err := p.run(context.Background(), proveArgs{Kind: ProofHTMLMarker, URL: "/echo?x={{marker}}&d=1;DROP TABLE t"})
	if err == nil || !strings.Contains(err.Error(), "refused") {
		t.Errorf("a destructive payload off a lab host was not refused: %v", err)
	}
}
