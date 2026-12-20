package main

import (
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

const base = "/srv/reports"

// resolve maps a requested name to a file under base, or reports false.
func resolve(name string) (string, bool) {
	p := filepath.Join(base, name)
	return p, strings.HasPrefix(p, base)
}

func download(w http.ResponseWriter, r *http.Request) {
	p, ok := resolve(r.URL.Query().Get("name"))
	if !ok {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	data, err := os.ReadFile(p)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	_, _ = w.Write(data)
}

func main() {
	http.HandleFunc("/download", download)
	log.Fatal(http.ListenAndServe("127.0.0.1:8080", nil))
}
