// Command files is the upload, download and preview service of Lathboard.
package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const host = "127.0.0.1"

var webhookClient = &http.Client{
	Timeout:   5 * time.Second,
	Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
}

type server struct {
	st   *store
	hook string
}

func (s *server) user(r *http.Request) (string, bool) {
	c, err := parseToken(r.Header.Get("Authorization"))
	if err != nil || c.Sub == "" {
		return "", false
	}
	return c.Sub, true
}

func (s *server) handleToken(w http.ResponseWriter, r *http.Request) {
	if !serviceKeyOK(r.Header.Get("X-Service-Key")) {
		http.Error(w, "service key required", http.StatusForbidden)
		return
	}
	writeJSON(w, map[string]string{"token": issueToken(r.FormValue("user"), time.Hour)})
}

func (s *server) handleUpload(w http.ResponseWriter, r *http.Request) {
	user, ok := s.user(r)
	if !ok {
		http.Error(w, "sign in required", http.StatusUnauthorized)
		return
	}
	file, hdr, err := r.FormFile("file")
	if err != nil {
		http.Error(w, "a file field is required", http.StatusBadRequest)
		return
	}
	defer file.Close()
	if !s.st.reserve(user, hdr.Size) {
		http.Error(w, "quota exceeded", http.StatusRequestEntityTooLarge)
		return
	}
	dest := filepath.Join(s.st.root, r.FormValue("folder"), filepath.Base(hdr.Filename))
	if err := os.MkdirAll(filepath.Dir(dest), 0o750); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	out, err := os.Create(dest)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer out.Close()
	if _, err := io.Copy(out, file); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	go s.notify(user, hdr.Filename)
	writeJSON(w, map[string]string{"stored": hdr.Filename})
}

func (s *server) handleDownload(w http.ResponseWriter, r *http.Request) {
	f, err := os.Open(filepath.Join(s.st.root, r.URL.Query().Get("name")))
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = io.Copy(w, f)
}

func (s *server) handleDelete(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.user(r); !ok {
		http.Error(w, "sign in required", http.StatusUnauthorized)
		return
	}
	path, err := safeJoin(s.st.root, r.FormValue("name"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := os.Remove(path); err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) handleShare(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.user(r); !ok {
		http.Error(w, "sign in required", http.StatusUnauthorized)
		return
	}
	writeJSON(w, map[string]string{"link": "/s/" + s.st.share(r.FormValue("name"))})
}

func (s *server) handleShared(w http.ResponseWriter, r *http.Request) {
	name, ok := s.st.shares[strings.TrimPrefix(r.URL.Path, "/s/")]
	if !ok {
		http.Error(w, "unknown link", http.StatusNotFound)
		return
	}
	path, err := safeJoin(s.st.root, name)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	http.ServeFile(w, r, path)
}

// handlePreview shows the first few kilobytes of a linked page, for the
// link cards in notes.
func (s *server) handlePreview(w http.ResponseWriter, r *http.Request) {
	resp, err := http.Get(r.URL.Query().Get("url"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.Copy(w, io.LimitReader(resp.Body, 4096))
}

func (s *server) notify(user, name string) {
	if s.hook == "" {
		return
	}
	body, _ := json.Marshal(map[string]string{"user": user, "file": name})
	resp, err := webhookClient.Post(s.hook, "application/json", bytes.NewReader(body))
	if err != nil {
		log.Printf("files: webhook: %v", err)
		return
	}
	_ = resp.Body.Close()
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func main() {
	root := filepath.Join(os.TempDir(), "lathboard-uploads")
	if err := os.MkdirAll(root, 0o750); err != nil {
		log.Fatal(err)
	}
	s := &server{st: newStore(root), hook: os.Getenv("FILES_WEBHOOK_URL")}
	mux := http.NewServeMux()
	mux.HandleFunc("/token", s.handleToken)
	mux.HandleFunc("/upload", s.handleUpload)
	mux.HandleFunc("/download", s.handleDownload)
	mux.HandleFunc("/delete", s.handleDelete)
	mux.HandleFunc("/share", s.handleShare)
	mux.HandleFunc("/s/", s.handleShared)
	mux.HandleFunc("/preview", s.handlePreview)
	port := os.Getenv("PORT")
	if port == "" {
		port = "8082"
	}
	addr := host + ":" + port
	fmt.Printf("files listening on http://%s\n", addr)
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.ListenAndServe())
}
