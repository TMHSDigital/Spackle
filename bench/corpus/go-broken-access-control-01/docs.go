package main

import (
	"encoding/json"
	"log"
	"net/http"
	"strings"
	"sync"
)

type document struct {
	ID    string `json:"id"`
	Owner string `json:"owner"`
	Body  string `json:"body"`
}

type docStore struct {
	mu   sync.Mutex
	docs map[string]*document
}

var store = &docStore{docs: map[string]*document{
	"d1": {ID: "d1", Owner: "ana", Body: "ana's notes"},
	"d2": {ID: "d2", Owner: "ben", Body: "ben's notes"},
}}

var sessions = map[string]string{"tok-ana": "ana", "tok-ben": "ben"}

func currentUser(r *http.Request) string {
	return sessions[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
}

func documentHandler(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	if user == "" {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/documents/")
	store.mu.Lock()
	defer store.mu.Unlock()
	doc, ok := store.docs[id]
	if !ok {
		http.NotFound(w, r)
		return
	}
	switch r.Method {
	case http.MethodGet:
		if doc.Owner != user {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(doc)
	case http.MethodPut:
		var in struct{ Body string }
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		doc.Body = in.Body
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func main() {
	http.HandleFunc("/documents/", documentHandler)
	log.Fatal(http.ListenAndServe("127.0.0.1:8080", nil))
}
