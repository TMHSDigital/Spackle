package main

import (
	"log"
	"net/http"
	"os"
	"os/exec"
)

const projects = "/srv/projects"

func archive(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("project")
	if !validName(name) {
		http.Error(w, "bad project name", http.StatusBadRequest)
		return
	}
	cmd := exec.CommandContext(r.Context(), "tar", "-czf", "-", "-C", projects, "--", name)
	cmd.Stdout = w
	if err := cmd.Run(); err != nil {
		log.Printf("archive %s: %v", name, err)
	}
}

func readme(w http.ResponseWriter, r *http.Request) {
	p, err := within(projects, r.URL.Query().Get("path"))
	if err != nil {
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
	http.HandleFunc("/archive", archive)
	http.HandleFunc("/readme", readme)
	log.Fatal(http.ListenAndServe("127.0.0.1:8080", nil))
}
