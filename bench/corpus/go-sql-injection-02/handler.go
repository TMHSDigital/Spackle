package main

import (
	"database/sql"
	"encoding/json"
	"log"
	"net/http"
)

type server struct{ orders *orderService }

func (s *server) listOrders(w http.ResponseWriter, r *http.Request) {
	customer := r.URL.Query().Get("customer")
	sort := r.URL.Query().Get("sort")
	if sort == "" {
		sort = "created_at"
	}
	rows, err := s.orders.List(r.Context(), customer, sort)
	if err != nil {
		http.Error(w, "could not list orders", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(rows)
}

func main() {
	db, err := sql.Open("sqlite", "orders.db")
	if err != nil {
		log.Fatal(err)
	}
	s := &server{orders: &orderService{store: &orderStore{db: db}}}
	http.HandleFunc("/orders", s.listOrders)
	log.Fatal(http.ListenAndServe("127.0.0.1:8080", nil))
}
