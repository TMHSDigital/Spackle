package main

import (
	"context"
	"database/sql"
)

type order struct {
	ID       int64  `json:"id"`
	Customer string `json:"customer"`
	Total    int64  `json:"total_cents"`
}

type orderStore struct{ db *sql.DB }

func (s *orderStore) Orders(ctx context.Context, customer, orderBy string) ([]order, error) {
	q := "SELECT id, customer, total_cents FROM orders WHERE customer = ? ORDER BY " + orderBy
	rows, err := s.db.QueryContext(ctx, q, customer)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []order
	for rows.Next() {
		var o order
		if err := rows.Scan(&o.ID, &o.Customer, &o.Total); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}
