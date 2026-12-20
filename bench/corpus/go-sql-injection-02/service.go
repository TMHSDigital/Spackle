package main

import (
	"context"
	"strings"
)

type orderService struct{ store *orderStore }

// List returns a customer's orders, newest first unless told otherwise.
func (s *orderService) List(ctx context.Context, customer, sort string) ([]order, error) {
	return s.store.Orders(ctx, strings.TrimSpace(customer), strings.TrimSpace(sort))
}
