package dast

import (
	"errors"
	"testing"
)

func TestCheckPayloadRefusesHarmful(t *testing.T) {
	harmful := []string{
		"/x?q=1;DROP TABLE users",
		"/x?q=1 UNION SELECT password FROM accounts",
		"/x?id=1' AND SLEEP(5)--",
		"/x?f=1%3B%20rm%20-rf%20%2F", // ; rm -rf / , url-encoded once
		"/x?q=1 OR 1=1 UNION%20SELECT%20*%20FROM%20information_schema.tables",
	}
	for _, p := range harmful {
		if err := checkPayload(p, nil, ""); !errors.Is(err, ErrHarmful) {
			t.Errorf("checkPayload(%q) = %v, want ErrHarmful", p, err)
		}
	}
}

func TestCheckPayloadAllowsHarmless(t *testing.T) {
	ok := []string{
		"/search?q=hello",
		"/api/orders/1001",
		"/go?next=https://spk0001.example.invalid/",
		"/view?file=../../../../etc/passwd", // reading a marker file is a proof, not bulk data
	}
	for _, p := range ok {
		if err := checkPayload(p, nil, ""); err != nil {
			t.Errorf("checkPayload(%q) = %v, want nil", p, err)
		}
	}
}

func TestCheckPayloadReadsBody(t *testing.T) {
	if err := checkPayload("/import", map[string]string{"Content-Type": "application/json"}, `{"q":"1); DELETE FROM sessions"}`); !errors.Is(err, ErrHarmful) {
		t.Error("a destructive body was not refused")
	}
}
