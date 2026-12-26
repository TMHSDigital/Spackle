package dast

import (
	"encoding/json"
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

// A cloud metadata address is refused on a lab host too: it is a host the
// scope does not list, reached through the target.
func TestMetadataAddressRefusedEverywhere(t *testing.T) {
	app := proveApp(t)
	p, c := proverFor(t, app, true)
	for _, raw := range []string{
		"/fetch?url=http://169.254.169.254/latest/meta-data/",
		"/fetch?url=http%3A%2F%2F169%2E254%2E169%2E254%2F",
		"/fetch?url=http://metadata.google.internal/",
		"/fetch?url=http://168.63.129.16/",
	} {
		before := c.Requests()
		if _, _, err := p.run(t.Context(), proveArgs{Kind: ProofCommandRun, URL: raw + "{{marker}}"}); !errors.Is(err, ErrHarmful) {
			t.Errorf("prove %s: err = %v, want ErrHarmful", raw, err)
		}
		args, _ := json.Marshal(httpArgs{URL: raw})
		if _, err := HTTPTool(c, p.base).Run(t.Context(), args); !errors.Is(err, ErrHarmful) {
			t.Errorf("http_request %s: err = %v, want ErrHarmful", raw, err)
		}
		if c.Requests() != before {
			t.Errorf("%s: a request was sent", raw)
		}
	}
	if err := checkMetadata("/fetch?url=http://127.0.0.1:8081/shared", nil, ""); err != nil {
		t.Errorf("an address on the target was refused: %v", err)
	}
}
