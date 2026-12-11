package mailtest

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/smtp"
	"strings"
	"time"
)

// Relay is the operator's SMTP relay.
type Relay struct {
	Addr     string // host:port
	Username string // empty for no authentication
	Password string
	// TLSConfig is for tests; nil uses the system roots and the relay's
	// host name.
	TLSConfig *tls.Config
}

// Sent is what happened to one message.
type Sent struct {
	Test     string    `json:"test"`
	Title    string    `json:"title"`
	Marker   string    `json:"marker"`
	Accepted bool      `json:"accepted"`
	Error    string    `json:"error,omitempty"`
	Time     time.Time `json:"time"`
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// ErrNoRecipient refuses a send with no recipient in scope or a mismatch.
var ErrNoRecipient = errors.New("no message was sent: the recipient must be the mail_test_recipient of the scope, exactly, and typed again to confirm")

// Send sends each message to recipient, one SMTP session each, through
// the relay. Recipient must equal scopeRecipient exactly, and confirmed
// must equal it too (the operator typed it again): otherwise nothing is
// sent. A relay that is not on loopback must offer STARTTLS.
func Send(ctx context.Context, r Relay, scopeRecipient, confirmed string, msgs []Outgoing, now func() time.Time) ([]Sent, error) {
	recipient := strings.TrimSpace(scopeRecipient)
	if recipient == "" || !strings.Contains(recipient, "@") || strings.TrimSpace(confirmed) != recipient {
		return nil, ErrNoRecipient
	}
	host, _, err := net.SplitHostPort(r.Addr)
	if err != nil {
		return nil, fmt.Errorf("the relay %q is not host:port: %w", r.Addr, err)
	}
	var out []Sent
	for _, m := range msgs {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		s := Sent{Test: m.Test.ID, Title: m.Test.Title, Marker: m.Marker, Time: now().UTC().Truncate(time.Second)}
		if err := sendOne(ctx, r, host, m.EnvelopeFrom, recipient, m.Raw); err != nil {
			s.Error = err.Error()
		} else {
			s.Accepted = true
		}
		out = append(out, s)
	}
	return out, nil
}

func sendOne(ctx context.Context, r Relay, host, from, to string, raw []byte) error {
	d := net.Dialer{Timeout: 20 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", r.Addr)
	if err != nil {
		return err
	}
	_ = conn.SetDeadline(time.Now().Add(60 * time.Second))
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		_ = conn.Close()
		return err
	}
	defer func() { _ = c.Close() }()
	if ok, _ := c.Extension("STARTTLS"); ok {
		cfg := r.TLSConfig
		if cfg == nil {
			cfg = &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
		}
		if err := c.StartTLS(cfg); err != nil {
			return err
		}
	} else if !isLoopback(host) {
		return errors.New("the relay does not offer STARTTLS, and the relay credentials and messages are not sent in clear")
	}
	if r.Username != "" {
		if err := c.Auth(smtp.PlainAuth("", r.Username, r.Password, host)); err != nil {
			return err
		}
	}
	if err := c.Mail(from); err != nil {
		return err
	}
	if err := c.Rcpt(to); err != nil {
		return err
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(raw); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}
