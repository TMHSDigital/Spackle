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
	// ImplicitTLS starts TLS before SMTP, for a relay that expects it from
	// the first byte (SMTPS). A relay on port 465 always gets it.
	ImplicitTLS bool
}

// greetingTimeout bounds the wait for the relay's 220 greeting, and
// sessionTimeout the rest of one message's session.
var (
	greetingTimeout = 20 * time.Second
	sessionTimeout  = 60 * time.Second
)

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

func sendOne(ctx context.Context, r Relay, host, from, to string, raw []byte) (err error) {
	d := net.Dialer{Timeout: 20 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", r.Addr)
	if err != nil {
		return err
	}
	// Ctrl+C ends the session at once, whatever it is waiting for (#330).
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer func() {
		stop()
		if ctx.Err() != nil {
			err = ctx.Err()
		}
	}()
	cfg := r.TLSConfig
	if cfg == nil {
		cfg = &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
	}
	_, port, _ := net.SplitHostPort(r.Addr)
	implicit := r.ImplicitTLS || port == "465"
	_ = conn.SetDeadline(time.Now().Add(greetingTimeout))
	sc := conn
	if implicit {
		tc := tls.Client(conn, cfg)
		if err := tc.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return fmt.Errorf("the TLS handshake with the relay failed: %w", err)
		}
		sc = tc
	}
	c, err := smtp.NewClient(sc, host)
	if err != nil {
		_ = conn.Close()
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() && ctx.Err() == nil {
			hint := "Check the relay address and port."
			if !implicit {
				hint = "A relay that expects TLS from the first byte (SMTPS) is usually on port 465, which Spackle connects to with TLS; port 587 takes STARTTLS."
			}
			return fmt.Errorf("the relay sent no SMTP greeting within %s. %s", greetingTimeout, hint)
		}
		return err
	}
	_ = conn.SetDeadline(time.Now().Add(sessionTimeout))
	defer func() { _ = c.Close() }()
	// With implicit TLS the session is already encrypted.
	if ok, _ := c.Extension("STARTTLS"); !implicit && ok {
		if err := c.StartTLS(cfg); err != nil {
			return err
		}
	} else if !implicit && !isLoopback(host) {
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
