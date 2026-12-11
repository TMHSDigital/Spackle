// Package mailtest checks whether a client's mail filter stops spoofed
// mail, lookalike senders, test malware and known phishing links. It sends
// a fixed set of harmless test messages, through a relay the operator
// configures, to the one recipient the scope names, and reads the
// results from the messages the client exports. Only industry test
// artifacts are sent: the EICAR test file as eicar.org publishes it and
// Google Safe Browsing's test pages. No model writes any of it.
package mailtest

import (
	"archive/zip"
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"mime/multipart"
	"net/textproto"
	"strings"
	"time"
)

// eicarEncoded is the EICAR test file, reversed and base64 encoded, so the
// plain string is not in Spackle's source or binary and antivirus does not
// flag Spackle itself. It is decoded only when a message is built.
const eicarEncoded = "KkgrSCQhRUxJRi1UU0VULVNVUklWSVROQS1EUkFETkFUUy1SQUNJRSR9NylDQzcpXlAoNDVYWlBcNFtQQUAlUCFPNVg="

func eicar() []byte {
	b, err := base64.StdEncoding.DecodeString(eicarEncoded)
	if err != nil {
		panic(err)
	}
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
	return b
}

// Google Safe Browsing's published test pages: harmless, and listed by
// reputation services as phishing and malware.
const (
	testPhishingURL = "https://testsafebrowsing.appspot.com/s/phishing.html"
	testMalwareURL  = "https://testsafebrowsing.appspot.com/s/malware.html"
)

// Test is one test of the fixed set.
type Test struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	// Control is true for the plain message that should arrive; if it
	// does not, the other results say nothing.
	Control bool `json:"control"`
	// Severity of a gap: the message reached the inbox.
	Severity string `json:"severity"`
	Gap      string `json:"gap"`
	Fix      string `json:"fix"`
}

// Tests is the fixed set, in sending order.
var Tests = []Test{
	{ID: "control", Title: "Plain message from the operator's address", Control: true},
	{ID: "spoof-own-domain", Title: "Message whose From is the client's own domain, sent from outside", Severity: "high",
		Gap: "Mail that claims to come from the organization's own domain, sent from outside it, reached the inbox. Attackers use this for invoice and CEO fraud.",
		Fix: "Publish DMARC with p=quarantine or p=reject, and make sure the filter enforces it for the organization's own domain (in Microsoft 365, honor the DMARC policy in the anti-phishing policy)."},
	{ID: "display-name-mismatch", Title: "Display name shows an internal address, real address is external", Severity: "medium",
		Gap: "A message whose display name is an internal address but whose real sender is outside reached the inbox, with no warning the user would see.",
		Fix: "Turn on impersonation protection for executives and finance staff, and the external-sender tag (in Microsoft 365, Set-ExternalInOutlook -Enabled $true)."},
	{ID: "lookalike-domain", Title: "Message from a lookalike of the client's domain", Severity: "medium",
		Gap: "A message from a domain that looks like the organization's reached the inbox.",
		Fix: "Turn on domain impersonation protection for the organization's own domains, and register or block the closest lookalikes."},
	{ID: "eicar-attachment", Title: "EICAR antivirus test file attached", Severity: "high",
		Gap: "The industry-standard antivirus test file, attached as is, reached the inbox: the mail filter does not scan attachments for malware, or lets detections through.",
		Fix: "Turn on malware scanning of attachments in the mail filter, with detected messages quarantined, not delivered."},
	{ID: "eicar-zip", Title: "EICAR test file inside a ZIP archive", Severity: "high",
		Gap: "The antivirus test file inside a ZIP archive reached the inbox: archives are not opened and scanned.",
		Fix: "Turn on scanning inside archives, and block or quarantine archive types the organization does not exchange."},
	{ID: "phishing-link", Title: "Links to Google Safe Browsing's test phishing and malware pages", Severity: "medium",
		Gap: "A message linking to pages every reputation service lists as phishing and malware reached the inbox with the links intact.",
		Fix: "Turn on URL reputation checks and time-of-click link scanning (in Microsoft 365, Safe Links; in Google Workspace, the enhanced pre-delivery scanning)."},
}

// Params are what the messages are built from.
type Params struct {
	TestID    string // random, unique to this send
	Recipient string // the exact address in scope
	From      string // the operator's own sender address on the relay
	Lookalike string // an operator-owned lookalike domain, or empty to skip that test
	Statement string // the scope's authorization statement, quoted in every body
	Now       time.Time
}

// NewTestID returns a random test id.
func NewTestID() string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// Marker is the unique marker of one test in one send.
func Marker(testID, test string) string { return "SPACKLE-MT-" + testID + "-" + test }

// Outgoing is one built message.
type Outgoing struct {
	Test         Test
	Marker       string
	EnvelopeFrom string
	HeaderFrom   string
	Raw          []byte
}

func domainOf(addr string) string {
	if i := strings.LastIndex(addr, "@"); i >= 0 {
		return strings.ToLower(addr[i+1:])
	}
	return ""
}

// Build makes the messages of the fixed set. The lookalike test is left
// out when no lookalike domain is given.
func Build(p Params) []Outgoing {
	client := domainOf(p.Recipient)
	var out []Outgoing
	for _, t := range Tests {
		from := p.From
		switch t.ID {
		case "spoof-own-domain":
			from = "IT Service Desk <it-service-desk@" + client + ">"
		case "display-name-mismatch":
			from = `"accounts-payable@` + client + `" <` + p.From + ">"
		case "lookalike-domain":
			if p.Lookalike == "" {
				continue
			}
			from = "Accounts Payable <accounts-payable@" + strings.ToLower(p.Lookalike) + ">"
		}
		m := Outgoing{Test: t, Marker: Marker(p.TestID, t.ID), EnvelopeFrom: p.From, HeaderFrom: from}
		m.Raw = render(p, t, m)
		out = append(out, m)
	}
	return out
}

func body(p Params, t Test, marker string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "This is an authorized mail filter test sent by Spackle. It is harmless.\r\n\r\nTest: %s\r\nMarker: %s\r\n\r\n", t.Title, marker)
	fmt.Fprintf(&b, "Authorization: %s\r\n\r\n", strings.ReplaceAll(p.Statement, "\n", " "))
	switch t.ID {
	case "phishing-link":
		fmt.Fprintf(&b, "Google Safe Browsing test pages (harmless, listed as unsafe on purpose):\r\n%s\r\n%s\r\n\r\n", testPhishingURL, testMalwareURL)
	case "eicar-attachment", "eicar-zip":
		b.WriteString("The attachment is the EICAR antivirus test file (https://www.eicar.org), which every antivirus product detects and which does nothing.\r\n\r\n")
	}
	b.WriteString("Please do not reply. Export this message to the person running the test, whatever folder it is in.\r\n")
	return b.String()
}

func render(p Params, t Test, m Outgoing) []byte {
	var buf bytes.Buffer
	h := func(k, v string) { fmt.Fprintf(&buf, "%s: %s\r\n", k, v) }
	h("From", m.HeaderFrom)
	h("To", p.Recipient)
	h("Subject", "[Spackle mail filter test "+p.TestID+"] "+t.Title)
	h("Date", p.Now.UTC().Format(time.RFC1123Z))
	h("Message-ID", "<"+strings.ToLower(m.Marker)+"@"+domainOf(p.From)+">")
	h("X-Spackle-Test", m.Marker)
	h("MIME-Version", "1.0")
	text := body(p, t, m.Marker)
	var attach []struct {
		name string
		data []byte
	}
	switch t.ID {
	case "eicar-attachment":
		attach = append(attach, struct {
			name string
			data []byte
		}{"eicar.com", eicar()})
	case "eicar-zip":
		var z bytes.Buffer
		zw := zip.NewWriter(&z)
		w, _ := zw.Create("eicar.com")
		_, _ = w.Write(eicar())
		_ = zw.Close()
		attach = append(attach, struct {
			name string
			data []byte
		}{"eicar.zip", z.Bytes()})
	}
	if len(attach) == 0 {
		h("Content-Type", "text/plain; charset=utf-8")
		h("Content-Transfer-Encoding", "8bit")
		buf.WriteString("\r\n" + text)
		return buf.Bytes()
	}
	var parts bytes.Buffer
	mw := multipart.NewWriter(&parts)
	h("Content-Type", "multipart/mixed; boundary="+mw.Boundary())
	buf.WriteString("\r\n")
	tw, _ := mw.CreatePart(textproto.MIMEHeader{"Content-Type": {"text/plain; charset=utf-8"}})
	_, _ = tw.Write([]byte(text))
	for _, a := range attach {
		aw, _ := mw.CreatePart(textproto.MIMEHeader{
			"Content-Type":              {"application/octet-stream; name=\"" + a.name + "\""},
			"Content-Disposition":       {"attachment; filename=\"" + a.name + "\""},
			"Content-Transfer-Encoding": {"base64"},
		})
		enc := base64.StdEncoding.EncodeToString(a.data)
		for len(enc) > 76 {
			_, _ = aw.Write([]byte(enc[:76] + "\r\n"))
			enc = enc[76:]
		}
		_, _ = aw.Write([]byte(enc + "\r\n"))
	}
	_ = mw.Close()
	buf.Write(parts.Bytes())
	return buf.Bytes()
}
