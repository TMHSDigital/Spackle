// Package exposure answers three questions of an email domain review: who
// sends mail as the domain and what a stricter DMARC policy would block
// (from DMARC aggregate reports), which lookalike domains could be used
// against it, and which of its accounts appear in known breaches.
package exposure

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// maxReportSize bounds one DMARC report file, compressed or not.
const maxReportSize = 32 << 20

// aggregate is the part of a DMARC aggregate (RUA) report that is read.
type aggregate struct {
	XMLName  xml.Name `xml:"feedback"`
	Metadata struct {
		OrgName  string `xml:"org_name"`
		ReportID string `xml:"report_id"`
		Begin    int64  `xml:"date_range>begin"`
		End      int64  `xml:"date_range>end"`
	} `xml:"report_metadata"`
	Policy struct {
		Domain string `xml:"domain"`
		P      string `xml:"p"`
	} `xml:"policy_published"`
	Records []struct {
		SourceIP    string `xml:"row>source_ip"`
		Count       int    `xml:"row>count"`
		Disposition string `xml:"row>policy_evaluated>disposition"`
		DKIM        string `xml:"row>policy_evaluated>dkim"`
		SPF         string `xml:"row>policy_evaluated>spf"`
		HeaderFrom  string `xml:"identifiers>header_from"`
		AuthDKIM    []struct {
			Domain string `xml:"domain"`
			Result string `xml:"result"`
		} `xml:"auth_results>dkim"`
		AuthSPF []struct {
			Domain string `xml:"domain"`
			Result string `xml:"result"`
		} `xml:"auth_results>spf"`
	} `xml:"record"`
}

// Sender is one source that sent mail as the domain, summed over every
// report read.
type Sender struct {
	SourceIP    string   `json:"source_ip"`
	HeaderFrom  string   `json:"header_from"`
	Messages    int      `json:"messages"`
	DKIMPass    int      `json:"dkim_aligned_pass"`
	SPFPass     int      `json:"spf_aligned_pass"`
	DKIMDomains []string `json:"dkim_domains"`
	SPFDomains  []string `json:"spf_domains"`
	// FailsReject counts the messages that passed neither aligned DKIM nor
	// aligned SPF: under p=reject they would be refused.
	FailsReject int `json:"fails_at_reject"`
	// Hint says why a sender that fails may still be legitimate.
	Hint string `json:"hint,omitempty"`
}

// DMARCSummary is what a set of aggregate reports says.
type DMARCSummary struct {
	Domains   []string `json:"domains"`
	Policies  []string `json:"policies"`
	Reports   int      `json:"reports"`
	Reporters []string `json:"reporters"`
	Messages  int      `json:"messages"`
	Senders   []Sender `json:"senders"`
	// WouldFail are the senders with messages that p=reject would refuse.
	WouldFail []Sender `json:"would_fail_at_reject"`
	Skipped   []string `json:"skipped"`
}

// ReadDMARC reads aggregate reports from files and directories (one level
// deep): plain XML, .gz and .zip, as mail providers send them. A file that
// is not a report is listed in Skipped with the reason.
func ReadDMARC(paths []string) (DMARCSummary, error) {
	var files []string
	for _, p := range paths {
		fi, err := os.Stat(p)
		if err != nil {
			return DMARCSummary{}, err
		}
		if !fi.IsDir() {
			files = append(files, p)
			continue
		}
		entries, err := os.ReadDir(p)
		if err != nil {
			return DMARCSummary{}, err
		}
		for _, e := range entries {
			if !e.IsDir() {
				files = append(files, filepath.Join(p, e.Name()))
			}
		}
	}
	sort.Strings(files)
	sum := DMARCSummary{Domains: []string{}, Policies: []string{}, Reporters: []string{}, Senders: []Sender{}, WouldFail: []Sender{}, Skipped: []string{}}
	bySender := map[string]*Sender{}
	for _, f := range files {
		docs, err := readReportFile(f)
		if err != nil {
			sum.Skipped = append(sum.Skipped, filepath.Base(f)+": "+err.Error())
			continue
		}
		for _, raw := range docs {
			a, err := decodeAggregate(raw)
			if err != nil {
				sum.Skipped = append(sum.Skipped, filepath.Base(f)+": "+err.Error())
				continue
			}
			sum.Reports++
			addOnce(&sum.Domains, strings.ToLower(a.Policy.Domain))
			addOnce(&sum.Policies, strings.ToLower(a.Policy.P))
			addOnce(&sum.Reporters, a.Metadata.OrgName)
			for _, r := range a.Records {
				ip := r.SourceIP
				if addr, err := netip.ParseAddr(strings.TrimSpace(ip)); err == nil {
					ip = addr.String()
				}
				from := strings.ToLower(strings.TrimSpace(r.HeaderFrom))
				key := ip + "\x00" + from
				s := bySender[key]
				if s == nil {
					s = &Sender{SourceIP: ip, HeaderFrom: from, DKIMDomains: []string{}, SPFDomains: []string{}}
					bySender[key] = s
				}
				n := max(r.Count, 0)
				s.Messages += n
				sum.Messages += n
				dkimOK, spfOK := strings.EqualFold(r.DKIM, "pass"), strings.EqualFold(r.SPF, "pass")
				if dkimOK {
					s.DKIMPass += n
				}
				if spfOK {
					s.SPFPass += n
				}
				if !dkimOK && !spfOK {
					s.FailsReject += n
				}
				for _, d := range r.AuthDKIM {
					if strings.EqualFold(d.Result, "pass") {
						addOnce(&s.DKIMDomains, strings.ToLower(d.Domain))
					}
				}
				for _, d := range r.AuthSPF {
					if strings.EqualFold(d.Result, "pass") {
						addOnce(&s.SPFDomains, strings.ToLower(d.Domain))
					}
				}
			}
		}
	}
	for _, s := range bySender {
		if s.FailsReject > 0 && (len(s.DKIMDomains) > 0 || len(s.SPFDomains) > 0) {
			s.Hint = "It authenticates as " + strings.Join(authDomains(*s), ", ") +
				", not as " + s.HeaderFrom + ": probably a service that sends for the domain (a newsletter, billing or ticket system). Set up DKIM for the domain in that service, or add it to SPF, before raising the policy."
		}
		sum.Senders = append(sum.Senders, *s)
	}
	sort.Slice(sum.Senders, func(i, j int) bool {
		a, b := sum.Senders[i], sum.Senders[j]
		if a.Messages != b.Messages {
			return a.Messages > b.Messages
		}
		return a.SourceIP+a.HeaderFrom < b.SourceIP+b.HeaderFrom
	})
	for _, s := range sum.Senders {
		if s.FailsReject > 0 {
			sum.WouldFail = append(sum.WouldFail, s)
		}
	}
	if sum.Reports == 0 {
		return sum, errors.New("no DMARC aggregate report was found in the files given: give the .xml, .xml.gz or .zip files your rua address receives, or a folder of them")
	}
	return sum, nil
}

func addOnce(list *[]string, v string) {
	if v == "" {
		return
	}
	for _, x := range *list {
		if x == v {
			return
		}
	}
	*list = append(*list, v)
	sort.Strings(*list)
}

// readReportFile returns the XML documents in one file.
func readReportFile(path string) ([][]byte, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if fi.Size() > maxReportSize {
		return nil, fmt.Errorf("larger than %d MiB", maxReportSize>>20)
	}
	raw, err := os.ReadFile(path) //nolint:gosec // the operator names the report files
	if err != nil {
		return nil, err
	}
	return readReport(raw)
}

// readReport unpacks the XML documents of one report file: gzip, zip or
// plain XML. Mail receivers write these files, so they are untrusted.
func readReport(raw []byte) ([][]byte, error) {
	switch {
	case bytes.HasPrefix(raw, []byte{0x1f, 0x8b}):
		zr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, err
		}
		out, err := io.ReadAll(io.LimitReader(zr, maxReportSize+1))
		if err != nil {
			return nil, err
		}
		if len(out) > maxReportSize {
			return nil, fmt.Errorf("expands to more than %d MiB", maxReportSize>>20)
		}
		return [][]byte{out}, nil
	case bytes.HasPrefix(raw, []byte("PK")):
		zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
		if err != nil {
			return nil, err
		}
		// Reporters name the entry in their own ways, some without .xml,
		// so every file is read and kept when it looks like a report.
		var docs [][]byte
		total := 0
		for _, f := range zr.File {
			if f.FileInfo().IsDir() {
				continue
			}
			rc, err := f.Open()
			if err != nil {
				return nil, err
			}
			b, err := io.ReadAll(io.LimitReader(rc, maxReportSize+1))
			_ = rc.Close()
			if err != nil {
				return nil, err
			}
			if total += len(b); total > maxReportSize {
				return nil, fmt.Errorf("expands to more than %d MiB", maxReportSize>>20)
			}
			if bytes.Contains(b[:min(len(b), 4096)], []byte("<feedback")) {
				docs = append(docs, b)
			}
		}
		if len(docs) == 0 {
			return nil, errors.New("the zip holds no DMARC aggregate report")
		}
		return docs, nil
	}
	return [][]byte{raw}, nil
}

// decodeAggregate parses one aggregate report. encoding/xml reads only
// UTF-8, so the single-byte encodings some reporters declare (us-ascii,
// ISO-8859-1, windows-1252) are converted first (#328). The error says what
// was wrong, not only that the file is not a report.
func decodeAggregate(raw []byte) (aggregate, error) {
	var a aggregate
	d := xml.NewDecoder(bytes.NewReader(raw))
	var charsetErr error
	d.CharsetReader = func(label string, in io.Reader) (io.Reader, error) {
		r, err := charsetReader(label, in)
		charsetErr = err
		return r, err
	}
	if err := d.Decode(&a); err != nil {
		if charsetErr != nil {
			err = charsetErr // without the xml package's wrapping
		}
		return aggregate{}, fmt.Errorf("not a DMARC aggregate report: %w", err)
	}
	if a.XMLName.Local != "feedback" {
		return aggregate{}, fmt.Errorf("not a DMARC aggregate report: the root element is <%s>, not <feedback>", a.XMLName.Local)
	}
	return a, nil
}

// cp1252 maps the bytes 0x80 to 0x9F of windows-1252 to their characters;
// the other bytes are the same as in ISO-8859-1. A zero is an unused byte.
var cp1252 = [32]rune{
	0x20AC, 0, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0, 0x017D, 0,
	0, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0, 0x017E, 0x0178,
}

// charsetReader converts the single-byte encodings of DMARC reports to
// UTF-8. us-ascii is read as ISO-8859-1, which it is a subset of.
func charsetReader(label string, in io.Reader) (io.Reader, error) {
	var win bool
	switch strings.ToLower(strings.TrimSpace(label)) {
	case "us-ascii", "ascii", "iso-8859-1", "iso8859-1", "iso_8859-1", "latin1", "latin-1", "l1":
	case "windows-1252", "cp1252", "x-cp1252":
		win = true
	default:
		return nil, fmt.Errorf("the declared encoding %q is not supported: save the report as UTF-8", label)
	}
	raw, err := io.ReadAll(io.LimitReader(in, maxReportSize+1))
	if err != nil {
		return nil, err
	}
	var b strings.Builder
	b.Grow(len(raw))
	for _, c := range raw {
		r := rune(c)
		if win && c >= 0x80 && c < 0xA0 && cp1252[c-0x80] != 0 {
			r = cp1252[c-0x80]
		}
		b.WriteRune(r)
	}
	return strings.NewReader(b.String()), nil
}
