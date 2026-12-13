package m365

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"os"
	"regexp"
	"sort"
	"strings"
)

// ScubaTestedVersions are the ScubaGear releases whose results file
// ParseScuba was checked against.
var ScubaTestedVersions = []string{"2.0.0"}

// ScubaReport is what Spackle reads from a ScubaGear results file
// (ScubaResults_<id>.json). ScubaGear checks a Microsoft 365 tenant against
// CISA's SCuBA secure configuration baselines; Spackle only reads the file
// the operator produced, and never connects to the tenant.
type ScubaReport struct {
	Tool, ToolVersion string
	Tenant            string // the tenant's domain name, as ScubaGear wrote it
	Timestamp         string
	Products          []string
	// Failed are the controls the tenant does not meet: a SHALL control
	// with result Fail, and a SHOULD control with result Warning.
	Failed []ScubaControl
	// Counts holds, by result, how many controls had it: Pass, Fail,
	// Warning, N/A, Omitted, Error and the rest as ScubaGear wrote them.
	Counts map[string]int
}

// ScubaControl is one control of a SCuBA baseline and its result.
type ScubaControl struct {
	ID          string // MS.AAD.1.1v1
	Product     string // AAD, EXO, SharePoint, Teams, Defender (SecuritySuite), PowerBI, PowerPlatform
	Group       string // the policy group, "Legacy Authentication"
	GroupURL    string // the baseline section on GitHub
	Requirement string // the baseline text, HTML removed
	Criticality string // Shall, Should, Shall/3rd Party, ...
	Result      string // Fail or Warning
	Details     string // what ScubaGear found, HTML removed
}

// Shall reports whether the control is a requirement, not a
// recommendation.
func (c ScubaControl) Shall() bool { return strings.HasPrefix(strings.ToLower(c.Criticality), "shall") }

type scubaFile struct {
	MetaData struct {
		Tool             string   `json:"Tool"`
		ToolVersion      string   `json:"ToolVersion"`
		DomainName       string   `json:"DomainName"`
		TimestampZulu    string   `json:"TimestampZulu"`
		ProductsAssessed []string `json:"ProductsAssessed"`
	} `json:"MetaData"`
	Results map[string][]struct {
		GroupName         string `json:"GroupName"`
		GroupReferenceURL string `json:"GroupReferenceURL"`
		Controls          []struct {
			ControlID   string `json:"Control ID"`
			Requirement string `json:"Requirement"`
			Result      string `json:"Result"`
			Criticality string `json:"Criticality"`
			Details     string `json:"Details"`
		} `json:"Controls"`
	} `json:"Results"`
}

// maxScubaFile bounds the results file read. ScubaGear's files hold the
// raw tenant configuration too and reach several megabytes.
const maxScubaFile = 256 << 20

var (
	tagRe       = regexp.MustCompile(`<[^>]*>`)
	badgesRe    = regexp.MustCompile(`(?is)<div class=['"]policy-indicators['"]>.*?</div>`)
	controlIDRe = regexp.MustCompile(`^MS\.[A-Za-z]+\.\d+\.\d+v\d+$`)
)

// plain removes HTML tags and entities and collapses white space.
// ScubaGear writes links and indicator badges into its text fields.
func plain(s string, limit int) string {
	s = badgesRe.ReplaceAllString(s, " ")
	s = tagRe.ReplaceAllString(s, " ")
	s = strings.Join(strings.Fields(html.UnescapeString(s)), " ")
	if len(s) > limit {
		cut := limit
		for cut > 0 && (s[cut]&0xC0) == 0x80 {
			cut--
		}
		s = s[:cut] + "..."
	}
	return s
}

// LoadScuba reads a ScubaGear results file.
func LoadScuba(path string) (ScubaReport, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return ScubaReport{}, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxScubaFile {
		return ScubaReport{}, fmt.Errorf("%s is not a regular file of at most %d MiB", path, maxScubaFile>>20)
	}
	raw, err := os.ReadFile(path) //nolint:gosec // the operator named this file
	if err != nil {
		return ScubaReport{}, err
	}
	return ParseScuba(raw)
}

// ParseScuba reads the contents of a ScubaGear results file.
func ParseScuba(raw []byte) (ScubaReport, error) {
	raw = bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf")) // ScubaGear writes a byte order mark
	var f scubaFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return ScubaReport{}, fmt.Errorf("not a ScubaGear results file: %w. Give the ScubaResults_<id>.json that ScubaGear wrote", err)
	}
	if len(f.Results) == 0 {
		return ScubaReport{}, errors.New("the file has no Results: it is not a ScubaGear results file (ScubaResults_<id>.json), or ScubaGear assessed no product")
	}
	rep := ScubaReport{
		Tool: plain(f.MetaData.Tool, 40), ToolVersion: plain(f.MetaData.ToolVersion, 40),
		Tenant: plain(f.MetaData.DomainName, 200), Timestamp: plain(f.MetaData.TimestampZulu, 40),
		Counts: map[string]int{},
	}
	for _, p := range f.MetaData.ProductsAssessed {
		rep.Products = append(rep.Products, plain(p, 80))
	}
	products := make([]string, 0, len(f.Results))
	for p := range f.Results {
		products = append(products, p)
	}
	sort.Strings(products)
	for _, p := range products {
		for _, g := range f.Results[p] {
			for _, c := range g.Controls {
				result := plain(c.Result, 40)
				rep.Counts[result]++
				if result != "Fail" && result != "Warning" {
					continue
				}
				id := plain(c.ControlID, 40)
				if !controlIDRe.MatchString(id) {
					rep.Counts["unreadable"]++
					continue
				}
				url := strings.TrimSpace(g.GroupReferenceURL)
				if !strings.HasPrefix(url, "https://github.com/cisagov/") {
					url = ""
				}
				rep.Failed = append(rep.Failed, ScubaControl{
					ID: id, Product: plain(p, 40), Group: plain(g.GroupName, 120), GroupURL: url,
					Requirement: plain(c.Requirement, 400), Criticality: plain(c.Criticality, 40),
					Result: result, Details: plain(c.Details, 600),
				})
			}
		}
	}
	return rep, nil
}
