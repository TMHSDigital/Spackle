package docmeta

import (
	"archive/zip"
	"bytes"
	"errors"
	"slices"
	"testing"
)

// samplePDF is a small PDF with an Info dictionary (one literal and one
// UTF-16 hex string), XMP metadata, and a path and address in its text.
const samplePDF = "%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n" +
	"2 0 obj\n<< /Author (Jane Doe) /Creator <FEFF004D006900630072006F0073006F0066007400AE00200057006F0072006400200032003000310036> /Producer (Microsoft\\(R\\) Word 2016) /Title (Budget FY27) >>\nendobj\n" +
	"3 0 obj\n<< /Length 200 >>\nstream\n<x:xmpmeta><dc:creator><rdf:Seq><rdf:li>Jane Doe</rdf:li></rdf:Seq></dc:creator><xmp:CreatorTool>Microsoft Word 2016</xmp:CreatorTool></x:xmpmeta>\n" +
	"(Saved from C:\\Users\\jdoe\\Documents\\Budget\\FY27.docx and \\\\fileserver01\\finance\\budget.xlsx; questions to jane.doe@example.gov)\nendstream\nendobj\ntrailer << /Info 2 0 R >>\n%%EOF\n"

func TestPDF(t *testing.T) {
	m, err := Extract([]byte(samplePDF))
	if err != nil {
		t.Fatal(err)
	}
	if m.Kind != "pdf" || m.Author != "Jane Doe" || m.Creator != "Microsoft® Word 2016" || m.Producer != "Microsoft(R) Word 2016" || m.Title != "Budget FY27" {
		t.Errorf("meta = %+v", m)
	}
	if !slices.Contains(m.Hosts, "fileserver01") || !slices.Contains(m.Emails, "jane.doe@example.gov") {
		t.Errorf("hosts %v emails %v", m.Hosts, m.Emails)
	}
	if !slices.ContainsFunc(m.Paths, func(p string) bool { return p == `C:\Users\jdoe\Documents\Budget\FY27.docx` }) {
		t.Errorf("paths = %q", m.Paths)
	}
}

func docx(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for name, body := range files {
		f, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.Write([]byte(body))
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestOfficeOpenXML(t *testing.T) {
	data := docx(t, map[string]string{
		"[Content_Types].xml": `<Types/>`,
		"docProps/core.xml": `<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/">` +
			`<dc:title>Staff roster</dc:title><dc:creator>Jane Doe</dc:creator><cp:lastModifiedBy>bsmith</cp:lastModifiedBy></cp:coreProperties>`,
		"docProps/app.xml":           `<Properties><Application>Microsoft Excel</Application><AppVersion>16.0300</AppVersion><Company>Town of Example</Company></Properties>`,
		"xl/worksheets/sheet1.xml":   `<worksheet><c>see file:///hr-share/roster/2027.xlsx</c></worksheet>`,
		"xl/_rels/workbook.xml.rels": `<Relationships><Relationship Target="file:///C:\Users\bsmith\Desktop\old.xlsx"/></Relationships>`,
	})
	m, err := Extract(data)
	if err != nil {
		t.Fatal(err)
	}
	if m.Kind != "xlsx" || m.Author != "Jane Doe" || m.LastModifiedBy != "bsmith" || m.Creator != "Microsoft Excel 16.0300" || m.Company != "Town of Example" || m.Title != "Staff roster" {
		t.Errorf("meta = %+v", m)
	}
	if !slices.Contains(m.Hosts, "hr-share") || !slices.ContainsFunc(m.Paths, func(p string) bool { return p == `C:\Users\bsmith\Desktop\old.xlsx` }) {
		t.Errorf("hosts %v paths %q", m.Hosts, m.Paths)
	}
}

func TestUnsupportedAndEmpty(t *testing.T) {
	if _, err := Extract([]byte("<html></html>")); !errors.Is(err, ErrUnsupported) {
		t.Errorf("html: %v", err)
	}
	if _, err := Extract(docx(t, map[string]string{"other/x.xml": "<x/>"})); !errors.Is(err, ErrUnsupported) {
		t.Errorf("a zip that is not Office: %v", err)
	}
	m, err := Extract([]byte("%PDF-1.4\n%%EOF"))
	if err != nil || !m.Empty() {
		t.Errorf("an empty pdf: %+v %v", m, err)
	}
	if _, err := Extract(make([]byte, maxDocSize+1)); err == nil {
		t.Error("an oversized document was read")
	}
}

func TestMasking(t *testing.T) {
	for in, want := range map[string]string{"Jane Doe": "J***", " ": "", "Élise": "É***"} {
		if got := MaskName(in); got != want {
			t.Errorf("MaskName(%q) = %q", in, got)
		}
	}
	if got := MaskEmail("jane.doe@example.gov"); got != "j***@example.gov" {
		t.Errorf("MaskEmail = %q", got)
	}
	for in, want := range map[string]string{
		`C:\Users\jdoe\Documents\a.docx`: `C:\Users\j***\Documents\a.docx`,
		`/home/jdoe/report.pdf`:          `/home/j***/report.pdf`,
		`\\fileserver01\finance\x.xlsx`:  `\\fileserver01\finance\x.xlsx`,
	} {
		if got := MaskPath(in); got != want {
			t.Errorf("MaskPath(%q) = %q, want %q", in, got, want)
		}
	}
}
