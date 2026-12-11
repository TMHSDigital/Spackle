package report

import "path/filepath"

// The layout of a run directory. verify, report, the MCP fast path and the
// docs generator read what the scan wrote, so every package builds these
// paths here. The Ref functions give the forward-slash paths, relative to
// the run directory, that are stored in findings and the ledger; they must
// not change, or stored runs stop resolving.

// FindingDir is the directory of one finding.
func FindingDir(runDir, id string) string { return filepath.Join(runDir, "findings", id) }

// FindingFile is the finding's JSON file.
func FindingFile(runDir, id string) string {
	return filepath.Join(FindingDir(runDir, id), "finding.json")
}

// PoCDir is the directory of a finding's proof of concept.
func PoCDir(runDir, id string) string { return filepath.Join(FindingDir(runDir, id), "poc") }

// PoCManifest is the manifest of a finding's proof of concept.
func PoCManifest(runDir, id string) string { return filepath.Join(PoCDir(runDir, id), "poc.json") }

// PoCRef is the stored reference to a file of a finding's proof of concept.
func PoCRef(id, name string) string { return "findings/" + id + "/poc/" + name }

// EvidenceDir is the directory of the evidence of the run itself; a
// finding's own evidence is in FindingEvidenceDir.
func EvidenceDir(runDir string) string { return filepath.Join(runDir, "evidence") }

// FindingEvidenceDir is the directory of one finding's evidence.
func FindingEvidenceDir(runDir, id string) string {
	return filepath.Join(FindingDir(runDir, id), "evidence")
}

// ExchangesDir is the directory of the recorded HTTP exchanges.
func ExchangesDir(runDir string) string { return filepath.Join(EvidenceDir(runDir), "exchanges") }

// ExchangeRef is the stored reference to one recorded exchange.
func ExchangeRef(id string) string { return "evidence/exchanges/" + id + ".json" }

// DNSDir is the directory of the recorded DNS queries of a posture scan.
func DNSDir(runDir string) string { return filepath.Join(EvidenceDir(runDir), "dns") }

// NetDir is the directory of the recorded banners of a network scan.
func NetDir(runDir string) string { return filepath.Join(EvidenceDir(runDir), "net") }

// NetRef is the stored reference to one recorded banner.
func NetRef(id string) string { return "evidence/net/" + id + ".json" }

// DNSRef is the stored reference to one recorded DNS query.
func DNSRef(id string) string { return "evidence/dns/" + id + ".json" }

// OutputDir is the directory the run's reports are written to.
func OutputDir(runDir string) string { return filepath.Join(runDir, "reports") }

// OutputFile is the report of one format, by its extension.
func OutputFile(runDir, ext string) string { return filepath.Join(OutputDir(runDir), "report."+ext) }
