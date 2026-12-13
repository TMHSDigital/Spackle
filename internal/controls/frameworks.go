// Package controls maps Spackle's finding classes to security frameworks
// (CISA's Cross-Sector Cybersecurity Performance Goals, the CIS Controls and
// the NIST Cybersecurity Framework), asks a short questionnaire about the
// controls no scan can see, and combines both into a CPG scorecard.
//
// The frameworks are cited by id and short title only. Every id and title
// here was taken from the source named on its table; nothing is
// paraphrased into a requirement.
package controls

// Framework versions, as the scorecard names them.
const (
	CPGVersion = "CISA Cross-Sector Cybersecurity Performance Goals 2.0 (December 2025)"
	CISVersion = "CIS Controls v8.1"
	CSFVersion = "NIST Cybersecurity Framework 2.0 (NIST CSWP 29, February 26, 2024)"
)

// Goal is one CPG with CISA's own ratings: Cost (Low, Moderate, High),
// Impact (Low, Moderate, High) and Ease of Implementation (Simple,
// Moderate, Complex).
type Goal struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	Cost   string `json:"cost"`
	Impact string `json:"impact"`
	Ease   string `json:"ease"`
}

// Goals are the CPG 2.0 goals, from
// https://www.cisa.gov/cybersecurity-performance-goals-2-0-cpg-2-0 (ids,
// titles, Cost, Impact and Ease of Implementation), checked against the
// CPG 2.0 Report, https://www.cisa.gov/sites/default/files/2025-12/CPG_Report_2.0_508c.pdf.
var Goals = []Goal{
	{"1.A", "Establish Cybersecurity Responsibilities", "Low", "High", "Moderate"},
	{"1.B", "Manage Cybersecurity Oversight", "Low", "High", "Moderate"},
	{"1.C", "Manage Incident Response Plans", "Low", "High", "Moderate"},
	{"1.D", "Supply Chain Incident Reporting & Vulnerability Disclosure", "Moderate", "Moderate", "Complex"},
	{"1.E", "Manage Risks from Managed Service Providers", "Moderate", "Moderate", "Complex"},
	{"2.A", "Manage Organizational Assets", "Low", "High", "Moderate"},
	{"2.B", "Mitigate Known Vulnerabilities", "High", "High", "Complex"},
	{"2.C", "Obtain Independent Validation of Cybersecurity Controls", "High", "High", "Complex"},
	{"2.D", "Maintain Vulnerability Disclosure/Reporting Process", "Low", "Low", "Moderate"},
	{"2.E", "Document Network Topology", "Low", "High", "Moderate"},
	{"3.A", "Changing Default Passwords", "Low", "High", "Simple"},
	{"3.B", "Establish Minimum Password Strength", "Low", "High", "Simple"},
	{"3.C", "Create Unique Credentials", "Low", "High", "Simple"},
	{"3.D", "Revoking Credentials for Departing Staff", "Low", "High", "Moderate"},
	{"3.E", "Monitor Unsuccessful (Automated) Login Attempts", "Moderate", "High", "Moderate"},
	{"3.F", "Implement Multi-factor Authentication", "Moderate", "High", "Moderate"},
	{"3.G", "Administrators Maintain Separate User and Privileged Accounts", "Low", "High", "Simple"},
	{"3.H", "Implement the Principles of Least Privilege", "Low", "High", "Simple"},
	{"3.I", "Implement Logical/Physical Network Segmentation", "High", "High", "Complex"},
	{"3.J", "Implement Cybersecurity Training", "Low", "High", "Moderate"},
	{"3.K", "Utilize Strong Encryption", "Moderate", "High", "Complex"},
	{"3.L", "Enable Email Security", "Low", "High", "Moderate"},
	{"3.M", "Disable Autorun & Macros By Default", "Low", "Moderate", "Simple"},
	{"3.N", "Establish Change Management Processes", "Moderate", "High", "Complex"},
	{"3.O", "Maintain System Backups & Restoration Ability", "High", "High", "Moderate"},
	{"3.P", "Maintain Hardware & Software Approval Process", "Moderate", "High", "Moderate"},
	{"3.Q", "Maintain Log Collection & Storage", "Moderate", "High", "Moderate"},
	{"3.R", "Prohibit Connection of Unauthorized Devices", "Moderate", "High", "Complex"},
	{"3.S", "Secure Internet Facing Devices", "Moderate", "High", "Complex"},
	{"4.A", "Establish Malicious Code Detection", "Moderate", "High", "Moderate"},
	{"4.B", "Identify Adverse Events", "Moderate", "High", "Complex"},
	{"5.A", "Establish Incident Communication Procedures", "Low", "High", "Moderate"},
	{"5.B", "Establish Incident Reporting Procedures", "Moderate", "High", "Moderate"},
	{"6.A", "Incident Planning and Preparedness", "Moderate", "High", "Complex"},
}

// CISControls are the 18 CIS Controls v8.1, by number, from
// https://www.cisecurity.org/controls/cis-controls-list. Spackle maps to
// the Control, not to single Safeguards.
var CISControls = map[int]string{
	1:  "Inventory and Control of Enterprise Assets",
	2:  "Inventory and Control of Software Assets",
	3:  "Data Protection",
	4:  "Secure Configuration of Enterprise Assets and Software",
	5:  "Account Management",
	6:  "Access Control Management",
	7:  "Continuous Vulnerability Management",
	8:  "Audit Log Management",
	9:  "Email and Web Browser Protections",
	10: "Malware Defenses",
	11: "Data Recovery",
	12: "Network Infrastructure Management",
	13: "Network Monitoring and Defense",
	14: "Security Awareness and Skills Training",
	15: "Service Provider Management",
	16: "Application Software Security",
	17: "Incident Response Management",
	18: "Penetration Testing",
}

// CSFSubcategories are the NIST CSF 2.0 subcategories Spackle maps to, with
// their text, from NIST CSWP 29,
// https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf.
var CSFSubcategories = map[string]string{
	"GV.SC-07": "The risks posed by a supplier, their products and services, and other third parties are understood, recorded, prioritized, assessed, responded to, and monitored over the course of the relationship",
	"ID.AM-01": "Inventories of hardware managed by the organization are maintained",
	"ID.AM-02": "Inventories of software, services, and systems managed by the organization are maintained",
	"ID.IM-04": "Incident response plans and other cybersecurity plans that affect operations are established, communicated, maintained, and improved",
	"ID.RA-01": "Vulnerabilities in assets are identified, validated, and recorded",
	"ID.RA-08": "Processes for receiving, analyzing, and responding to vulnerability disclosures are established",
	"PR.AA-01": "Identities and credentials for authorized users, services, and hardware are managed by the organization",
	"PR.AA-03": "Users, services, and hardware are authenticated",
	"PR.AA-05": "Access permissions, entitlements, and authorizations are defined in a policy, managed, enforced, and reviewed, and incorporate the principles of least privilege and separation of duties",
	"PR.AT-01": "Personnel are provided with awareness and training so that they possess the knowledge and skills to perform general tasks with cybersecurity risks in mind",
	"PR.DS-01": "The confidentiality, integrity, and availability of data-at-rest are protected",
	"PR.DS-02": "The confidentiality, integrity, and availability of data-in-transit are protected",
	"PR.DS-11": "Backups of data are created, protected, maintained, and tested",
	"PR.IR-01": "Networks and environments are protected from unauthorized logical access and usage",
	"PR.IR-04": "Adequate resource capacity to ensure availability is maintained",
	"PR.PS-01": "Configuration management practices are established and applied",
	"PR.PS-02": "Software is maintained, replaced, and removed commensurate with risk",
	"PR.PS-04": "Log records are generated and made available for continuous monitoring",
	"PR.PS-06": "Secure software development practices are integrated, and their performance is monitored throughout the software development life cycle",
}

// Mapping is where a finding class or a question falls in each framework.
type Mapping struct {
	CPG []string `json:"cpg"`
	CIS []int    `json:"cis"`
	CSF []string `json:"csf"`
}

// codeFlaw is the mapping of a flaw in an application's own code: a
// vulnerability to mitigate (CPG 2.B), application security (CIS 16), and
// vulnerabilities identified in secure development (CSF).
var codeFlaw = Mapping{CPG: []string{"2.B"}, CIS: []int{16}, CSF: []string{"ID.RA-01", "PR.PS-06"}}

// ClassMappings maps every finding class. CPG 2.0 has no goal for secure
// software development, so a flaw in an application's code counts against
// 2.B, Mitigate Known Vulnerabilities: once a scan reports it, it is a known
// vulnerability, and 2.B names misconfigured software too.
var ClassMappings = map[string]Mapping{
	"sql-injection":           codeFlaw,
	"command-injection":       codeFlaw,
	"code-injection":          codeFlaw,
	"unsafe-deserialization":  codeFlaw,
	"template-injection":      codeFlaw,
	"path-traversal":          codeFlaw,
	"ssrf":                    codeFlaw,
	"xss":                     codeFlaw,
	"open-redirect":           codeFlaw,
	"xxe":                     codeFlaw,
	"prototype-pollution":     codeFlaw,
	"race-condition":          codeFlaw,
	"mass-assignment":         codeFlaw,
	"information-disclosure":  codeFlaw,
	"denial-of-service":       {CPG: []string{"2.B"}, CIS: []int{16}, CSF: []string{"ID.RA-01", "PR.PS-06", "PR.IR-04"}},
	"hardcoded-secret":        {CPG: []string{"3.A", "3.C"}, CIS: []int{3, 5, 16}, CSF: []string{"PR.AA-01", "PR.PS-06"}},
	"weak-crypto":             {CPG: []string{"3.K"}, CIS: []int{3, 16}, CSF: []string{"PR.DS-01", "PR.DS-02", "PR.PS-06"}},
	"weak-hash":               {CPG: []string{"3.K"}, CIS: []int{3, 16}, CSF: []string{"PR.DS-01", "PR.PS-06"}},
	"insecure-random":         {CPG: []string{"3.K"}, CIS: []int{16}, CSF: []string{"PR.PS-06"}},
	"tls-verification":        {CPG: []string{"3.K"}, CIS: []int{3, 16}, CSF: []string{"PR.DS-02"}},
	"unencrypted-storage":     {CPG: []string{"3.K"}, CIS: []int{3}, CSF: []string{"PR.DS-01"}},
	"jwt-verification":        {CPG: []string{"2.B"}, CIS: []int{6, 16}, CSF: []string{"PR.AA-03", "PR.PS-06"}},
	"auth-bypass":             {CPG: []string{"2.B"}, CIS: []int{6, 16}, CSF: []string{"PR.AA-03", "PR.PS-06"}},
	"broken-access-control":   {CPG: []string{"2.B", "3.H"}, CIS: []int{6, 16}, CSF: []string{"PR.AA-05", "PR.PS-06"}},
	"cors-misconfiguration":   {CPG: []string{"2.B", "3.S"}, CIS: []int{16}, CSF: []string{"PR.PS-01"}},
	"debug-enabled":           {CPG: []string{"2.B", "3.S"}, CIS: []int{4, 16}, CSF: []string{"PR.PS-01"}},
	"missing-security-header": {CPG: []string{"3.S"}, CIS: []int{4, 16}, CSF: []string{"PR.PS-01"}},
	"insecure-cookie":         {CPG: []string{"2.B"}, CIS: []int{16}, CSF: []string{"PR.DS-02", "PR.PS-06"}},
	"vulnerable-dependency":   {CPG: []string{"2.B", "3.S"}, CIS: []int{7, 16}, CSF: []string{"ID.RA-01", "PR.PS-02"}},
	"container-privilege":     {CPG: []string{"3.H"}, CIS: []int{4}, CSF: []string{"PR.AA-05", "PR.PS-01"}},
	"container-hardening":     {CPG: []string{"2.B"}, CIS: []int{4}, CSF: []string{"PR.PS-01"}},
	"supply-chain":            {CPG: []string{"3.P"}, CIS: []int{2, 16}, CSF: []string{"PR.PS-02"}},
	"ci-injection":            {CPG: []string{"2.B", "3.N"}, CIS: []int{16}, CSF: []string{"PR.PS-06"}},
	"ci-permissions":          {CPG: []string{"3.H"}, CIS: []int{6, 16}, CSF: []string{"PR.AA-05"}},
	"network-exposure":        {CPG: []string{"3.S", "3.I"}, CIS: []int{4, 12}, CSF: []string{"PR.IR-01"}},
	"public-storage":          {CPG: []string{"3.H"}, CIS: []int{3}, CSF: []string{"PR.AA-05", "PR.DS-01"}},
	"directory-listing":       {CPG: []string{"3.S"}, CIS: []int{4}, CSF: []string{"PR.PS-01"}},
	"exposed-file":            {CPG: []string{"2.B", "3.S"}, CIS: []int{3, 4}, CSF: []string{"PR.DS-01", "PR.PS-01"}},
	"email-authentication":    {CPG: []string{"3.L"}, CIS: []int{9}, CSF: []string{"PR.AA-03"}},
	"insecure-transport":      {CPG: []string{"3.K", "3.S"}, CIS: []int{3, 4}, CSF: []string{"PR.DS-02"}},
	"exposed-admin-interface": {CPG: []string{"3.S", "3.F"}, CIS: []int{4, 6}, CSF: []string{"PR.AA-03", "PR.IR-01"}},
	"tenant-configuration":    {CPG: []string{"3.F", "3.H", "3.L"}, CIS: []int{4, 6}, CSF: []string{"PR.PS-01", "PR.AA-05"}},
}

// ForClass returns a class's mapping, and false for a class with none.
func ForClass(class string) (Mapping, bool) {
	m, ok := ClassMappings[class]
	return m, ok
}

// GoalByID returns a CPG goal.
func GoalByID(id string) (Goal, bool) {
	for _, g := range Goals {
		if g.ID == id {
			return g, true
		}
	}
	return Goal{}, false
}
