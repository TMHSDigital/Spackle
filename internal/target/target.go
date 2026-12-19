// Package target classifies what the operator pointed Spackle at. The
// classification decides whether the authorized-scope gate applies: local
// source does not need it, a live URL always does.
package target

import (
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strings"

	"github.com/TMHSDigital/spackle/internal/textx"
)

// Kind is the type of a target.
type Kind string

// Target kinds.
const (
	KindPath Kind = "path"    // a directory on this machine
	KindGit  Kind = "git"     // a repository to clone, then treated as a path
	KindURL  Kind = "url"     // a live application: requires an authorized scope
	KindNet  Kind = "network" // a range of addresses to scan for services: requires an authorized network scope
	// KindImage is a container image in the local Docker or Podman store
	// (image:<reference>), scanned by Trivy.
	KindImage Kind = "image"
)

// Target is a classified target.
type Target struct {
	Kind Kind
	// Raw is the argument as given.
	Raw string
	// Display is Raw with any embedded credentials removed. It is what goes
	// into the ledger and reports.
	Display string
	// URL is set for KindURL and for KindGit when the remote is a URL.
	URL *url.URL
	// Domain is set for a posture scan (domain:<name>), a KindURL target
	// whose URL is https://<name>/: its DNS records are checked as well.
	Domain string
	// Network is the range of a KindNet target (net:<address or CIDR>).
	Network netip.Prefix
	// Image is the reference of a KindImage target, as given.
	Image string
}

// Live reports whether the target is a running system that needs the
// authorized-scope gate.
func (t Target) Live() bool { return t.Kind == KindURL }

// Forms names every kind of target Classify accepts, for the scan help and
// for the errors about a target that is none of them.
const Forms = "a directory, a git URL, the http(s) URL of an application you run, image:<name> for a container image in the local Docker or Podman store, net:<address or CIDR> for the services on a network range, or domain:<name> for the mail and web posture of a domain"

// Classify decides what arg is. An empty arg means the current directory.
func Classify(arg string) (Target, error) {
	arg = strings.TrimSpace(arg)
	if arg == "" {
		arg = "."
	}
	lower := strings.ToLower(arg)

	// scp-style git remotes: git@host:owner/repo(.git)
	if strings.HasPrefix(lower, "git@") || strings.HasPrefix(lower, "ssh://") || strings.HasPrefix(lower, "git://") {
		return Target{Kind: KindGit, Raw: arg, Display: stripCreds(arg)}, nil
	}

	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		u, err := url.Parse(arg)
		if err != nil || u.Host == "" {
			return Target{}, fmt.Errorf("target %q is not a valid URL: give a full URL such as https://staging.example.test", stripCreds(arg))
		}
		t := Target{Raw: arg, Display: stripCreds(arg), URL: u}
		if looksLikeGitRemote(u) {
			t.Kind = KindGit
		} else {
			t.Kind = KindURL
		}
		return t, nil
	}

	if rest, ok := strings.CutPrefix(lower, "net:"); ok {
		s := strings.TrimSpace(rest)
		var p netip.Prefix
		var err error
		if strings.Contains(s, "/") {
			p, err = netip.ParsePrefix(s)
		} else {
			var a netip.Addr
			if a, err = netip.ParseAddr(s); err == nil {
				p = netip.PrefixFrom(a, a.BitLen())
			}
		}
		if err != nil {
			return Target{}, fmt.Errorf("target %q is not a network: write net:192.0.2.10 or net:192.0.2.0/28", arg)
		}
		p = p.Masked()
		return Target{Kind: KindNet, Raw: arg, Display: "net:" + p.String(), Network: p}, nil
	}
	if rest, ok := strings.CutPrefix(lower, "domain:"); ok {
		name := strings.TrimSuffix(strings.TrimSpace(rest), ".")
		if !domainRe.MatchString(name) {
			return Target{}, fmt.Errorf("target %q is not a domain: write domain:example.gov, a domain name with at least two labels and no scheme, path or port", arg)
		}
		return Target{Kind: KindURL, Raw: arg, Display: "domain:" + name, Domain: name, URL: &url.URL{Scheme: "https", Host: name, Path: "/"}}, nil
	}

	if strings.HasPrefix(lower, "image:") {
		ref := strings.TrimSpace(arg[len("image:"):])
		if !ValidImageRef(ref) {
			return Target{}, fmt.Errorf("target %q is not an image: write image:<name>[:tag], image:<name>@sha256:<digest> or image:<id> for an image in the local Docker or Podman store", arg)
		}
		return Target{Kind: KindImage, Raw: arg, Display: "image:" + ref, Image: ref}, nil
	}

	if strings.Contains(arg, "://") {
		scheme, _, _ := strings.Cut(arg, "://")
		return Target{}, fmt.Errorf("target scheme %q is not supported: the target is %s", scheme, Forms)
	}

	// A local path. An existing path always wins, so a directory that
	// happens to be named like a host is still scanned as a directory.
	if _, err := os.Stat(arg); err == nil {
		return Target{Kind: KindPath, Raw: arg, Display: arg}, nil
	}

	// A bare host or host:port is ambiguous with a mistyped path. Refuse to
	// guess: guessing "live host" here could send traffic to a system the
	// operator did not mean to test.
	if looksLikeHost(arg) {
		return Target{}, fmt.Errorf("target %q is not an existing path and looks like a host: to test a running application give the full URL (for example http://%s) so the authorized-scope check applies", arg, arg)
	}
	return Target{}, fmt.Errorf("target %q does not exist: the target is %s", arg, Forms)
}

// imageRefRe is what an image reference may look like. It never starts
// with "-", so Trivy cannot read it as a flag.
var imageRefRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/:@+-]{0,254}$`)

// ValidImageRef reports whether ref can be passed to a scanner as an image
// reference: a name with an optional tag or digest, or an image id.
func ValidImageRef(ref string) bool {
	return imageRefRe.MatchString(ref) && !strings.Contains(ref, "..")
}

// looksLikeGitRemote recognizes clone URLs: an explicit .git suffix, or an
// owner/repo path on a well-known forge.
func looksLikeGitRemote(u *url.URL) bool {
	path := strings.TrimSuffix(u.Path, "/")
	if strings.HasSuffix(strings.ToLower(path), ".git") {
		return true
	}
	if !KnownForge(u.Hostname()) {
		return false
	}
	parts := strings.Split(strings.Trim(path, "/"), "/")
	for _, p := range parts {
		// "-" separates a GitLab project from its pages (/-/issues): that
		// is a page of the forge, not a repository.
		if p == "" || p == "-" {
			return false
		}
	}
	if strings.EqualFold(u.Hostname(), "gitlab.com") {
		// GitLab projects can sit in nested groups: group/subgroup/project.
		return len(parts) >= 2
	}
	return len(parts) == 2
}

// KnownForge reports whether host is a code hosting site whose repository
// URLs Spackle recognizes without a .git suffix.
func KnownForge(host string) bool {
	switch strings.ToLower(host) {
	case "github.com", "gitlab.com", "bitbucket.org", "codeberg.org":
		return true
	}
	return false
}

func looksLikeHost(s string) bool {
	if strings.ContainsAny(s, `/\ `) {
		return false
	}
	host := s
	if h, _, ok := strings.Cut(s, ":"); ok {
		host = h
	}
	return host == "localhost" || strings.Contains(host, ".")
}

// stripCreds removes user:password@ from a URL-like string.
// url.Parse is not used: for a password typed with a raw "@" or "/" it
// finds a different host and would leave part of the password in place.
func stripCreds(s string) string { return textx.StripURLCreds(s) }

// domainRe is a DNS name with at least two labels, as authz.ParseDomain
// accepts it; the scope gate checks it again.
var domainRe = regexp.MustCompile(`^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
