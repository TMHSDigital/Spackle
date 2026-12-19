package sandbox

import (
	"strings"
	"testing"
)

// registryFlake reports whether an install's output shows the package
// registry timing out through the egress proxy, or the proxy answering 503
// after such a timeout, which CI runners hit now and then (#415). A real
// failure (a package that does not exist, a refused host) is not one.
func registryFlake(out string) bool {
	for _, s := range []string{"ReadTimeoutError", "ConnectTimeoutError", "Read timed out", "timed out", "Tunnel connection failed: 503"} {
		if strings.Contains(out, s) {
			return true
		}
	}
	return false
}

func TestRegistryFlake(t *testing.T) {
	for out, want := range map[string]bool{
		"WARNING: Retrying (Retry(total=4, connect=None, read=None, redirect=None, status=None)) after connection broken by 'ReadTimeoutError(\"HTTPSConnectionPool(host='pypi.org', port=443): Read timed out. (read timeout=15)\")': /simple/flask/": true,
		"WARNING: Retrying ... after connection broken by 'ProxyError('Cannot connect to proxy.', OSError('Tunnel connection failed: 503 Service Unavailable'))': /simple/flask/":                                                                      true,
		"allowed refused URLError <urlopen error timed out>": true,
		"ERROR: Could not find a version that satisfies the requirement spackle-no-such-package==0.0.1\nERROR: No matching distribution found": false,
		"ERROR: Tunnel connection failed: 403 Forbidden": false,
		"": false,
	} {
		if got := registryFlake(out); got != want {
			t.Errorf("registryFlake(%q) = %v, want %v", out, got, want)
		}
	}
}
