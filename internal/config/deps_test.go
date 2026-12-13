package config

import (
	"strings"
	"testing"
)

func TestValidateDependencyInstall(t *testing.T) {
	c := Default()
	c.Sandbox.InstallDependencies = true
	c.Sandbox.Registries = []string{"pypi.org", "files.pythonhosted.org"}
	if err := c.Validate(); err != nil {
		t.Fatalf("installs with a plain allowlist must validate: %v", err)
	}
	c = Default()
	c.Sandbox.Registries = []string{"https://pypi.org"}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "registries") {
		t.Fatalf("a registry with a scheme: err = %v", err)
	}
	if Default().Sandbox.InstallDependencies {
		t.Fatal("installs must be off by default")
	}
}
