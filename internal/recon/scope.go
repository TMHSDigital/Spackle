package recon

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/TMHSDigital/spackle/internal/authz"
	"github.com/TMHSDigital/spackle/internal/config"
)

// LoadInventory reads an inventory file written by spackle recon.
func LoadInventory(path string) (Inventory, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // the operator names their inventory
	if err != nil {
		return Inventory{}, err
	}
	var inv Inventory
	if err := json.Unmarshal(raw, &inv); err != nil || inv.Domain == "" {
		return Inventory{}, fmt.Errorf("%s is not an inventory written by spackle recon --out", path)
	}
	return inv, nil
}

// AddToScope adds hosts the operator picked from an inventory to a scope
// file. Only names in the inventory are accepted, and only the ones named:
// nothing is added because recon found it. The scope file is rewritten in
// full (its comments are not kept); the old one is kept as <file>.bak.
func AddToScope(scopeFile string, inv Inventory, picks []string) ([]string, error) {
	if len(picks) == 0 {
		return nil, fmt.Errorf("name the hosts to add with --host: nothing is added from an inventory without being named")
	}
	scope := config.Scope{}
	if _, err := os.Stat(scopeFile); err == nil {
		if scope, err = authz.LoadScopeFile(scopeFile); err != nil {
			return nil, err
		}
	}
	var added []string
	for _, p := range picks {
		p = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(p)), ".")
		if !slices.ContainsFunc(inv.Assets, func(a Asset) bool { return a.Name == p }) {
			return nil, fmt.Errorf("%s is not in the inventory of %s: --host takes a name the inventory lists", p, inv.Domain)
		}
		if !slices.Contains(scope.Hosts, p) {
			scope.Hosts = append(scope.Hosts, p)
			added = append(added, p)
		}
	}
	if len(scope.Domains) == 0 {
		scope.Domains = []string{inv.Domain}
	}
	var buf bytes.Buffer
	buf.WriteString("# Scope file. Hosts were added from the recon inventory of " + inv.Domain + " by spackle scope add.\n")
	if err := toml.NewEncoder(&buf).Encode(scope); err != nil {
		return nil, err
	}
	if old, err := os.ReadFile(scopeFile); err == nil { //nolint:gosec // the operator's scope file
		if err := os.WriteFile(scopeFile+".bak", old, 0o600); err != nil { //nolint:gosec // the operator names their own scope file
			return nil, err
		}
	}
	if err := os.WriteFile(scopeFile, buf.Bytes(), 0o600); err != nil {
		return nil, err
	}
	if _, err := authz.LoadScopeFile(scopeFile); err != nil {
		return nil, fmt.Errorf("the rewritten scope file is not valid (%w); the old one is in %s.bak", err, scopeFile)
	}
	return added, nil
}
