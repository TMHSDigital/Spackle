package engine

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"time"

	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/intel"
	"github.com/TMHSDigital/spackle/internal/seed"
)

// applyIntel marks the leads whose CVEs the exploitation data cache lists
// as known exploited (CISA KEV) or scores (EPSS). It only reads the cache:
// a scan never downloads it. The note it returns says how old the data is,
// or why there is none, and is empty when no lead names a CVE.
func applyIntel(ctx context.Context, stateDir string, leads []seed.Lead, now time.Time) string {
	var cves []string
	named := 0
	for _, l := range leads {
		if c := finding.CVEs(l.Advisories); len(c) > 0 {
			named++
			cves = append(cves, c...)
		}
	}
	if named == 0 {
		return ""
	}
	these := fmt.Sprintf("%d %s that %s a CVE", named, plural(named, "finding", "findings"), plural(named, "names", "name"))
	dir := intel.Dir(stateDir)
	data, err := intel.Load(ctx, dir, cves)
	switch {
	case errors.Is(err, intel.ErrMissing):
		return fmt.Sprintf("No exploitation data is cached, so the %s %s not checked against the CISA KEV catalog or EPSS scores. Run %q to download them; a scan only reads the cache and never downloads it.",
			these, plural(named, "was", "were"), intel.UpdateCommand)
	case errors.Is(err, intel.ErrTracked):
		return fmt.Sprintf("The exploitation data cache in %s holds files tracked by git, so it came with the repository and was not read: the %s %s not checked against the CISA KEV catalog or EPSS scores. Remove it from git and run %q.",
			filepath.ToSlash(dir), these, plural(named, "was", "were"), intel.UpdateCommand)
	case err != nil:
		return fmt.Sprintf("The exploitation data cache could not be read (%v), so the %s %s not checked against the CISA KEV catalog or EPSS scores. Run %q to download it again.",
			err, these, plural(named, "was", "were"), intel.UpdateCommand)
	}
	listed := 0
	for i := range leads {
		leads[i].KEV, leads[i].EPSS = data.Lookup(leads[i].Advisories)
		if leads[i].KEV != nil {
			listed++
		}
	}
	return fmt.Sprintf("Exploitation data (CISA KEV catalog and EPSS scores) comes from the local cache, fetched %s, %s before this run: %d of the %s %s known exploited. Run %q to refresh it.",
		data.Meta.FetchedAt.UTC().Format("2006-01-02"), intel.Age(data.Meta.FetchedAt, now), listed, these, plural(listed, "is", "are"), intel.UpdateCommand)
}

// annotateFindings carries the advisory ids and exploitation data of the
// leads to the findings that came from them: a finding a model wrote names
// the leads it covers in its origin.
func annotateFindings(fs []finding.Finding, leads []seed.Lead) {
	byOrigin := map[string]seed.Lead{}
	for _, l := range leads {
		if len(l.Advisories) > 0 {
			byOrigin[l.Source+":"+l.RuleID] = l
		}
	}
	if len(byOrigin) == 0 {
		return
	}
	for i := range fs {
		f := &fs[i]
		for _, o := range f.Origin {
			l, ok := byOrigin[o]
			if !ok {
				continue
			}
			for _, id := range l.Advisories {
				if !slices.Contains(f.Advisories, id) {
					f.Advisories = append(f.Advisories, id)
				}
			}
			if l.KEV != nil && (f.KEV == nil || l.KEV.Ransomware && !f.KEV.Ransomware) {
				k := *l.KEV
				f.KEV = &k
			}
			if l.EPSS != nil && (f.EPSS == nil || l.EPSS.Score > f.EPSS.Score) {
				e := *l.EPSS
				f.EPSS = &e
			}
		}
	}
}

// plural picks the word for a count.
func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
