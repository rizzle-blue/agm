package main

import (
	"fmt"
	"time"
)

// Installation must protect old direct HTTPS routes before a scheduler failure
// can leave an already-expired helper available.
func cmdInstallExpiry() int {
	reg, err := readRegistry()
	if err != nil {
		errf("cannot read expiry registry: %v", err)
		return 1
	}
	finite := false
	for _, entry := range reg.Repos {
		st, err := loadState(entry.State)
		if err != nil {
			errf("cannot inspect expiry state: %v", err)
			return 1
		}
		if st == nil || st.Mode != "away" || st.ExpiresAt == nil {
			continue
		}
		finite = true
		if st.Generation == "" && st.Strategy == "https" {
			generation, err := legacyQuarantineGeneration(st)
			if err == nil {
				err = quarantineLegacyHTTPS(repoFromStatePath(entry.State), st, generation)
			}
			if err != nil {
				errf("cannot protect legacy HTTPS route: %v", err)
				return 1
			}
		}
	}
	if !finite {
		return 0
	}
	if err := installLeaseScheduler(); err != nil {
		errf("cannot install expiry agent: %v", err)
		return 1
	}
	if err := reconcileExpired(time.Now()); err != nil {
		errf("expiry recovery is pending: %v", err)
		return 1
	}
	fmt.Println("agm: finite expiry recovery is installed")
	return 0
}
