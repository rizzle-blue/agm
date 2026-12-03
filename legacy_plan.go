package main

import (
	"fmt"
	"path/filepath"
	"strings"
)

// Legacy journals contain managed key names, not their applied values. Rebuild
// only values determined by the legacy strategy; unknown entries are conflicts.
func legacyAppliedPlan(r *Repo, st *State) ([]cfgWrite, error) {
	if st == nil || st.Mode != "away" || st.Generation != "" {
		return nil, fmt.Errorf("state is not a legacy away activation")
	}
	known := map[string]cfgWrite{}
	add := func(writes []cfgWrite) {
		for _, w := range writes {
			known[strings.ToLower(w.Key)] = w
		}
	}
	switch st.Strategy {
	case "ssh":
		if st.ApprovedMethod == "grant" {
			add(grantSSHWrites(r.StatePath()))
		} else {
			add(sshWrites(st.KeyPath, r.StatePath()))
		}
	case "https":
		add([]cfgWrite{
			{Key: "url.https://github.com/.insteadOf", Values: []string{"git@github.com:"}},
			{Key: "credential.https://github.com.helper", Values: []string{"", "!gh auth git-credential"}, Multi: true},
		})
	default:
		return nil, fmt.Errorf("unknown legacy strategy %q", st.Strategy)
	}
	hasSigningKey := false
	for _, key := range st.Applied {
		if strings.EqualFold(key, "user.signingkey") {
			hasSigningKey = true
		}
	}
	if hasSigningKey {
		_, allowed := allowedSignersPath()
		if st.ApprovedMethod == "grant" {
			allowed = filepath.Join(r.Dir(), "grant_allowed_signers")
		}
		add(signingWrites(st.KeyPath, allowed))
	} else if st.Strategy == "https" {
		add([]cfgWrite{{Key: "commit.gpgsign", Values: []string{"false"}}})
	}
	if len(st.Applied) != len(st.Previous) {
		return nil, fmt.Errorf("legacy journal has incomplete managed keys")
	}
	plan := make([]cfgWrite, 0, len(st.Applied))
	seen := map[string]bool{}
	for _, key := range st.Applied {
		normalized := strings.ToLower(key)
		w, ok := known[normalized]
		if !ok || seen[normalized] {
			return nil, fmt.Errorf("legacy managed key %s cannot be reconstructed", key)
		}
		if _, ok := st.Previous[key]; !ok {
			return nil, fmt.Errorf("legacy managed key %s has no snapshot", key)
		}
		w.Key = key
		plan = append(plan, w)
		seen[normalized] = true
	}
	return plan, nil
}
