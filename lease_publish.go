package main

import (
	"fmt"
	"reflect"
	"time"
)

// A pending journal precedes the config transaction. It contains both possible
// config images so recovery is safe even if the process dies during renewal.
func publishFiniteLease(r *Repo, expected, next *State, plan []cfgWrite) error {
	lease, err := lockLease(r.CommonDir)
	if err != nil {
		return err
	}
	defer unlockLease(lease)
	current, err := loadState(r.StatePath())
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(expected, current) {
		return fmt.Errorf("away state changed during approval; retry activation")
	}
	if next.Generation == "" || next.ExpiresAt == nil || !time.Now().Before(*next.ExpiresAt) {
		return fmt.Errorf("finite activation has no valid generation or deadline")
	}
	if current != nil && current.Mode == "away" {
		if current.RecoveryPending || current.Generation == "" || len(current.AppliedValues) != len(current.Previous) {
			return fmt.Errorf("existing away state needs recovery or migration before activation")
		}
		if current.Generation == next.Generation {
			return fmt.Errorf("renewal must use a new activation generation")
		}
	}
	if err := validateLeaseGrant(r, next); err != nil {
		return err
	}
	previous := map[string]PrevValue{}
	prior := map[string]PrevValue{}
	if current != nil && current.Mode == "away" {
		for key, value := range current.Previous {
			applied, ok := current.AppliedValues[key]
			if !ok {
				return fmt.Errorf("incomplete current journal for %s", key)
			}
			previous[key] = value
			prior[key] = applied
		}
	}
	planValues := map[string]PrevValue{}
	for _, write := range plan {
		if _, exists := planValues[write.Key]; exists || len(write.Values) == 0 {
			return fmt.Errorf("invalid duplicate or empty config plan for %s", write.Key)
		}
		if _, ok := previous[write.Key]; !ok {
			value, err := r.localValues(write.Key)
			if err != nil {
				return err
			}
			previous[write.Key] = value
			prior[write.Key] = value
		}
		planValues[write.Key] = PrevValue{Set: true, Values: append([]string(nil), write.Values...)}
	}
	target := map[string]PrevValue{}
	for key, value := range previous {
		target[key] = value
	}
	for key, value := range planValues {
		target[key] = value
	}
	pending := *next
	pending.Previous, pending.PriorValues, pending.AppliedValues = previous, prior, target
	if current != nil && current.Mode == "away" {
		pending.PriorSignerPath = current.SignerPath
		pending.PriorGeneration = current.Generation
	}
	pending.RecoveryPending = true
	if err := saveState(r.StatePath(), &pending); err != nil {
		return err
	}
	if err := updateCommonConfig(r.CommonDir, target, prior); err != nil {
		return err
	}
	if err := removeSignerLauncher(pending.PriorSignerPath, pending.PriorGeneration); err != nil {
		return err
	}
	active := *next
	active.Previous = map[string]PrevValue{}
	for key := range planValues {
		active.Previous[key] = previous[key]
	}
	active.AppliedValues = planValues
	active.PriorValues = nil
	active.PriorSignerPath = ""
	active.PriorGeneration = ""
	active.RecoveryPending = false
	return saveState(r.StatePath(), &active)
}

func validateLeaseGrant(r *Repo, st *State) error {
	if st.ApprovedMethod != "grant" {
		return nil
	}
	grant, err := loadGrant(r)
	if err != nil {
		return err
	}
	terms, err := grant.verified(time.Now(), r)
	if err != nil {
		return fmt.Errorf("grant changed during activation: %w", err)
	}
	if st.GrantID != terms.ID || st.Scope != terms.Scope || st.Strategy != terms.Strategy || st.Sign != terms.Sign || st.ExpiresAt == nil || st.ExpiresAt.After(terms.ExpiresAt) {
		return fmt.Errorf("away state no longer matches its signed grant")
	}
	if key, err := deployGrantKey(st.KeyPath); err != nil || key != terms.DeployKey {
		return fmt.Errorf("approved deploy key is missing or changed")
	}
	return nil
}
