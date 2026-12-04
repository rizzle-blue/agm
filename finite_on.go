package main

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"time"
)

func newLeaseGeneration() (string, error) {
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return "", err
	}
	return hex.EncodeToString(id), nil
}

func activateFinite(r *Repo, previous *State, plan []cfgWrite, next *State) int {
	if previous != nil && previous.Mode == "away" && (previous.Generation == "" || previous.RecoveryPending) {
		errf("existing away state needs recovery or migration before finite activation")
		return 1
	}
	if next.ExpiresAt == nil || !time.Now().Before(*next.ExpiresAt) {
		errf("away window expired before activation")
		return 1
	}
	var err error
	next.Generation, err = newLeaseGeneration()
	if err != nil {
		errf("cannot create activation generation: %v", err)
		return 1
	}
	bound, launcher, err := bindFinitePlan(plan, r.StatePath(), next.Generation, selfPath())
	if err != nil {
		if launcher != "" {
			_ = removeSignerLauncher(launcher, next.Generation)
		}
		errf("cannot prepare finite activation: %v", err)
		return 1
	}
	next.SignerPath = launcher
	published := false
	defer func() {
		if published || launcher == "" {
			return
		}
		st, err := loadState(r.StatePath())
		if err == nil && (st == nil || st.Generation != next.Generation) {
			_ = removeSignerLauncher(launcher, next.Generation)
		}
	}()
	if err := installLeaseScheduler(); err != nil {
		errf("cannot install expiry agent: %v", err)
		return 1
	}
	if err := withRegistryLock(func(reg *registry) error {
		reg.put(r.Root, r.StatePath())
		if err := reg.save(); err != nil {
			return err
		}
		return publishFiniteLease(r, previous, next, bound)
	}); err != nil {
		errf("cannot publish finite activation: %v", err)
		return 1
	}
	published = true
	st, err := loadState(r.StatePath())
	if err != nil || st == nil {
		errf("cannot read published activation: %v", err)
		return 1
	}
	now := time.Now()
	printStatus(r, st, now)
	infof("%s away mode expires in %s; AGM restores the previous Git settings", dim("·"), humanDuration(st.remaining(now)))
	if st.ApprovedMethod == "grant" && !st.Sign {
		infof("%s the grant covers SSH operations only; existing commit signing is unchanged", dim("·"))
	} else {
		infof("%s agents can now commit and push in this repo without a 1Password prompt", dim("·"))
	}
	return 0
}

func installLeaseScheduler() error {
	config, err := configRoot()
	if err != nil {
		return err
	}
	config, err = filepath.Abs(config)
	if err != nil {
		return err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	return schedulerInstaller(selfPath(), config, home)
}
