package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"time"
)

// Exit 128 tells Git not to consult later credential helpers on a stale route.
func credentialShim(args []string) int {
	fs := flag.NewFlagSet("agm credential helper", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	statePath := fs.String("state", "", "")
	generation := fs.String("generation", "", "")
	if err := fs.Parse(args); err != nil || *statePath == "" || *generation == "" || len(fs.Args()) != 1 {
		fmt.Fprintln(os.Stderr, "agm: invalid credential helper invocation")
		return 128
	}
	r := repoFromStatePath(*statePath)
	lease, err := lockLease(r.CommonDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "agm: credential helper blocked: %v\n", err)
		return 128
	}
	st, err := loadState(*statePath)
	if err != nil || st == nil || st.Generation != *generation || st.Mode != "away" {
		unlockLease(lease)
		fmt.Fprintln(os.Stderr, "agm: stale credential helper; rerun the Git command")
		return 128
	}
	if st.expired(time.Now()) {
		unlockLease(lease)
		_, _, reason := allowAway(*statePath, "credential helper")
		fmt.Fprintf(os.Stderr, "agm: %s\n", reason)
		return 128
	}
	_, _, reason := allowAway(*statePath, "credential helper")
	if reason != "" || st.expired(time.Now()) {
		unlockLease(lease)
		fmt.Fprintf(os.Stderr, "agm: credential helper blocked: %s\n", reason)
		return 128
	}
	gh, err := exec.LookPath("gh")
	if err != nil {
		unlockLease(lease)
		fmt.Fprintln(os.Stderr, "agm: gh not found")
		return 128
	}
	cmd := exec.Command(gh, "auth", "git-credential", fs.Args()[0])
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	err = cmd.Start()
	unlockLease(lease)
	if err != nil {
		fmt.Fprintf(os.Stderr, "agm: cannot start credential helper: %v\n", err)
		return 128
	}
	if err := cmd.Wait(); err != nil {
		if code := exitCode(err); code >= 0 && code != 128 {
			return code
		}
		return 128
	}
	return 0
}
