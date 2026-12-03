package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// The shims are argv prefixes written into the repo-local config by buildPlan.
// git executes them instead of ssh / ssh-keygen:
//
//	core.sshCommand  = <agm> __ssh-shim  --state <state.json> -- <ssh args>
//	gpg.ssh.program  = <agm> __sign-shim --state <state.json> -- <git args>
//
// They exist so an expired away mode fails loudly instead of quietly using the
// unprotected key forever.

// splitShimArgs separates agm's own flags from the argv meant for the real tool.
func splitShimArgs(args []string) (statePath string, rest []string) {
	i := 0
	for i < len(args) {
		switch args[i] {
		case "--state":
			if i+1 < len(args) {
				statePath = args[i+1]
				i += 2
				continue
			}
			i++
		case "--":
			return statePath, args[i+1:]
		default:
			return statePath, args[i:] // no more agm flags
		}
	}
	return statePath, nil
}

// repoFromStatePath recovers the repo from <git-common-dir>/agm/state.json.
func repoFromStatePath(statePath string) *Repo {
	common := filepath.Dir(filepath.Dir(statePath))
	return &Repo{Root: common, CommonDir: common}
}

// statePathForCwd resolves the current repository's away-mode state file.
func statePathForCwd() (string, error) {
	cwd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	r, err := openRepo(cwd)
	if err != nil {
		return "", err
	}
	return r.StatePath(), nil
}

// allowAway validates state for one operation and returns a user-facing reason
// when the operation must be refused.
func allowAway(statePath, what string) (*State, *grantTerms, string) {
	if statePath == "" {
		return nil, nil, "no --state given; run `agm on` in this repo"
	}
	st, err := loadState(statePath)
	if err != nil {
		return nil, nil, err.Error()
	}
	if st == nil || st.Mode != "away" {
		return nil, nil, fmt.Sprintf("away mode is off for %s (%s blocked). Run `agm status`.", repoFromStatePath(statePath).Label(), what)
	}
	now := time.Now()
	if st.expired(now) {
		return nil, nil, fmt.Sprintf("away mode for %s expired %s ago (%s blocked). Run `agm off` or `agm on --for ...` to renew.",
			repoFromStatePath(statePath).Label(), humanDuration(-st.remaining(now)), what)
	}
	if st.ApprovedMethod != "grant" {
		return st, nil, ""
	}
	r, err := openRepo(".")
	if err != nil || r.StatePath() != statePath {
		return nil, nil, "cannot resolve the grant's checkout; run `agm off` or re-arm"
	}
	grant, err := loadGrant(r)
	if err != nil {
		return nil, nil, err.Error()
	}
	terms, err := grant.verified(now, r)
	if err != nil {
		return nil, nil, fmt.Sprintf("grant no longer usable (%v); %s blocked", err, what)
	}
	if st.GrantID != terms.ID || st.Scope != terms.Scope || st.Strategy != terms.Strategy || st.Sign != terms.Sign ||
		st.ExpiresAt == nil || st.ExpiresAt.After(terms.ExpiresAt) {
		return nil, nil, "away state does not match the signed grant; run `agm on` again"
	}
	if key, err := deployGrantKey(st.KeyPath); err != nil || key != terms.DeployKey {
		return nil, nil, "the signed grant's deploy key is missing or changed"
	}
	if !time.Now().Before(*st.ExpiresAt) {
		return nil, nil, "away mode expired while checking the signed grant"
	}
	return st, &terms, ""
}

func shimError(reason string) int {
	fmt.Fprintf(os.Stderr, "agm: %s\n", reason)
	return 1
}

func shimSSH(args []string) int {
	statePath, rest := splitShimArgs(args)
	st, terms, reason := allowAway(statePath, "ssh")
	if reason != "" {
		return shimError(reason)
	}
	if terms != nil {
		var err error
		rest, err = scopedGitSSHArgs(rest, st.KeyPath, terms.Repository)
		if err != nil {
			return shimError(err.Error())
		}
	}

	if len(rest) == 0 {
		return shimError("ssh shim called without ssh arguments")
	}
	// Refuse to launch if the private key vanished: fail with a clear message
	// instead of ssh falling back to the 1Password agent.
	if k, ok := argValue(rest, "-i"); ok {
		if fi, err := os.Stat(k); err != nil || fi.Size() == 0 {
			return shimError("away key " + k + " is missing or empty; run `agm setup` or `agm off`")
		}
	}

	ssh, err := exec.LookPath("ssh")
	if err != nil {
		return shimError("ssh not found in PATH")
	}
	if sameFile(ssh, selfPath()) {
		return shimError("ssh resolves to agm itself; fix PATH")
	}

	r := repoFromStatePath(statePath)
	audit(r, "ssh", append([]string{"ssh"}, rest...))

	cmd := exec.Command(ssh, rest...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		if code := exitCode(err); code >= 0 {
			return code
		}
		return shimError(err.Error())
	}
	return 0
}

func shimSign(args []string) int {
	statePath, rest := splitShimArgs(args)
	if statePath == "" {
		// git exec's gpg.ssh.program with the repo as cwd, so the shim resolves
		// the project itself instead of relying on argv.
		if p, err := statePathForCwd(); err == nil {
			statePath = p
		}
	}

	if isSignInvocation(rest) {
		st, terms, reason := allowAway(statePath, "ssh signing")
		if reason != "" {
			return shimError(reason)
		}
		if terms != nil {
			key, _ := argValue(rest, "-f")
			namespace, _ := argValue(rest, "-n")
			if !terms.Sign || key != st.KeyPath+".pub" || namespace != "git" {
				return shimError("the grant does not allow this signing operation")
			}
		}
		audit(repoFromStatePath(statePath), "sign", append([]string{"ssh-keygen"}, rest...))
	}
	// Verification (-Y verify) is local and harmless, so it is always allowed:
	// `git log --show-signature` keeps working after away mode ends.

	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		return shimError("ssh-keygen not found in PATH")
	}
	cmd := exec.Command(keygen, rest...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		if code := exitCode(err); code >= 0 {
			return code
		}
		return shimError(err.Error())
	}
	return 0
}

func isSignInvocation(argv []string) bool {
	for i, a := range argv {
		if a == "-Y" && i+1 < len(argv) && argv[i+1] == "sign" {
			return true
		}
	}
	return false
}

func argValue(argv []string, name string) (string, bool) {
	for i, a := range argv {
		if a == name && i+1 < len(argv) {
			return argv[i+1], true
		}
		if strings.HasPrefix(a, name+"=") {
			return strings.TrimPrefix(a, name+"="), true
		}
	}
	return "", false
}

func sameFile(a, b string) bool {
	fa, errA := os.Stat(a)
	fb, errB := os.Stat(b)
	if errA != nil || errB != nil {
		return a == b
	}
	return os.SameFile(fa, fb)
}
