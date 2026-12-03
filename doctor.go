package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

type check struct {
	name string
	ok   bool
	warn bool
	note string
}

func cmdDoctor(args []string) int {
	fs := flag.NewFlagSet("agm doctor", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	dir := fs.String("C", "", "check this repository too")
	offline := fs.Bool("offline", false, "skip the GitHub ssh handshake")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	var checks []check
	add := func(name string, ok bool, note string) {
		checks = append(checks, check{name: name, ok: ok, note: note})
	}
	addw := func(name, note string) {
		checks = append(checks, check{name: name, ok: false, warn: true, note: note})
	}

	// toolchain
	if v, err := exec.Command("git", "--version").Output(); err == nil {
		add("git", true, strings.TrimSpace(strings.TrimPrefix(string(v), "git version")))
	} else {
		add("git", false, "not found in PATH")
	}

	g, err := loadGlobal()
	if err != nil {
		add("config", false, err.Error())
		g = defaultGlobal()
	}
	keyPath := g.AbsKeyPath()
	add("key scope", true, g.KeyScope+" (see README: account vs deploy)")

	// In deploy scope the key is per repository, so resolve it from the repo.
	if g.KeyScope == "deploy" {
		if repoDir := *dir; repoDir != "" {
			if r, err := openRepo(repoDir); err == nil {
				if slug, _, err := r.githubSlug(); err == nil {
					keyPath = repoKeyPath(g, slug)
				}
			}
		}
	}
	pubPath := keyPath + ".pub"

	// away key
	if fi, err := os.Stat(keyPath); err != nil {
		hint := "run `agm setup`"
		if g.KeyScope == "deploy" {
			hint = "run `agm on` in a repo to issue its deploy key"
		}
		add("away key", false, "missing "+displayPath(keyPath)+" ("+hint+")")
	} else {
		mode := fi.Mode().Perm()
		switch {
		case mode&0o077 != 0:
			add("away key", false, fmt.Sprintf("%s is mode %04o, want 0600", displayPath(keyPath), mode))
		default:
			add("away key", true, fmt.Sprintf("%s (mode %04o)", displayPath(keyPath), mode))
		}
		// public key must match the private key
		if out, err := exec.Command("ssh-keygen", "-y", "-f", keyPath).Output(); err == nil {
			pub, _ := os.ReadFile(pubPath)
			if keyBody(string(out)) == keyBody(string(pub)) {
				add("key pair", true, "derived public key matches "+displayPath(pubPath))
			} else {
				add("key pair", false, "public key file does not match the private key")
			}
		} else {
			add("key pair", false, "cannot read private key (passphrase set?)")
		}

		// offline sign+verify proves the shim path works without 1Password
		identity, allowed := allowedSignersPath()
		if err := signAndVerify(keyPath, pubPath, identity); err != nil {
			add("signing", false, err.Error())
		} else {
			add("signing", true, "away key signs and verifies offline (no prompt)")
		}
		if b, err := os.ReadFile(allowed); err != nil {
			add("allowed_signers", false, displayPath(allowed)+" missing")
		} else if strings.Contains(string(b), keyBody(readOrEmpty(pubPath))) {
			add("allowed_signers", true, displayPath(allowed))
		} else {
			add("allowed_signers", false, "away key not listed in "+displayPath(allowed)+" (run `agm setup`)")
		}
	}

	// the approval path that away mode replaces
	if agent := sshIdentityAgent(); agent != "" {
		if fi, err := os.Stat(agent); err != nil || fi.Mode()&os.ModeSocket == 0 {
			addw("1Password agent", agent+" configured but socket is not live")
		} else {
			add("1Password agent", true, displayPath(agent)+" reachable for present mode")
		}
		// The gate never prompts from doctor; it only proves a key is available.
		method := "agent signing test"
		if prog, ok := signingProgram(); ok {
			method = displayPath(prog)
		}
		if pub, err := approvalPubPath(); err == nil {
			if _, err := os.Stat(pub); err == nil {
				add("approval gate", true, fingerprint(pub)+" via "+method)
			} else {
				addw("approval gate", "no approval key cached yet; the first `agm on` will pick one")
			}
		}
	} else {
		addw("1Password agent", "no IdentityAgent configured; present mode may not prompt and `agm on` cannot be gated")
	}

	// pre-authorised window (for terminal-only remotes)
	if r, err := openRepo(repoDirOrCwd(*dir)); err == nil {
		switch g, gerr := loadGrant(r); {
		case gerr != nil:
			add("arm grant", false, gerr.Error())
		case g == nil:
			add("arm grant", true, "not armed (agm on needs a 1Password prompt)")
		default:
			if terms, err := g.verified(time.Now(), r); err != nil {
				addw("arm grant", err.Error())
			} else {
				add("arm grant", true, "armed until "+terms.ExpiresAt.Local().Format("Mon 15:04")+" for github.com/"+terms.Repository)
			}
		}
	}

	// repository state
	if r, err := openRepo(repoDirOrCwd(*dir)); err == nil {
		st, serr := loadState(r.StatePath())
		switch {
		case serr != nil:
			add("repo state", false, serr.Error())
		case st == nil || st.Mode != "away":
			add("repo", true, bold(filepath.Base(r.Root))+" in present mode (1Password approval)")
		case st.RecoveryPending:
			addw("repo", bold(filepath.Base(r.Root))+" has a pending config recovery (run `agm off`)")
		case st.expired(time.Now()):
			addw("repo", bold(filepath.Base(r.Root))+" away mode expired "+humanDuration(-st.remaining(time.Now()))+" ago")
		default:
			add("repo", true, bold(filepath.Base(r.Root))+" away since "+st.CreatedAt.Format("2006-01-02 15:04"))
			if st.ExpiresAt != nil {
				add("repo expiry", true, "restores previous Git settings "+st.ExpiresAt.Local().Format("2006-01-02 15:04"))
			}
			if st.ApprovedAt != nil {
				add("repo approval", true, "1Password approved "+st.ApprovedWith+" at "+st.ApprovedAt.Local().Format("15:04"))
			}
			keyPath := st.KeyPath
			if keyPath == "" {
				keyPath = g.AbsKeyPath()
			}
			plan, perr := buildPlan(planOptions{
				strategy: st.Strategy, statePath: r.StatePath(), keyPath: keyPath, sign: st.Sign, force: true, finite: st.ExpiresAt != nil,
			}, r)
			if perr == nil && st.Generation != "" {
				plan, perr = bindFinitePlanWith(plan, r.StatePath(), st.Generation, selfPath(), st.SignerPath)
			}
			if perr != nil {
				add("repo config", false, perr.Error())
			} else {
				var drift []string
				for _, w := range plan {
					if !r.configMatches(w) {
						drift = append(drift, w.Key)
					}
				}
				if len(drift) > 0 {
					add("repo config", false, "drifted: "+strings.Join(drift, ", ")+" (run `agm off && agm on`)")
				} else {
					add("repo config", true, st.Strategy+" strategy applied to .git/config only")
				}
			}
		}
	} else {
		add("repo", true, "not inside a repository (nothing to check)")
	}

	if !*offline {
		if err := verifyGitHubHandshake(keyPath); err != nil {
			addw("github ssh", err.Error())
		} else {
			add("github ssh", true, "away key authenticates to GitHub as an agent would")
		}
	}

	failed := 0
	for _, c := range checks {
		mark, text := green("✓"), c.name
		switch {
		case c.ok:
		case c.warn:
			mark = yellow("!")
			text = c.name
		default:
			mark = red("✗")
			text = c.name
			failed++
		}
		note := ""
		if c.note != "" {
			note = dim("  " + c.note)
		}
		infof("%s %s%s", mark, text, note)
	}
	if failed > 0 {
		errf("%d check(s) failed", failed)
		return 1
	}
	return 0
}

func repoDirOrCwd(dir string) string {
	if dir != "" {
		return dir
	}
	if cwd, err := os.Getwd(); err == nil {
		return cwd
	}
	return "."
}

func readOrEmpty(p string) string {
	b, _ := os.ReadFile(p)
	return string(b)
}

func signAndVerify(keyPath, pubPath, identity string) error {
	tmp, err := os.MkdirTemp("", "agm-doctor")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)

	payload := filepath.Join(tmp, "payload.txt")
	content := []byte("agm doctor " + time.Now().UTC().Format(time.RFC3339) + "\n")
	if err := os.WriteFile(payload, content, 0o600); err != nil {
		return err
	}
	sig := payload + ".sig"
	if out, err := exec.Command("ssh-keygen", "-Y", "sign", "-n", "git", "-f", pubPath, payload).CombinedOutput(); err != nil {
		return fmt.Errorf("sign failed: %s", firstLine(string(out), err))
	}
	allowed := filepath.Join(tmp, "allowed_signers")
	line := identity + " " + strings.TrimSpace(readOrEmpty(pubPath)) + "\n"
	if err := os.WriteFile(allowed, []byte(line), 0o600); err != nil {
		return err
	}
	cmd := exec.Command("ssh-keygen", "-Y", "verify", "-f", allowed, "-I", identity, "-n", "git", "-s", sig)
	cmd.Stdin = strings.NewReader(string(content))
	out, err := cmd.CombinedOutput()
	if !strings.Contains(string(out), "Good") {
		return fmt.Errorf("verify failed: %s", firstLine(string(out), err))
	}
	return nil
}

// sshIdentityAgent reports the IdentityAgent ssh would use for github.com.
func sshIdentityAgent() string {
	out, err := exec.Command("ssh", "-G", "github.com").Output()
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		key, value, ok := strings.Cut(line, " ")
		if !ok || !strings.EqualFold(key, "identityagent") {
			continue
		}
		value = strings.TrimSpace(value)
		if value == "" || strings.EqualFold(value, "none") {
			return ""
		}
		return expandHome(strings.Trim(value, `"`))
	}
	return ""
}
